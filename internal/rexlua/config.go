// Package rexlua runs Rex's Lua: the configuration file, init.lua, which
// the server loads and rex config check checks, and, with later units,
// the scripts rex do runs. Lua is Lua 5.1, gopher-lua at the version
// Rex's own binary is built with.
package rexlua

import (
	"bytes"
	gocontext "context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// ConfigPath is where the configuration file is, as Rex looks for it:
// REX_CONFIG when it is set; otherwise rex/init.lua in the account's
// configuration directory, $XDG_CONFIG_HOME or ~/.config, and on Windows
// %AppData%.
func ConfigPath() string {
	if p := os.Getenv("REX_CONFIG"); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			return p
		}
		return abs
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if runtime.GOOS == "windows" {
		dir, _ = os.UserConfigDir()
	} else if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "rex", "init.lua")
}

// Diagnostic is something wrong in a file, for people to read.
type Diagnostic struct {
	Severity string `json:"severity"`
	// Source is where, as file:line, the file named from the
	// configuration file's directory; empty when unknown.
	Source  string `json:"source,omitempty"`
	Message string `json:"message"`
	// Action, Key and Mode are what it is about, when it is about one.
	Action string `json:"action,omitempty"`
	Key    string `json:"key,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

// Config is what loading the configuration file found.
type Config struct {
	// Path is the file's absolute path, and Exists whether it was there.
	Path   string
	Exists bool
	// Hash is KeymapHash of what the file loaded, with its diagnostics;
	// empty when there is no file.
	Hash string
	// Failed is whether the file stopped with an error before its end;
	// what it set up before then is not to be used.
	Failed      bool
	Diagnostics []Diagnostic
	// Bindings, Removals and Modes are the keymap's layer of the file:
	// what it binds, in order, each key bound to functions once, as
	// Forward, where the latest of them is; what it takes off the layers
	// beneath; and the modes it declares.
	Bindings []Binding
	Removals []Removal
	Modes    []Mode
	// ModeCount is how many modes the file names: those it declares, and
	// those its bindings and removals of keys are in.
	ModeCount int
	// Actions are those the file defines, in order.
	Actions []Action
	// Settings are the settings the file made, RemovedSettings those it
	// removed; ResumeRules are the Program Resume trust rules in force,
	// by name, and ResumeOmitted those the file took out of force.
	Settings        []Setting
	RemovedSettings []Change
	ResumeRules     []ResumeRule
	ResumeOmitted   []OmittedRule
	// Hosts are those the file declares, in order.
	Hosts []DeclaredHost
	// Plugins are the block plugins the file declares, in order.
	// PluginsKept are the names of those whose entry has a mistake, which
	// the server keeps as they were, and PluginUnnamed is whether an entry
	// has no readable name.
	Plugins       []DeclaredPlugin
	PluginsKept   []string
	PluginUnnamed bool
	// Lua runs the functions the file bound to keys and its actions, nil
	// when it has none; Close lets it go.
	Lua *Runtime
}

// Close lets go of what the file left running, once no function runs.
func (c *Config) Close() { c.Lua.close() }

// LoadConfig runs the configuration file at path, as it runs while it
// loads, and reports what it found. What it logs goes to log, nowhere when
// that is nil. login finds the PATH of the account's login shell, for the
// server; nil uses the PATH the process has.
func LoadConfig(path string, log *Logger, login LoginPath) *Config {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	c := &Config{Path: path, ResumeRules: BuiltInResumeRules(), ResumeOmitted: []OmittedRule{}}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return c
	}
	c.Exists = true
	src, err := os.ReadFile(path)
	if err != nil {
		c.Failed = true
		c.Diagnostics = append(c.Diagnostics, Diagnostic{Severity: "error", Message: err.Error()})
		c.Hash = c.KeymapHash(c.Diagnostics)
		return c
	}
	r := &run{ctx: configLoad, main: path, dir: filepath.Dir(path), logger: log, login: login}
	L := r.state()
	fn, err := L.Load(bytes.NewReader(src), path)
	if err == nil {
		// As Rex's, a file that runs for more than 5 seconds is stopped.
		ctx, cancel := gocontext.WithTimeout(gocontext.Background(), 5*time.Second)
		L.SetContext(ctx)
		L.Push(fn)
		err = L.PCall(0, 0, nil)
		L.RemoveContext()
		cancel()
	}
	if err != nil {
		c.Failed = true
		// A file that stopped has no timers: Rex runs those of a file that loaded to its end.
		r.timers = nil
		r.diags = append(r.diags, r.errorDiagnostic(err))
	} else if r.handlers > 0 {
		r.warn("", handlersWarning(r.handlers))
	}
	r.resolveSettings(c)
	c.Diagnostics = r.diags
	c.Bindings, c.Removals, c.Modes, c.ModeCount = r.keys.layer()
	for _, a := range r.actions {
		c.Actions = append(c.Actions, *a)
	}
	c.Hosts, c.Plugins, c.PluginUnnamed = r.hosts, r.plugins, r.pluginUnnamed
	for name := range r.pluginSources {
		if !slices.ContainsFunc(c.Plugins, func(p DeclaredPlugin) bool { return p.Name == name }) {
			c.PluginsKept = append(c.PluginsKept, name)
		}
	}
	if len(r.actions) == 0 && countActive(r.timers) == 0 && !slices.ContainsFunc(c.Bindings, func(b Binding) bool { return b.Action == Forward }) {
		L.Close()
		c.Hash = c.KeymapHash(c.Diagnostics)
		return c
	}
	// The functions, actions and timers run later, where the rex table is the
	// one of the configuration file once it has loaded.
	c.Lua = newRuntime(L, r, configLater)
	c.Hash = c.KeymapHash(c.Diagnostics)
	return c
}

// errorDiagnostic is the diagnostic of an error that stopped a file: a
// syntax error or one raised in the file itself is placed at its line, as
// Rex places it, and one raised in a module it required keeps its whole
// message.
func (r *run) errorDiagnostic(err error) Diagnostic {
	var msg string
	var api *lua.ApiError
	var syntax *parse.Error
	switch {
	case errors.As(err, &api) && errors.As(api.Cause, &syntax) && syntax.Pos.Line != parse.EOF:
		return Diagnostic{Severity: "error", Source: r.source(r.main, strconv.Itoa(syntax.Pos.Line)), Message: syntax.Message + " near '" + syntax.Token + "'"}
	case errors.As(err, &api) && api.Type == lua.ApiErrorSyntax:
		msg = strings.TrimSpace(api.Object.String())
	case errors.As(err, &api):
		msg = strings.Join(strings.Fields(api.Object.String()), " ")
	default:
		msg = err.Error()
	}
	d := Diagnostic{Severity: "error", Message: msg}
	if rest, ok := strings.CutPrefix(msg, r.main+":"); ok {
		if line, text, ok := strings.Cut(rest, ": "); ok && line != "" && strings.Trim(line, "0123456789") == "" {
			d.Source, d.Message = r.source(r.main, line), text
		}
	}
	return d
}

// Source is one of a client's scripts: its name, for the places
// diagnostics give, and its Lua.
type Source struct {
	Name   string `json:"name,omitempty"`
	Source string `json:"source"`
}

// LoadScripts loads a client's scripts, in order, in one state, as
// client.set_script asks: in the server, without what reaches its files
// or programs, their calls reaching host. A script that does not parse,
// raises an error or runs for more than 5 seconds fails the load.
func LoadScripts(scripts []Source, host Host, log *Logger) (*Config, error) {
	r := &run{ctx: clientLoad, named: true, host: host, logger: log}
	L := r.state()
	ctx, cancel := gocontext.WithTimeout(gocontext.Background(), 5*time.Second)
	defer cancel()
	L.SetContext(ctx)
	for _, sc := range scripts {
		name := sc.Name
		if name == "" {
			name = "<string>"
		}
		r.main = name
		fn, err := L.Load(strings.NewReader(sc.Source), name)
		if err == nil {
			L.Push(fn)
			err = L.PCall(0, 0, nil)
		}
		if err != nil {
			L.Close()
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%s: ran for more than 5 seconds as it loaded", name)
			}
			return nil, fmt.Errorf("%s: %v", name, r.luaError(err))
		}
	}
	L.RemoveContext()
	if n := len(r.actions); n > 0 {
		r.warn("", fmt.Sprintf("%s defined here, which nothing offers: a client's scripts define actions for a later GoRex", plural(n, "action is", "actions are")))
	}
	c := &Config{Diagnostics: r.diags}
	c.Bindings, c.Removals, c.Modes, c.ModeCount = r.keys.layer()
	if r.nListen == 0 && !slices.ContainsFunc(c.Bindings, func(b Binding) bool { return b.Action == Forward }) {
		L.Close()
		return c, nil
	}
	c.Lua = newRuntime(L, r, clientLater)
	return c, nil
}

// plural is n with one or many, as "1 action is" or "2 actions are".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Keys are the single keys the file binds to functions, sorted, which
// alone reach them through client.key.
func (c *Config) Keys() []string {
	var out []string
	for _, b := range c.Bindings {
		if b.Action == Forward && b.Mode == "" && len(b.Keys) == 1 && !slices.Contains(out, b.Keys[0]) {
			out = append(out, b.Keys[0])
		}
	}
	slices.Sort(out)
	return out
}
