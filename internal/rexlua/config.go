// Package rexlua runs Rex's Lua: the configuration file, init.lua, which
// the server loads and rex config check checks, and, with later units,
// the scripts rex do runs. Lua is Lua 5.1, gopher-lua at the version
// Rex's own binary is built with.
package rexlua

import (
	"bytes"
	gocontext "context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	// Hash is the SHA-256 of the file and of each module it required, in
	// the order they loaded; empty when there is no file.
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
	// Keys runs the functions the file bound to keys, nil when it bound
	// none; Close lets it go.
	Keys *Keys
}

// Close lets go of what the file left running, once no function runs.
func (c *Config) Close() {
	if c.Keys != nil {
		c.Keys.mu.Lock()
		defer c.Keys.mu.Unlock()
		c.Keys.L.Close()
		c.Keys.L = nil
	}
}

// LoadConfig runs the configuration file at path, as it runs while it
// loads, and reports what it found.
func LoadConfig(path string) *Config {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	c := &Config{Path: path}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return c
	}
	c.Exists = true
	src, err := os.ReadFile(path)
	if err != nil {
		c.Failed = true
		c.Diagnostics = append(c.Diagnostics, Diagnostic{Severity: "error", Message: err.Error()})
		return c
	}
	r := &run{ctx: configLoad, main: path, dir: filepath.Dir(path), hash: sha256.New()}
	r.hash.Write(src)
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
		r.diags = append(r.diags, r.errorDiagnostic(err))
	} else if r.handlers > 0 {
		r.warn("", handlersWarning(r.handlers))
	}
	c.Hash, c.Diagnostics = hex.EncodeToString(r.hash.Sum(nil)), r.diags
	c.Bindings, c.Removals, c.Modes, c.ModeCount = r.keys.layer()
	if !slices.ContainsFunc(c.Bindings, func(b Binding) bool { return b.Action == Forward }) {
		L.Close()
		return c
	}
	// The functions run later, where the rex table is the one of the
	// configuration file once it has loaded.
	r.ctx = configLater
	L.SetGlobal("rex", r.rexTable(L))
	c.Keys = &Keys{L: L, r: r, loaded: map[string]bool{}}
	for _, b := range c.Bindings {
		if b.Action == Forward {
			c.Keys.loaded[strings.Join(b.Keys, " ")] = true
		}
	}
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
