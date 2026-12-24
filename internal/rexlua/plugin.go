package rexlua

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// DeclaredPlugin is a block plugin rex.plugin declares. Command, Env and
// Settings may hold secrets: they go to the plugin alone, never into a
// report, a log or an API answer.
type DeclaredPlugin struct {
	Name string
	// Command is the program, an absolute path, and its arguments; empty
	// for a plugin written in Lua, whose Module is in ModuleFile.
	Command            []string
	Module, ModuleFile string
	// ModuleRoot is the directory the module was found in, and ModuleSum
	// changes with the Lua files that come with it.
	ModuleRoot, ModuleSum string
	// Env is NAME=value pairs, sorted.
	Env []string
	// Settings is a JSON value, nil when the entry has none.
	Settings json.RawMessage
	Enabled  bool
	// Source is where it was declared, as init.lua:3.
	Source string
}

func init() {
	bodies["rex.plugin"] = (*run).declarePlugin
	bodies["rex.plugin.restart"] = (*run).restartPlugin
}

// pluginMembers are the members rex.plugin takes.
var pluginMembers = []string{"command", "enabled", "env", "module", "name", "settings"}

// declarePlugin is rex.plugin{ ... }: an entry with a mistake in it is left
// out with a warning at its line, in Rex's words, and the server keeps the
// plugin it names as it was. One whose name cannot be read could be any
// plugin's, so the server then removes none.
func (r *run) declarePlugin(L *lua.LState) int {
	source := r.where(L)
	t, ok := L.Get(1).(*lua.LTable)
	kept := " and no plugin is removed until it is fixed"
	ignored := func(format string, args ...any) int {
		r.warn(source, "rex.plugin: "+fmt.Sprintf(format, args...)+", so this entry is ignored"+kept)
		return 0
	}
	if !ok {
		r.pluginUnnamed = true
		return ignored("expected a table, got %s", L.Get(1).Type())
	}
	name, nameErr := pluginName(t.RawGetString("name"))
	switch {
	case name == "":
		r.pluginUnnamed = true
	default:
		if nameErr != "" {
			kept = ""
		}
		if at, ok := r.pluginSources[name]; ok {
			r.warn(source, fmt.Sprintf("rex.plugin: the entry at %s already uses the name %q, so this entry is ignored", at, name))
			return 0
		}
		if r.pluginSources == nil {
			r.pluginSources = map[string]string{}
		}
		r.pluginSources[name] = source
		if nameErr == "" {
			kept = fmt.Sprintf(" and plugin %q is kept as it was", name)
		}
	}
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		if m := k.String(); k.Type() != lua.LTString || !slices.Contains(pluginMembers, m) {
			unknown = append(unknown, m)
		}
	})
	p := DeclaredPlugin{Name: name, Enabled: true, Source: source}
	var why string
	switch {
	case len(unknown) > 0:
		why = fmt.Sprintf("unknown member %q, which this version of Rex does not know (the file may be meant for a different version of Rex)", slices.Min(unknown))
	case nameErr != "":
		why = nameErr
	default:
		why = r.pluginEntry(t, &p)
	}
	if why != "" {
		return ignored("%s", why)
	}
	r.plugins = append(r.plugins, p)
	return 0
}

// pluginName is an entry's name and what is wrong with it, the name empty
// when it cannot be read.
func pluginName(v lua.LValue) (name, wrong string) {
	switch v := v.(type) {
	case *lua.LNilType:
		return "", `member "name" is required`
	case lua.LString:
		name = string(v)
	default:
		return "", fmt.Sprintf(`member "name" must be a string, got %s`, v.Type())
	}
	const ends = "abcdefghijklmnopqrstuvwxyz0123456789"
	switch {
	case name == "":
		return "", `member "name": the name is empty`
	case len(name) > 64:
		return name, fmt.Sprintf(`member "name": %q is longer than 64 bytes`, name)
	case strings.Trim(name, ends+".-_") != "" || !strings.Contains(ends, name[:1]) || !strings.Contains(ends, name[len(name)-1:]):
		return name, fmt.Sprintf(`member "name": %q must use only lowercase letters, digits, '.', '-', and '_', and start and end with a letter or digit`, name)
	}
	return name, ""
}

// pluginEntry reads what an entry says besides its name into p, or says
// what is wrong with it.
func (r *run) pluginEntry(t *lua.LTable, p *DeclaredPlugin) string {
	command, module := t.RawGetString("command"), t.RawGetString("module")
	var why string
	switch {
	case command == lua.LNil && module == lua.LNil:
		why = `member "command" or "module" is required`
	case command != lua.LNil && module.Type() == lua.LTString:
		why = `members "command" and "module" cannot both be set. An entry runs a program with command, or a Lua module with module`
	case module == lua.LNil:
		p.Command, why = pluginCommand(command)
	default:
		why = r.pluginModule(module, p)
	}
	if why == "" {
		p.Env, why = pluginEnv(t.RawGetString("env"))
	}
	if why != "" {
		return why
	}
	switch v := t.RawGetString("settings").(type) {
	case *lua.LNilType:
	case *lua.LTable:
		b, err := encodeJSON(v, false)
		if err != nil {
			return fmt.Sprintf(`member "settings" may only hold tables, strings, finite numbers and booleans (%v)`, err)
		}
		p.Settings = b
	default:
		return fmt.Sprintf(`member "settings" must be a table, got %s`, v.Type())
	}
	switch v := t.RawGetString("enabled").(type) {
	case *lua.LNilType:
	case lua.LBool:
		p.Enabled = bool(v)
	default:
		return fmt.Sprintf(`member "enabled" must be a boolean, got %s`, v.Type())
	}
	return ""
}

func pluginCommand(v lua.LValue) (command []string, wrong string) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return nil, fmt.Sprintf(`member "command" must be a list of strings, got %s`, v.Type())
	}
	members := 0
	t.ForEach(func(_, _ lua.LValue) { members++ })
	for i := 1; i <= members; i++ {
		switch v := t.RawGetInt(i).(type) {
		case *lua.LNilType:
			return nil, `member "command" must be a list of strings, not a table with names`
		case lua.LString:
			if strings.ContainsRune(string(v), 0) {
				return nil, fmt.Sprintf(`member "command" item %d holds a NUL byte`, i)
			}
			command = append(command, string(v))
		default:
			return nil, fmt.Sprintf(`member "command" item %d must be a string, got %s`, i, v.Type())
		}
	}
	switch {
	case len(command) == 0:
		return nil, `member "command" is empty, but it needs at least the program`
	case strings.HasPrefix(command[0], "~"):
		return nil, fmt.Sprintf(`member "command": the program %q must be an absolute path. Rex does not expand "~" in a plugin's program`, command[0])
	case !filepath.IsAbs(command[0]):
		return nil, fmt.Sprintf(`member "command": the program %q must be an absolute path. Rex does not search PATH for a plugin's program`, command[0])
	}
	return command, ""
}

// pluginModule finds a Lua module by package.path, through absolute
// patterns alone, as the server's directory is not the file's, and checks
// that it compiles, without running it, as every Lua file of a directory it
// has of its own.
func (r *run) pluginModule(v lua.LValue, p *DeclaredPlugin) (wrong string) {
	s, ok := v.(lua.LString)
	if !ok {
		return fmt.Sprintf(`member "module" must be a string, got %s`, v.Type())
	}
	module := string(s)
	if module == "" {
		return `member "module" must not be empty`
	}
	if strings.ContainsAny(module, "/\\\x00") || slices.Contains(strings.Split(module, "."), "") {
		return fmt.Sprintf(`member "module": %q is not a Lua module name, which is parts separated by dots, as in "factory.blocks"`, module)
	}
	var path lua.LString
	if p, ok := r.L.GetGlobal("package").(*lua.LTable); ok {
		path, _ = p.RawGetString("path").(lua.LString)
	}
	var tried []string
	for _, pattern := range strings.Split(string(path), ";") {
		root, _, ok := strings.Cut(pattern, "?")
		if !ok {
			continue
		}
		file := strings.ReplaceAll(pattern, "?", strings.ReplaceAll(module, ".", string(os.PathSeparator)))
		if fi, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) || err == nil && fi.IsDir() {
			tried = append(tried, file)
			continue
		}
		if !filepath.IsAbs(file) {
			return fmt.Sprintf(`member "module": %q was found as %s, through the package.path pattern %q, which is not an absolute path`, module, file, pattern)
		}
		p.Module, p.ModuleFile, p.ModuleRoot = module, filepath.Clean(file), filepath.Dir(root+"x")
		if !os.IsPathSeparator(root[len(root)-1]) { // such as /x/pre_?.lua, whose modules Rex does not check
			return ""
		}
		files := []string{file[len(root):]}
		if dir, _, ok := strings.Cut(files[0], string(os.PathSeparator)); ok {
			files = luaFiles(root, dir, nil)
		}
		sum := sha256.New()
		for _, name := range files {
			if wrong := checkModuleFile(root, name, sum); wrong != "" {
				return `member "module": ` + wrong
			}
		}
		p.ModuleSum = hex.EncodeToString(sum.Sum(nil))
		return ""
	}
	if tried == nil {
		return fmt.Sprintf(`member "module": %q cannot be found, because package.path has no pattern to look in`, module)
	}
	return fmt.Sprintf(`member "module": %q cannot be found. Rex tried %s`, module, strings.Join(tried, ", "))
}

// luaFiles are the Lua files in the directory dir of root and those below
// it, hidden ones and those behind links too, sorted by their names from
// root. in are the directories that lead to it, so that a link to one of
// them ends there.
func luaFiles(root, dir string, in []fs.FileInfo) (files []string) {
	at, err := os.Stat(filepath.Join(root, dir))
	if err != nil || slices.ContainsFunc(in, func(d fs.FileInfo) bool { return os.SameFile(d, at) }) {
		return nil
	}
	in = append(slices.Clip(in), at)
	entries, _ := os.ReadDir(filepath.Join(root, dir))
	for _, e := range entries {
		name := filepath.Join(dir, e.Name())
		fi, err := os.Stat(filepath.Join(root, name))
		switch {
		case err != nil: // such as a link to nothing
		case fi.IsDir():
			files = append(files, luaFiles(root, name, in)...)
		case fi.Mode().IsRegular() && strings.HasSuffix(name, ".lua"):
			files = append(files, name)
		}
	}
	return files
}

// checkModuleFile is what is wrong with the Lua file name of root, if
// anything, and adds the file to sum.
func checkModuleFile(root, name string, sum io.Writer) (wrong string) {
	path := filepath.Join(root, name)
	fi, err := os.Stat(path)
	var src []byte
	switch {
	case err == nil && !fi.Mode().IsRegular() && !fi.IsDir(): // a pipe would be read for ever
		err = errors.New("it is not a file")
	case err == nil:
		src, err = os.ReadFile(path)
	}
	if err != nil {
		return fmt.Sprintf("cannot read %s: %v", name, err)
	}
	fmt.Fprintf(sum, "%q %d %d ", name, len(src), fi.ModTime().UnixNano())
	sum.Write(src)
	if bytes.HasPrefix(src, []byte("#")) { // such as #!/usr/bin/env lua
		src = append([]byte("--"), src...)
	}
	chunk, err := parse.Parse(bytes.NewReader(src), name)
	does := "parse"
	if err == nil {
		does = "compile"
		_, err = lua.Compile(chunk, name)
	}
	if err != nil {
		return fmt.Sprintf("%s does not %s: %s", name, does, strings.Join(strings.Fields(err.Error()), " "))
	}
	return ""
}

func pluginEnv(v lua.LValue) (env []string, wrong string) {
	if v == lua.LNil {
		return nil, ""
	}
	t, ok := v.(*lua.LTable)
	if !ok {
		return nil, fmt.Sprintf(`member "env" must be a table of strings, got %s`, v.Type())
	}
	var wrongs []string // the least is told, so that each load tells the same
	t.ForEach(func(k, v lua.LValue) {
		name, ok := k.(lua.LString)
		value, isString := v.(lua.LString)
		switch {
		case !ok:
			wrongs = append(wrongs, fmt.Sprintf(`member "env" must map names to strings, as in env = { NAME = "value" }, but has the key %s`, k))
		case name == "" || strings.ContainsAny(string(name), "=\x00"):
			wrongs = append(wrongs, fmt.Sprintf(`member "env" has the name %q, which is not a valid environment variable name`, string(name)))
		case !isString:
			wrongs = append(wrongs, fmt.Sprintf(`member "env" value of %q must be a string, got %s`, string(name), v.Type()))
		case strings.ContainsRune(string(value), 0):
			wrongs = append(wrongs, fmt.Sprintf(`member "env" value of %q holds a NUL byte`, string(name)))
		default:
			env = append(env, string(name)+"="+string(value))
		}
	})
	if len(wrongs) > 0 {
		return nil, slices.Min(wrongs)
	}
	slices.Sort(env)
	return env, ""
}

// restartPlugin is rex.plugin.restart(name), which gives nil and why when
// the server refuses.
func (r *run) restartPlugin(L *lua.LState) int {
	return r.send(L, r.scope.Server, "rex.plugin.restart", "server.plugin_restart", map[string]string{"name": L.CheckString(1)})
}
