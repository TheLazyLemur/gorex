package rexlua

import (
	"bytes"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// context is where Lua runs, as Rex's "Where Each Function Works" table
// names the places: the configuration file while it loads and later,
// inside an action, a function bound to a key or an event handler, and
// a script run with rex do, at its top level and later.
type context int

const (
	configLoad context = iota
	configLater
	scriptLoad
	scriptLater
)

// rule is what a function does in a context.
type rule uint8

const (
	works rule = iota
	// noEffect accepts the call and does nothing.
	noEffect
	// warns accepts the call with a warning and does nothing.
	warns
	// fails returns nil and an error message, with a warning.
	fails
	// raises raises an error.
	raises
	// missing leaves the name nil.
	missing
	// functionsOnly works for a key bound to a Lua function alone.
	functionsOnly
	// actionsOnly works inside an action alone.
	actionsOnly
)

// where is Rex's "Where Each Function Works" table: the rule of each
// function of the rex table in each context, in context order. A name
// ending in .* stands for every member of its table.
var where = []struct {
	names []string
	rules [4]rule
}{
	{[]string{"bind", "unbind"}, [4]rule{works, functionsOnly, noEffect, noEffect}},
	{[]string{"mode", "bindings", "modes"}, [4]rule{works, raises, noEffect, raises}},
	{[]string{"action"}, [4]rule{works, raises, works, raises}},
	{[]string{"host"}, [4]rule{works, raises, noEffect, raises}},
	{[]string{"set"}, [4]rule{works, raises, noEffect, raises}},
	{[]string{"match.*"}, [4]rule{works, works, works, works}},
	{[]string{"on"}, [4]rule{warns, raises, works, raises}},
	{[]string{"call", "session.*", "block.call"}, [4]rule{fails, works, works, works}},
	{[]string{"invoke"}, [4]rule{warns, works, works, works}},
	{[]string{"client.queue"}, [4]rule{raises, actionsOnly, works, works}},
	{[]string{"exec", "exec.start"}, [4]rule{works, works, works, works}},
	{[]string{"layout.*", "json.*", "log"}, [4]rule{works, works, works, works}},
	{[]string{"sleep", "wait", "stop", "after", "every"}, [4]rule{missing, missing, works, works}},
	{[]string{"args", "session_id", "block_id"}, [4]rule{missing, missing, works, works}},
}

// bodies are the functions that do each one's work, by name. A function
// without one is left out where it works: actions, scripts, calls,
// events, timers, exec, layout, json and log come with unit 3.4, set and
// match with phase 5's Program Resume, and host with phase 6's hosts.
var bodies = map[string]func(*run, *lua.LState) int{}

// members are the names a table of the rex table whose members where
// names with .* has: the session methods rex.session calls.
var members = map[string][]string{
	"session": {"view", "list_blocks", "list_clients", "describe_block", "new_window", "new_split", "new_block", "new_layer",
		"close_window", "close_layer", "move_block", "swap_blocks", "detach_block", "float_block", "zoom_block", "resize_pane",
		"resize_layer", "raise_layer", "lower_layer", "move_window", "focus_block", "focus_window", "focus_direction",
		"focus_next_pane", "focus_previous_pane", "focus_next_window", "focus_previous_window", "set_label",
		"set_window_label", "set_block_label", "attach", "detach", "help"},
}

// run is one run of Lua: a file and the modules it requires, in one
// context, and what it reports.
type run struct {
	ctx context
	// main is the file run first, and dir its directory, where modules
	// are found and from which sources are named.
	main, dir string
	hash      hash.Hash
	diags     []Diagnostic
	// handlers counts the rex.on handlers the configuration file set
	// while it loaded, which do nothing.
	handlers int
	// keys is what the file binds, removes and declares.
	keys layer
}

// state is a Lua state for the run: the standard library, but what would
// start or end programs outside rex.exec, modules from the file's
// directory alone, and the rex table its context has.
func (r *run) state() *lua.LState {
	L := lua.NewState()
	pkg := L.GetGlobal("package").(*lua.LTable)
	L.SetField(pkg, "path", lua.LString(filepath.Join(r.dir, "?.lua")+";"+filepath.Join(r.dir, "?", "init.lua")))
	L.SetField(pkg, "cpath", lua.LString(""))
	loaders := L.GetField(pkg, "loaders").(*lua.LTable)
	loaders.RawSetInt(2, L.NewFunction(r.loadModule))
	loaders.Append(L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString("modules are found where package.path says alone, never in the working directory or LUA_PATH: add a directory to package.path to load modules from it"))
		return 1
	}))
	for _, f := range []string{"io.popen", "os.execute"} {
		lib, name, _ := strings.Cut(f, ".")
		L.SetField(L.GetGlobal(lib), name, L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("%s is not available: run programs with rex.exec, which takes the program and its arguments as a table, as rex.exec{ \"git\", \"status\" }", f)
			return 0
		}))
	}
	L.SetField(L.GetGlobal("os"), "exit", L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("os.exit: Lua here cannot end the program it runs in; return, or call error(), instead")
		return 0
	}))
	L.SetGlobal("rex", r.rexTable(L))
	return L
}

// loadModule is require's loader of Lua files: package.path's, as
// gopher-lua's, with each module it loads counted in the hash.
func (r *run) loadModule(L *lua.LState) int {
	name := L.CheckString(1)
	path, ok := L.GetField(L.GetGlobal("package"), "path").(lua.LString)
	if !ok {
		L.RaiseError("package.path must be a string")
	}
	var tried []string
	for _, pattern := range strings.Split(string(path), ";") {
		file := strings.ReplaceAll(pattern, "?", strings.ReplaceAll(name, ".", string(os.PathSeparator)))
		if _, err := os.Stat(file); err != nil {
			tried = append(tried, err.Error())
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			L.RaiseError("%s", err)
		}
		fn, err := L.Load(bytes.NewReader(src), file)
		if err != nil {
			L.RaiseError("%s", err)
		}
		r.hash.Write(src)
		L.Push(fn)
		return 1
	}
	L.Push(lua.LString(strings.Join(tried, "\n\t")))
	return 1
}

// rexTable is the rex table of the run's context: each function as
// where's rule for the context has it.
func (r *run) rexTable(L *lua.LState) *lua.LTable {
	rex := L.NewTable()
	for _, row := range where {
		ru := row.rules[r.ctx]
		for _, name := range row.names {
			if base, ok := strings.CutSuffix(name, ".*"); ok {
				if r.function(L, "rex."+base+".", ru) != nil {
					r.membersOf(L, tableAt(L, rex, base), base, ru)
				}
				continue
			}
			if fn := r.function(L, "rex."+name, ru); fn != nil {
				path := strings.Split(name, ".")
				L.SetField(tableAt(L, rex, strings.Join(path[:len(path)-1], ".")), path[len(path)-1], fn)
			}
		}
	}
	return rex
}

// membersOf gives the table t, rex's table named base, its members as
// they are asked for, each with the rule ru.
func (r *run) membersOf(L *lua.LState, t *lua.LTable, base string, ru rule) {
	mt := L.NewTable()
	L.SetField(mt, "__index", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		if !slices.Contains(members[base], key) {
			L.Push(lua.LNil)
			return 1
		}
		fn := r.function(L, "rex."+base+"."+key, ru)
		L.RawSet(t, lua.LString(key), fn)
		L.Push(fn)
		return 1
	}))
	L.SetMetatable(t, mt)
}

// tableAt returns the table of rex at a dotted path, made as needed.
func tableAt(L *lua.LState, rex *lua.LTable, path string) *lua.LTable {
	t := rex
	for _, name := range strings.Split(path, ".") {
		if name == "" {
			continue
		}
		next, ok := L.GetField(t, name).(*lua.LTable)
		if !ok {
			next = L.NewTable()
			L.SetField(t, name, next)
		}
		t = next
	}
	return t
}

// function is the function named name as the rule ru has it, or nil
// where the name is nil: missing, or working with no body yet.
func (r *run) function(L *lua.LState, name string, ru rule) lua.LValue {
	switch ru {
	case works, functionsOnly, actionsOnly:
		if body := bodies[name]; body != nil {
			return L.NewFunction(func(L *lua.LState) int { return body(r, L) })
		}
		return nil
	case noEffect:
		return L.NewFunction(func(*lua.LState) int { return 0 })
	case warns:
		return L.NewFunction(func(L *lua.LState) int { return r.warning(L, name) })
	case fails:
		return L.NewFunction(func(L *lua.LState) int {
			msg := "nothing can be called while the configuration file loads, as no client is asking; call it from an action"
			r.warn(r.where(L), name+": "+msg)
			L.Push(lua.LNil)
			L.Push(lua.LString(msg))
			return 2
		})
	case raises:
		return L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("%s: %s", name, raised[r.ctx])
			return 0
		})
	}
	return nil
}

// raised is why a function raises an error in each context.
var raised = [4]string{
	configLoad:  "there is no client to ask while the configuration file loads, as nothing is being invoked",
	configLater: "this works only while the configuration file loads",
	scriptLater: "this works only while the script first runs",
}

// warning is what a function that warns does: rex.on counts a handler
// for a warning at the end of the file, and rex.invoke warns and fails.
func (r *run) warning(L *lua.LState, name string) int {
	if name == "rex.on" {
		r.handlers++
		return 0
	}
	msg := fmt.Sprintf("%q cannot run while the file loads, only once it has loaded", L.CheckString(1))
	r.warn(r.where(L), name+": "+msg)
	L.Push(lua.LNil)
	L.Push(lua.LString(msg))
	return 2
}

// handlersWarning says that n rex.on handlers do nothing.
func handlersWarning(n int) string {
	if n == 1 {
		return "1 rex.on handler is set here, and does nothing: handlers run in scripts alone"
	}
	return fmt.Sprintf("%d rex.on handlers are set here, and do nothing: handlers run in scripts alone", n)
}

// warn reports a warning at source.
func (r *run) warn(source, msg string) {
	r.diags = append(r.diags, Diagnostic{Severity: "warning", Source: source, Message: msg})
}

// where is the source of the Lua code that called the running function.
func (r *run) where(L *lua.LState) string {
	w := luaWhere(L)
	i := strings.LastIndexByte(w, ':')
	if i < 0 {
		return ""
	}
	return r.source(w[:i], w[i+1:])
}

// luaWhere is the file and line of the Lua code nearest the running
// function on the stack, past a Go function such as pcall that called it.
func luaWhere(L *lua.LState) string {
	for level := 1; ; level++ {
		if _, ok := L.GetStack(level); !ok {
			return ""
		}
		if w := strings.TrimSuffix(L.Where(level), ":"); w != "" && !strings.HasPrefix(w, "[G]") {
			return w
		}
	}
}

// source is a file and line as a diagnostic names them: the file from
// the run's directory, as keys.lua:3.
func (r *run) source(file, line string) string {
	if rel, err := filepath.Rel(r.dir, file); err == nil && !strings.HasPrefix(rel, "..") {
		file = rel
	}
	return file + ":" + line
}
