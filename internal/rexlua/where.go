package rexlua

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// context is where Lua runs, as Rex's "Where Each Function Works" table
// names the places: the configuration file while it loads and later,
// inside an action, a function bound to a key or an event handler, and
// a script run with rex do, at its top level and later. A client's
// scripts, which client.set_script loads into the server, are two more
// places the table leaves out, which Rex treats as below.
type context int

const (
	configLoad context = iota
	configLater
	scriptLoad
	scriptLater
	clientLoad
	clientLater
	// A Lua module that rex.plugin names, in a process of its own: as it
	// loads, and in the callbacks of its blocks and timers.
	pluginLoad
	pluginLater
)

// rule is what a function does in a context.
type rule uint8

const (
	works rule = iota
	// noEffect accepts the call and does nothing.
	noEffect
	// checked checks the call, as it works, and keeps nothing.
	checked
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
	// loadOnly works while the file loads and raises an error later, a
	// plugin's module having one rex table for both.
	loadOnly
)

// where is Rex's "Where Each Function Works" table: the rule of each
// function of the rex table in each context, in context order, a plugin's
// two in one, as measured on Rex 1.1.0-preview.2. A name
// ending in .* stands for every member of its table. Where Rex's table says
// rex.bind and rex.unbind have no effect in a script, they work on keys of
// the script's own, which reach no keymap: rex.unbind counts what it took
// off them, as Rex's does.
var where = []struct {
	names []string
	rules [7]rule
}{
	{[]string{"bind"}, [7]rule{works, functionsOnly, works, functionsOnly, works, functionsOnly, loadOnly}},
	{[]string{"unbind"}, [7]rule{works, functionsOnly, works, works, works, functionsOnly, works}},
	{[]string{"mode", "bindings", "modes"}, [7]rule{works, raises, works, raises, works, raises, loadOnly}},
	{[]string{"action"}, [7]rule{works, raises, works, raises, works, raises, loadOnly}},
	{[]string{"host"}, [7]rule{works, raises, noEffect, raises, noEffect, raises, missing}},
	{[]string{"set"}, [7]rule{works, raises, checked, raises, noEffect, raises, missing}},
	{[]string{"plugin"}, [7]rule{works, raises, checked, raises, noEffect, raises, missing}},
	{[]string{"plugin.restart"}, [7]rule{fails, works, works, works, works, works, missing}},
	{[]string{"match.*"}, [7]rule{works, works, works, works, works, works, missing}},
	{[]string{"on"}, [7]rule{warns, raises, works, raises, works, raises, loadOnly}},
	{[]string{"call", "session.*", "client.*", "block.call"}, [7]rule{fails, works, works, works, works, works, works}},
	// rex.block fails while the file loads, as Rex's table has it, but
	// checks its argument first, as Rex's does, so its body fails it.
	{[]string{"block"}, [7]rule{works, works, works, works, works, works, works}},
	{[]string{"invoke"}, [7]rule{warns, works, works, works, warns, works, works}},
	// Not in Rex's table: rex.server raises while the file loads, and
	// elsewhere for a server the request did not list.
	{[]string{"server", "servers"}, [7]rule{works, works, works, works, works, works, works}},
	{[]string{"client.queue"}, [7]rule{raises, actionsOnly, works, works, works, actionsOnly, works}},
	{[]string{"exec", "exec.start", "exec.login_path"}, [7]rule{works, works, works, works, missing, missing, works}},
	{[]string{"exec.session", "fs.*"}, [7]rule{works, works, works, works, missing, missing, missing}},
	{[]string{"layout.*", "json.*", "text.*", "log", "lock"}, [7]rule{works, works, works, works, works, works, works}},
	{[]string{"time.*"}, [7]rule{works, works, works, works, missing, missing, works}},
	{[]string{"sleep", "time_left"}, [7]rule{works, works, works, works, missing, missing, works}},
	{[]string{"wait", "stop"}, [7]rule{missing, missing, works, works, missing, missing, missing}},
	{[]string{"every"}, [7]rule{missing, missing, works, works, missing, missing, works}},
	{[]string{"block_type"}, [7]rule{missing, missing, missing, missing, missing, missing, loadOnly}},
	{[]string{"tui.*"}, [7]rule{missing, missing, missing, missing, missing, missing, works}},
	// Not in Rex's table, which calls it Missing in the configuration file.
	{[]string{"after"}, [7]rule{works, works, works, works, missing, missing, works}},
	{[]string{"args", "session_id", "block_id", "client_id"}, [7]rule{missing, missing, works, works, missing, missing, missing}},
	{[]string{"ui.*"}, [7]rule{works, works, works, works, missing, missing, missing}},
	{[]string{"profile.*"}, [7]rule{works, works, works, works, missing, missing, missing}},
}

// bodies are the functions that do each one's work, by name. A function
// without one is left out where it works. rex.match is a table of
// values, made apart.
var bodies = map[string]func(*run, *lua.LState) int{}

// members are the names a table of the rex table whose members where
// names with .* has; for a forwarded table, which has every name, those
// a misspelt one is told of, as Rex's are.
var members = map[string][]string{
	"session": {"view", "list_blocks", "list_clients", "describe_block", "new_window", "new_split", "new_block", "new_layer",
		"close_window", "close_layer", "move_block", "swap_blocks", "detach_block", "float_block", "zoom_block", "resize_pane",
		"resize_layer", "set_layer_state", "raise_layer", "lower_layer", "own_block", "disown_block", "move_window",
		"focus_block", "focus_window", "focus_direction", "focus_next_pane", "focus_previous_pane", "focus_next_window", "focus_previous_window", "set_label",
		"set_window_label", "set_block_label", "attach", "detach", "help"},
	"client":  {"inspect", "set_label", "perform", "undo_close"},
	"text":    {"pad", "truncate", "truncate_left", "width", "wrap"},
	"fs":      {"exists", "home_dir", "list", "mkdir", "read", "realpath", "remove", "script_dir", "stat", "symlink", "write"},
	"time":    {"now", "monotonic", "format", "parse"},
	"profile": {"start", "stop"},
	"tui":     {"style", "field", "text_view"},
}

// forwarded are the tables of rex whose every name calls the server's
// method of that name in the table's, on a server: rex.session's and
// rex.client's.
var forwarded = map[string]func(r *run, L *lua.LState, server, method string) int{}

// run is one run of Lua: a file and the modules it requires, in one
// context, and what it reports.
type run struct {
	ctx context
	// main is the file run first, and dir its directory, where modules
	// are found and from which sources are named.
	main, dir string
	// typed is the main file as typed, when a script was given it, the name
	// of its places in what a script prints.
	typed string
	diags []Diagnostic
	// handlers counts the rex.on handlers the configuration file set
	// while it loaded, which do nothing.
	handlers int
	// keys is what the file binds, removes and declares, and actions the
	// actions it defines.
	keys    layer
	actions actions
	// null and arrayMeta are rex.json.null and the metatable
	// rex.json.array gives, made when first used.
	null      *lua.LUserData
	arrayMeta *lua.LTable
	// settings are the file's calls of rex.set, in order.
	settings []setting
	// hosts are the hosts rex.host declared, in order.
	hosts []DeclaredHost
	// plugins are the block plugins rex.plugin declared, in order, and
	// pluginSources where each name was first used, by an entry with a
	// mistake too; pluginUnnamed is whether one had no readable name.
	plugins       []DeclaredPlugin
	pluginSources map[string]string
	pluginUnnamed bool
	// named keeps the names of files as given in the places it reports,
	// as a script's are, rather than from dir.
	named bool
	// out, when set, is where diagnostics and logs go as they come, as a
	// script's do, rather than to diags.
	out io.Writer
	// logger is where rex.log writes outside a script, nil for nowhere.
	logger *Logger
	// host is what calls reach, scope the session and block they fill
	// in, and origin what started the action that runs.
	host   Host
	scope  Scope
	origin string
	// queued are the client actions the running action queued, nil
	// outside an action; depth how deep actions nest, and base the depth
	// of the running work's own function: 1 for an action, 0 for a key's.
	queued *[]Queued
	depth  int
	base   int
	// files are the names of the chunks that are files, whose directory
	// rex.fs.script_dir tells, and fsWarned the places in them that
	// rex.fs has warned of.
	files    map[string]bool
	fsWarned map[string]bool
	// login finds the login shell's PATH for rex.exec.login_path, nil
	// where the run is not the server's: the PATH it has is then used.
	login LoginPath
	// started are the programs the running work started, which end with
	// it.
	started []*command
	// locks are the names of the locks held, by what holds them, and
	// held those the running work took, which end with it.
	locks map[string]*lockHandle
	held  []*lockHandle
	// script is the script rex do runs, nil for the others.
	script *Script
	// inTimer is whether a timer's callback runs.
	inTimer bool
	// timers are the rex.after timers of the configuration file, which its
	// Runtime runs, and wake tells it of a new one.
	timers []*timer
	wake   chan struct{}
	// listeners are the handlers rex.on set, by event name, in the order
	// they came, nListen of them.
	listeners map[string][]listener
	nListen   int
	// thread is the coroutine of the action or key function that runs,
	// which rex.ui, rex.sleep and rex.exec may yield, asked the question
	// it yields and paused what else it yields to wait for.
	thread *lua.LState
	asked  *asked
	paused *pause
	// types are the block types rex.block_type declared, in order, and
	// plugin the process that runs them, both a plugin's alone.
	types  []*blockType
	selves map[*lua.LTable]*luaBlock // by the self of each
	plugin *luaPlugin
	// L is the run's state, whose profile a call to a server pauses.
	L *lua.LState
}

// state is a Lua state for the run: the standard library, but what would
// start or end programs outside rex.exec, modules from the file's
// directory alone, and the rex table its context has.
func (r *run) state() *lua.LState {
	L := lua.NewState()
	if r.main != "" && r.main != "-e" && r.main != "-" {
		r.file(r.main)
	}
	pkg := L.GetGlobal("package").(*lua.LTable)
	L.SetField(pkg, "path", lua.LString(filepath.Join(r.dir, "?.lua")+";"+filepath.Join(r.dir, "?", "init.lua")))
	L.SetField(pkg, "cpath", lua.LString(""))
	loaders := L.GetField(pkg, "loaders").(*lua.LTable)
	loaders.RawSetInt(2, L.NewFunction(r.loadModule))
	loaders.Append(L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString("Rex looks for modules only where package.path says, never in the working directory or in LUA_PATH. To load modules from another directory, add it to package.path first, for example: package.path = package.path .. \";/path/to/lib/?.lua\""))
		return 1
	}))
	for _, f := range []string{"io.popen", "os.execute"} {
		lib, name, _ := strings.Cut(f, ".")
		L.SetField(L.GetGlobal(lib), name, L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("%s is not available in Rex: use rex.exec{ \"git\", \"status\" }, which takes an argv table and returns stdout, stderr and the exit code", f)
			return 0
		}))
	}
	switch {
	case r.script != nil:
		L.SetField(L.GetGlobal("os"), "exit", L.NewFunction(func(L *lua.LState) int { return r.exit(L, "os.exit") }))
	case r.ctx == pluginLoad:
		r.pluginLibs(L)
	default:
		L.SetField(L.GetGlobal("os"), "exit", L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("os.exit: Lua here cannot end the program it runs in; return, or call error(), instead")
			return 0
		}))
		noStdin(L, "GoRex's configuration")
	}
	// The files dofile and loadfile load are files too.
	for _, name := range []string{"dofile", "loadfile"} {
		if f, ok := L.GetGlobal(name).(*lua.LFunction); ok {
			L.SetGlobal(name, L.NewFunction(func(L *lua.LState) int {
				if file, ok := L.Get(1).(lua.LString); ok {
					r.file(string(file))
				}
				return f.GFunction(L)
			}))
		}
	}
	if r.ctx == clientLoad {
		// A client's scripts run in the server, with none of what reaches
		// its files, programs or the Lua state itself.
		for _, name := range []string{"print", "require", "io", "os", "dofile", "loadfile", "loadstring", "load", "coroutine",
			"debug", "package", "module", "collectgarbage", "newproxy", "gcinfo", "channel", "_printregs"} {
			L.SetGlobal(name, lua.LNil)
		}
	}
	L.SetGlobal("rex", r.rexTable(L))
	r.L = L
	return L
}

// file notes that Lua whose chunk is named name is a file's.
func (r *run) file(name string) {
	if r.files == nil {
		r.files = map[string]bool{}
	}
	r.files[name] = true
}

// noStdin makes what would read stdin fail, as in Rex's configuration
// file, where nothing could answer it, who being what cannot: io.read
// and the stdin file's read and lines while stdin is the input, and io.lines, dofile and loadfile
// given no file.
func noStdin(L *lua.LState, who string) {
	io := L.GetGlobal("io").(*lua.LTable)
	stdin := L.GetField(io, "stdin")
	wrap := func(t *lua.LTable, name string, refuse func(L *lua.LState) bool, why string) {
		// The function's own body, in its own frame with its upvalues,
		// so that its errors name it as before.
		f := L.GetField(t, name).(*lua.LFunction)
		ups := make([]lua.LValue, len(f.Upvalues))
		for i, u := range f.Upvalues {
			ups[i] = u.Value()
		}
		L.SetField(t, name, L.NewClosure(func(L *lua.LState) int {
			if refuse(L) {
				L.RaiseError("%s", why)
			}
			return f.GFunction(L)
		}, ups...))
	}
	isStdin := func(L *lua.LState) bool { return L.Get(1) == stdin }
	noArgs := func(L *lua.LState) bool { return L.GetTop() == 0 }
	inputIsStdin := func(L *lua.LState) bool {
		L.Push(L.GetField(io, "input"))
		L.Call(0, 1)
		in := L.Get(-1)
		L.Pop(1)
		return in == stdin
	}
	needFile := who + " cannot read stdin, so name a file"
	if who == "" { // a module's process, of which Rex says it so
		who = "this script"
		needFile = "a file name is required, because this script cannot read stdin"
	}
	methods := L.GetField(L.GetMetatable(stdin), "__index").(*lua.LTable)
	wrap(methods, "read", isStdin, "io.stdin:read: "+who+" cannot read stdin")
	wrap(methods, "lines", isStdin, "io.stdin:lines: "+who+" cannot read stdin")
	wrap(io, "read", inputIsStdin, "io.read: "+who+" cannot read stdin, so open a file with io.open or io.input first")
	wrap(io, "lines", noArgs, "io.lines: "+needFile)
	wrap(L.G.Global, "dofile", func(L *lua.LState) bool { return L.Get(1) == lua.LNil }, "dofile: "+needFile)
	wrap(L.G.Global, "loadfile", noArgs, "loadfile: "+needFile)
}

// loadModule is require's loader of Lua files: package.path's, as
// gopher-lua's.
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
		r.file(file)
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
		ru := row.rules[min(r.ctx, pluginLoad)]
		for _, name := range row.names {
			if base, ok := strings.CutSuffix(name, ".*"); ok {
				if base == "match" && ru != missing {
					L.SetField(rex, "match", r.matchTable(L))
					continue
				}
				if ru != missing && len(members[base]) > 0 {
					r.membersOf(L, tableAt(L, rex, base), base, ru)
				}
				continue
			}
			if value, ok := values[name]; ok {
				if ru != missing && r.script != nil {
					L.SetField(rex, name, value(r.script, L))
				}
				continue
			}
			if fn := r.function(L, "rex."+name, ru); fn != nil {
				path := strings.Split(name, ".")
				parent, last := tableAt(L, rex, strings.Join(path[:len(path)-1], ".")), path[len(path)-1]
				if t, ok := L.GetField(parent, last).(*lua.LTable); ok {
					callable(L, t, fn)
					continue
				}
				// rex.lock is a table, with no members, that is called.
				if name == "lock" {
					t := L.NewTable()
					callable(L, t, fn)
					fn = t
				}
				L.SetField(parent, last, fn)
			}
		}
	}
	if j, ok := L.GetField(rex, "json").(*lua.LTable); ok {
		j.RawSetString("null", r.jsonNull(L))
	}
	return rex
}

// values are the members of the rex table that are values, not
// functions: a script's.
var values = map[string]func(*Script, *lua.LState) lua.LValue{
	"args": func(s *Script, L *lua.LState) lua.LValue {
		t, ok := fromJSON(L, s.opts.Args).(*lua.LTable)
		if !ok {
			return L.NewTable()
		}
		return t
	},
	"session_id": func(s *Script, L *lua.LState) lua.LValue { return orNil(s.opts.SessionID) },
	"block_id":   func(s *Script, L *lua.LState) lua.LValue { return orNil(s.opts.BlockID) },
	"client_id":  func(s *Script, L *lua.LState) lua.LValue { return orNil(s.opts.ClientID) },
}

func orNil(s string) lua.LValue {
	if s == "" {
		return lua.LNil
	}
	return lua.LString(s)
}

// callable makes a table that holds other functions callable as fn, a Go
// function, too, as rex.exec is, which holds rex.exec.start. The call
// runs fn's body itself, no Go function on the way, so that an action
// can pause in it.
func callable(L *lua.LState, t *lua.LTable, fn lua.LValue) {
	f, ok := fn.(*lua.LFunction)
	if !ok || f.GFunction == nil {
		panic(fmt.Sprintf("callable: %v is not a Go function", fn))
	}
	meta := L.NewTable()
	L.SetField(meta, "__call", L.NewFunction(func(L *lua.LState) int {
		L.Remove(1)
		return f.GFunction(L)
	}))
	L.SetMetatable(t, meta)
}

// membersOf gives the table t, rex's table named base, its members, each
// with the rule ru.
func (r *run) membersOf(L *lua.LState, t *lua.LTable, base string, ru rule) {
	if call := forwarded[base]; call != nil {
		r.forward(L, t, base, ru, func(L *lua.LState, m string) int { return call(r, L, r.scope.Server, m) })
		return
	}
	for _, key := range members[base] {
		if fn := r.function(L, "rex."+base+"."+key, ru); fn != nil {
			L.SetField(t, key, fn)
		}
	}
}

// tableAt returns the table of rex at a dotted path, made as needed.
func tableAt(L *lua.LState, rex *lua.LTable, path string) *lua.LTable {
	t := rex
	for _, name := range strings.Split(path, ".") {
		if name == "" {
			continue
		}
		existing := L.GetField(t, name)
		next, ok := existing.(*lua.LTable)
		if !ok {
			next = L.NewTable()
			if fn, isFn := existing.(*lua.LFunction); isFn {
				callable(L, next, fn)
			}
			L.SetField(t, name, next)
		}
		t = next
	}
	return t
}

// forward makes t, rex's table named base, give each name asked of it a
// function calling call with that name, as the rule ru has it, kept in
// t once made, as Rex's are.
func (r *run) forward(L *lua.LState, t *lua.LTable, base string, ru rule, call func(L *lua.LState, method string) int) {
	meta := L.NewTable()
	L.SetField(meta, "__index", L.NewFunction(func(L *lua.LState) int {
		key, ok := L.Get(2).(lua.LString)
		if !ok {
			L.Push(lua.LNil)
			return 1
		}
		fn := r.ruled(L, "rex."+base+"."+string(key), ru, func(r *run, L *lua.LState) int { return call(L, string(key)) })
		L.RawSet(t, key, fn)
		L.Push(fn)
		return 1
	}))
	L.SetMetatable(t, meta)
}

// function is the function named name as the rule ru has it, or nil
// where the name is nil: missing, or working with no body yet.
func (r *run) function(L *lua.LState, name string, ru rule) lua.LValue {
	return r.ruled(L, name, ru, bodies[name])
}

// ruled is the function named name, whose work body does, as the rule
// ru has it, or nil where the name is nil.
func (r *run) ruled(L *lua.LState, name string, ru rule, body func(*run, *lua.LState) int) lua.LValue {
	switch ru {
	case works, functionsOnly, actionsOnly:
		if body != nil {
			return L.NewFunction(func(L *lua.LState) int { return body(r, L) })
		}
		return nil
	case loadOnly:
		return L.NewFunction(func(L *lua.LState) int {
			if r.ctx != pluginLoad {
				L.RaiseError("%s: %s", name, raisedLater[name])
			}
			return body(r, L)
		})
	case checked:
		return L.NewFunction(func(L *lua.LState) int {
			settings, plugins := len(r.settings), len(r.plugins)
			defer func() { r.settings, r.plugins = r.settings[:settings], r.plugins[:plugins] }()
			return body(r, L)
		})
	case noEffect:
		return L.NewFunction(func(*lua.LState) int { return 0 })
	case warns:
		return L.NewFunction(func(L *lua.LState) int { return r.warning(L, name) })
	case fails:
		return L.NewFunction(func(L *lua.LState) int { return r.cannotCall(L, name) })
	case raises:
		return L.NewFunction(func(L *lua.LState) int {
			why := raised[r.ctx]
			if later, ok := raisedLater[name]; ok && r.ctx == configLater {
				why = later
			}
			L.RaiseError("%s: %s", name, why)
			return 0
		})
	}
	return nil
}

// cannotCall is what the function named name does where it fails: it
// warns, and gives nil and why.
func (r *run) cannotCall(L *lua.LState, name string) int {
	msg := "nothing can be called while the configuration file loads, as no client is asking; call it from an action"
	r.warn(r.where(L), name+": "+msg)
	L.Push(lua.LNil)
	L.Push(lua.LString(msg))
	return 2
}

// raised is why a function raises an error in each context.
var raised = [6]string{
	configLoad:  "there is no client to ask while the configuration file loads, as nothing is being invoked",
	configLater: "this works only while the file loads",
	scriptLater: "this works only while the script first runs",
	clientLater: "this works only while the scripts load",
}

// raisedLater is why those that raise do once the configuration file has
// loaded, as Rex words each.
var raisedLater = map[string]string{
	"rex.block_type": "a block type is declared when the file loads and cannot be added while it runs",
	"rex.bind":       "a binding to an action is read when the file loads and cannot be added while it runs",
	"rex.mode":       "a mode is declared when the file loads and cannot be declared while it runs",
	"rex.bindings":   "bindings are listed while the file loads and cannot be listed while it runs",
	"rex.modes":      "modes are listed while the file loads and cannot be listed while it runs",
	"rex.action":     "an action is defined when the file loads and cannot be added while it runs",
	"rex.host":       "hosts can only be declared while the file loads",
	"rex.plugin":     "plugins can only be declared while the file loads",
	"rex.set":        "settings can only be set while the file loads",
	"rex.on":         "handlers are registered while the script loads",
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
	r.report(Diagnostic{Severity: "warning", Source: source, Message: msg})
}

// report reports a diagnostic: printed as it comes in a script, kept
// for the file's report otherwise.
func (r *run) report(d Diagnostic) {
	if r.plugin != nil {
		r.plugin.report(d)
		return
	}
	if r.out == nil {
		r.diags = append(r.diags, d)
		return
	}
	d.Source, d.Message = r.typedName(d.Source), r.typedName(d.Message)
	if d.Source != "" {
		fmt.Fprintf(r.out, "%s %s: %s\n", d.Severity, d.Source, d.Message)
	} else {
		fmt.Fprintf(r.out, "%s: %s\n", d.Severity, d.Message)
	}
}

// typedName is text with the main file, where it names a place, as typed.
func (r *run) typedName(text string) string {
	if r.typed == "" {
		return text
	}
	return strings.ReplaceAll(text, r.main+":", r.typed+":")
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
	if rel, err := filepath.Rel(r.dir, file); err == nil && !r.named && !strings.HasPrefix(rel, "..") {
		file = rel
	}
	return file + ":" + line
}
