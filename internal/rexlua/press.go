package rexlua

import (
	gocontext "context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// layer returns the keymap's layer of what the file bound, removed and
// declared, and how many modes it names.
func (l *layer) layer() (bindings []Binding, removals []Removal, modes []Mode, modeCount int) {
	// A key bound to functions is bound once, where its latest is.
	latest := map[string]*Binding{}
	for _, b := range l.bindings {
		if b.fn != nil {
			latest[strings.Join(b.Keys, " ")] = b
		}
	}
	for _, b := range l.bindings {
		if b.fn == nil {
			bindings = append(bindings, *b)
		} else if latest[strings.Join(b.Keys, " ")] == b {
			fwd := *b
			fwd.Action, fwd.fn = Forward, nil
			bindings = append(bindings, fwd)
		}
	}
	removals = slices.Clone(l.removals)
	names := map[string]bool{}
	for _, m := range l.modes {
		modes = append(modes, *m)
		names[m.Name] = true
	}
	for _, b := range l.bindings {
		if b.Mode != "" {
			names[b.Mode] = true
		}
	}
	for _, r := range l.removals {
		if r.Mode != "" && len(r.Keys) > 0 {
			names[r.Mode] = true
		}
	}
	return bindings, removals, modes, len(names)
}

// Runtime runs the Lua functions a file bound to keys and the actions
// it defines, one at a time, in the state the file loaded in.
type Runtime struct {
	mu sync.Mutex
	L  *lua.LState
	r  *run
	// loaded are the keys bound to a function as the file loaded, which
	// alone reach a function bound later.
	loaded map[string]bool
}

// newRuntime keeps the state of a file that loaded in r, its rex table
// made the one of later, in context later.
func newRuntime(L *lua.LState, r *run, later context) *Runtime {
	r.ctx = later
	L.SetGlobal("rex", r.rexTable(L))
	rt := &Runtime{L: L, r: r, loaded: map[string]bool{}}
	for _, b := range r.keys.bindings {
		if b.fn != nil && b.Mode == "" {
			rt.loaded[strings.Join(b.Keys, " ")] = true
		}
	}
	return rt
}

// close lets the state go, once nothing runs in it.
func (k *Runtime) close() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.r.endWork(0)
	k.L.Close()
	k.L = nil
}

// Press runs the functions bound to keys, each a sequence that may end
// with the key pressed, as the keyboard's layout spells it or by its
// place, the latest bound first, until one returns true, and reports
// whether one did. Each is called as fn(ctx, ev), the tables of the JSON
// objects ctx and ev, its calls reaching host for scope. It fails with
// the first function that raises an error, or that ctx ends while it
// runs.
func (k *Runtime) Press(ctx gocontext.Context, keys [][]string, ctxJSON, evJSON json.RawMessage, host Host, scope Scope) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var fns []*lua.LFunction
	for _, b := range slices.Backward(k.r.keys.bindings) {
		if b.fn != nil && b.Mode == "" && k.loaded[strings.Join(b.Keys, " ")] && slices.ContainsFunc(keys, func(ks []string) bool { return slices.Equal(ks, b.Keys) }) {
			fns = append(fns, b.fn)
		}
	}
	if len(fns) == 0 || k.L == nil {
		return false, nil
	}
	L := k.L
	L.SetContext(ctx)
	defer L.RemoveContext()
	k.r.host, k.r.scope = host, scope
	defer k.r.endWork(0)
	for _, fn := range fns {
		if err := L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}, fromJSON(L, ctxJSON), fromJSON(L, evJSON)); err != nil {
			return false, k.r.luaError(err)
		}
		took := L.Get(-1) == lua.LTrue
		L.Pop(1)
		if took {
			return true, nil
		}
	}
	return false, nil
}

// Act runs the action name for scope, as origin asks, its calls reaching
// host, and returns its result as JSON, nil for none, and the client
// actions it queued. It fails with a *LuaError when the action raises
// one, and when ctx ends while it runs.
// shortcut: an action holds the file's Lua until it returns, so keys bound
// to functions and other actions wait while one waits for rex.exec, and a
// reload waits for it rather than failing it with conflict, as Rex's
// does; run actions in coroutines if a slow action holds keys up.
func (k *Runtime) Act(ctx gocontext.Context, name string, args json.RawMessage, scope Scope, origin string, host Host) (json.RawMessage, []Queued, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	a := k.r.actions.find(name)
	if a == nil || k.L == nil {
		return nil, nil, fmt.Errorf("unknown action %q", name)
	}
	L := k.L
	L.SetContext(ctx)
	defer L.RemoveContext()
	k.r.host = host
	defer k.r.endWork(0)
	res, queued, err := k.r.act(L, a, args, scope, origin)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	if res == lua.LNil || res == lua.LTrue {
		return nil, queued, nil
	}
	b, err := encodeJSON(res, false)
	if err != nil {
		return nil, nil, &LuaError{Message: "the action's result: " + err.Error()}
	}
	return b, queued, nil
}

// Handle runs the handlers rex.on set for the event, for its session,
// their calls reaching host, each for 5 seconds at most, and returns the
// errors they raised.
func (k *Runtime) Handle(e Event, host Host) []error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.L == nil {
		return nil
	}
	L := k.L
	k.r.host, k.r.scope = host, Scope{SessionID: e.SessionID, BlockID: e.BlockID}
	var errs []error
	for _, name := range e.Names {
		for _, fn := range k.r.listeners[name] {
			ctx, cancel := gocontext.WithTimeout(gocontext.Background(), 5*time.Second)
			L.SetContext(ctx)
			c := L.NewTable()
			c.RawSetString("session_id", lua.LString(e.SessionID))
			if e.BlockID != "" {
				c.RawSetString("block_id", lua.LString(e.BlockID))
			}
			if err := L.CallByParam(lua.P{Fn: fn, Protect: true}, c, fromJSON(L, e.Fields)); err != nil {
				errs = append(errs, k.r.luaError(err))
			}
			L.RemoveContext()
			cancel()
			k.r.endWork(0)
		}
	}
	return errs
}

// Listens reports whether the file set handlers with rex.on.
func (k *Runtime) Listens() bool { return k != nil && k.r.nListen > 0 }
