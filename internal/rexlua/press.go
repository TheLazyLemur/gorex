package rexlua

import (
	gocontext "context"
	"encoding/json"
	"slices"
	"strings"
	"sync"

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

// Keys runs the Lua functions the configuration file bound to keys, one
// at a time, in the state the file loaded in.
type Keys struct {
	mu sync.Mutex
	L  *lua.LState
	r  *run
	// loaded are the keys bound to a function as the file loaded, which
	// alone reach a function bound later.
	loaded map[string]bool
}

// Press runs the functions bound to keys, each a sequence that may end
// with the key pressed, as the keyboard's layout spells it or by its
// place, the latest bound first, until one returns true, and reports
// whether one did. Each is called as fn(ctx, ev), the tables of the JSON
// objects ctx and ev. It fails with the first function that raises an
// error, or that ctx ends while it runs.
func (k *Keys) Press(ctx gocontext.Context, keys [][]string, ctxJSON, evJSON json.RawMessage) (bool, error) {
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
	for _, fn := range fns {
		if err := L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}, fromJSON(L, ctxJSON), fromJSON(L, evJSON)); err != nil {
			return false, err
		}
		took := L.Get(-1) == lua.LTrue
		L.Pop(1)
		if took {
			return true, nil
		}
	}
	return false, nil
}
