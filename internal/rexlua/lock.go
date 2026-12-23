package rexlua

import (
	"slices"

	lua "github.com/yuin/gopher-lua"
)

// rex.lock(name) is a try-lock shared by everything that runs in the
// run's Lua: it gives a lock, or nil and "busy" while another holds the
// name. A lock lasts until its release or until the work that took it
// ends.

func init() {
	bodies["rex.lock"] = (*run).lock
}

// lockHandle is a lock rex.lock gave, held until released.
type lockHandle struct {
	name string
	held bool
}

func (r *run) lock(L *lua.LState) int {
	name, ok := L.Get(1).(lua.LString)
	switch {
	case !ok:
		L.RaiseError("rex.lock: name must be a string, not a %s", L.Get(1).Type())
	case name == "":
		L.RaiseError("rex.lock: name must not be empty")
	}
	if r.locks[string(name)] != nil {
		return failed(L, "busy")
	}
	h := &lockHandle{name: string(name), held: true}
	if r.locks == nil {
		r.locks = map[string]*lockHandle{}
	}
	r.locks[h.name] = h
	r.held = append(r.held, h)
	ud := L.NewUserData()
	ud.Value = h
	L.SetMetatable(ud, lockMeta(L, r))
	L.Push(ud)
	return 1
}

// release frees the lock; a lock freed already is left as it is.
func (r *run) release(h *lockHandle) {
	if !h.held {
		return
	}
	h.held = false
	delete(r.locks, h.name)
	r.held = slices.DeleteFunc(r.held, func(o *lockHandle) bool { return o == h })
}

// releaseHeld frees every lock the work that ends took.
func (r *run) releaseHeld() {
	for _, h := range slices.Clone(r.held) {
		r.release(h)
	}
	r.held = nil
}

func lockMeta(L *lua.LState, r *run) *lua.LTable {
	release := L.NewFunction(func(L *lua.LState) int {
		ud, _ := L.Get(1).(*lua.LUserData)
		var h *lockHandle
		if ud != nil {
			h, _ = ud.Value.(*lockHandle)
		}
		if h == nil {
			L.RaiseError("rex.lock: call a lock's methods with a colon, as in lock:release()")
		}
		r.release(h)
		return 0
	})
	meta := L.NewTable()
	L.SetField(meta, "__index", L.NewFunction(func(L *lua.LState) int {
		if key, ok := L.Get(2).(lua.LString); ok && key == "release" {
			L.Push(release)
		} else {
			L.Push(lua.LNil)
		}
		return 1
	}))
	return meta
}
