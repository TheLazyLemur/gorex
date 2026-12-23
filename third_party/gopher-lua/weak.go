package lua

import (
	"strings"
	"unsafe"
	"weak"
)

// A weak table, as Rex has it: a table whose metatable has __mode set to
// "k", "v" or "kv" keeps its entries in a weakTable instead of its own
// storage, which stays nil. So an ordinary table reads LTable.weak only
// where its own storage is nil or a lookup has missed it, and as Next and
// ForEach start. An entry whose weak key or value Go's collector has taken
// is gone: lookups and next skip it at once, and compact frees its slot.
// collectgarbage's runtime.GC is all it takes to remove one.
//
// shortcut: the mode is read when setmetatable is called, so setting
// __mode in a metatable that is already in use changes nothing (Rex reads
// it later too); track the tables a metatable serves if a script needs it.

const (
	weakKeys = 1 << iota
	weakValues
)

// weakTable keeps the entries of a weak table in inner, an ordinary table,
// with each weak value as a weak reference and each weak key filed by its
// address (see addrKey), so next keeps the order an ordinary table has.
type weakTable struct {
	mode  int
	inner LTable
	// added counts the keys added since the last compact, which runs once
	// it reaches budget, so a table that is filled for ever stays small.
	added, budget int
}

const minWeakBudget = 64

// Weak references to the four kinds of value that can be collected.
// Strings, numbers and booleans are kept as they are.
type (
	weakTableRef    struct{ p weak.Pointer[LTable] }
	weakFunctionRef struct{ p weak.Pointer[LFunction] }
	weakUserDataRef struct{ p weak.Pointer[LUserData] }
	weakThreadRef   struct{ p weak.Pointer[LState] }
)

func (weakTableRef) String() string      { return "weak table" }
func (weakTableRef) Type() LValueType    { return LTTable }
func (weakFunctionRef) String() string   { return "weak function" }
func (weakFunctionRef) Type() LValueType { return LTFunction }
func (weakUserDataRef) String() string   { return "weak userdata" }
func (weakUserDataRef) Type() LValueType { return LTUserData }
func (weakThreadRef) String() string     { return "weak thread" }
func (weakThreadRef) Type() LValueType   { return LTThread }

// modeOf reads a metatable's __mode as weakKeys and weakValues.
func modeOf(mt LValue) int {
	tb, ok := mt.(*LTable)
	if !ok {
		return 0
	}
	s, ok := tb.RawGetString("__mode").(LString)
	if !ok {
		return 0
	}
	mode := 0
	if strings.ContainsRune(string(s), 'k') {
		mode |= weakKeys
	}
	if strings.ContainsRune(string(s), 'v') {
		mode |= weakValues
	}
	return mode
}

// applyMode makes tb weak, strong or weak in another way, as the __mode of
// its metatable mt says, keeping its entries in their order.
func (tb *LTable) applyMode(mt LValue) {
	mode := modeOf(mt)
	if tb.weak == nil && mode == 0 || tb.weak != nil && tb.weak.mode == mode {
		return
	}
	var keys, values []LValue
	for k, v := tb.Next(LNil); k != LNil; k, v = tb.Next(k) {
		keys = append(keys, k)
		values = append(values, v)
	}
	*tb = LTable{Metatable: tb.Metatable}
	if mode != 0 {
		tb.weak = &weakTable{mode: mode, inner: LTable{Metatable: LNil}, budget: minWeakBudget}
	}
	for i, k := range keys {
		tb.RawSet(k, values[i])
	}
}

func makeWeakRef(v LValue) LValue {
	switch v := v.(type) {
	case *LTable:
		return weakTableRef{weak.Make(v)}
	case *LFunction:
		return weakFunctionRef{weak.Make(v)}
	case *LUserData:
		return weakUserDataRef{weak.Make(v)}
	case *LState:
		return weakThreadRef{weak.Make(v)}
	}
	return v
}

// unwrap gives the value a weak reference points at, and false once it is
// collected. Any other value is given as it is.
func unwrap(v LValue) (LValue, bool) {
	switch r := v.(type) {
	case weakTableRef:
		p := r.p.Value()
		return p, p != nil
	case weakFunctionRef:
		p := r.p.Value()
		return p, p != nil
	case weakUserDataRef:
		p := r.p.Value()
		return p, p != nil
	case weakThreadRef:
		p := r.p.Value()
		return p, p != nil
	}
	return v, true
}

// addrKey files a collectable key of a weak-keyed table in inner by its
// address, which keeps nothing alive. A lookup never makes a weak.Pointer,
// whose argument escapes, so the key of RawGet and Next stays on the
// caller's stack, as for an ordinary table. Go's collector moves nothing,
// so the address is the key's until it is collected.
type addrKey uintptr

// keyedEntry is the value filed under an addrKey: a weak reference to the
// key, which tells it from a later object at the same address, and the
// value as wrapValue made it.
type keyedEntry struct{ key, value LValue }

func (addrKey) String() string      { return "weak key" }
func (addrKey) Type() LValueType    { return LTNil }
func (keyedEntry) String() string   { return "weak entry" }
func (keyedEntry) Type() LValueType { return LTNil }

// innerKey is the key k is filed under in inner.
func (w *weakTable) innerKey(k LValue) LValue {
	if w.mode&weakKeys == 0 {
		return k
	}
	switch p := k.(type) {
	case *LTable:
		return addrKey(uintptr(unsafe.Pointer(p)))
	case *LFunction:
		return addrKey(uintptr(unsafe.Pointer(p)))
	case *LUserData:
		return addrKey(uintptr(unsafe.Pointer(p)))
	case *LState:
		return addrKey(uintptr(unsafe.Pointer(p)))
	}
	return k
}

// entry gives the key and value of the entry inner files under ik, and
// false if either is collected.
func entry(ik, iv LValue) (LValue, LValue, bool) {
	if e, ok := iv.(keyedEntry); ok {
		k, kok := unwrap(e.key)
		v, vok := unwrap(e.value)
		return k, v, kok && vok
	}
	v, ok := unwrap(iv)
	return ik, v, ok
}

func (w *weakTable) wrapValue(v LValue) LValue {
	if w.mode&weakValues == 0 {
		return v
	}
	return makeWeakRef(v)
}

func (w *weakTable) get(k LValue) LValue {
	ik := w.innerKey(k)
	ek, v, ok := entry(ik, w.inner.RawGet(ik))
	if !ok || ek != k {
		return LNil
	}
	return v
}

func (w *weakTable) set(k, v LValue) {
	ik := w.innerKey(k)
	var iv LValue = LNil
	if v != LNil {
		iv = w.wrapValue(v)
		if _, ok := ik.(addrKey); ok {
			iv = keyedEntry{makeWeakRef(k), iv}
		}
		if w.inner.RawGet(ik) == LNil {
			if w.added++; w.added >= w.budget {
				w.compact()
			}
		}
	}
	w.inner.RawSet(ik, iv)
}

// compact rebuilds inner from its live entries alone, in their order. The
// next one waits for as many added keys as the new inner has slots, so
// the work stays in proportion to the keys added.
func (w *weakTable) compact() {
	old := w.inner
	w.inner = LTable{Metatable: LNil}
	for ik, iv := old.next(LNil); ik != LNil; ik, iv = old.next(ik) {
		if _, _, ok := entry(ik, iv); ok {
			w.inner.RawSet(ik, iv)
		}
	}
	w.added, w.budget = 0, max(minWeakBudget, len(w.inner.array)+len(w.inner.keys))
}

// next is LTable.Next over the live entries.
func (w *weakTable) next(key LValue) (LValue, LValue) {
	ik := w.innerKey(key)
	for {
		var iv LValue
		ik, iv = w.inner.next(ik)
		if ik == LNil {
			return LNil, LNil
		}
		if k, v, ok := entry(ik, iv); ok {
			return k, v
		}
	}
}

// length is LTable.Len over the live entries: the last one of the array.
func (w *weakTable) length() int {
	a := w.inner.array
	for i := len(a) - 1; i >= 0; i-- {
		if v, ok := unwrap(a[i]); ok && v != LNil {
			return i + 1
		}
	}
	return 0
}

// insert and remove are LTable.Insert and LTable.Remove over 1 to length.
func (w *weakTable) insert(pos int, v LValue) {
	n := w.length()
	if pos < 1 || pos > n {
		w.set(LNumber(pos), v)
		return
	}
	for i := n; i >= pos; i-- {
		w.set(LNumber(i+1), w.get(LNumber(i)))
	}
	w.set(LNumber(pos), v)
}

func (w *weakTable) remove(pos int) LValue {
	n := w.length()
	if n == 0 || pos > n {
		return LNil
	}
	if pos < 1 {
		pos = n
	}
	old := w.get(LNumber(pos))
	for i := pos; i < n; i++ {
		w.set(LNumber(i), w.get(LNumber(i+1)))
	}
	w.set(LNumber(n), LNil)
	return old
}
