package lua

import (
	"slices"
	"strings"
	"unsafe"
	"weak"
)

// A weak table, as Rex has it: a table whose metatable has __mode set to
// "k", "v" or "kv" keeps its entries in a weakTable instead of its own
// storage, which stays nil. So an ordinary table reads LTable.weak only
// where its own storage is nil or a lookup has missed it, and as Next and
// ForEach start. An entry whose weak key or value Go's collector has taken
// is gone: lookups and next skip it at once, collectgarbage lets go of its
// other half (see purge), and compact frees its slot.
//
// shortcut: the mode is read when setmetatable is called and when a script
// adds a key, so setting __mode in a metatable already in use changes
// nothing until the table's next new key (Rex sees it at once); track the
// tables a metatable serves if a script needs it.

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

// maxPurges is how often one collectgarbage collects again for what dead
// entries held.
//
// shortcut: a chain of more entries than this, each holding the key of the
// next, takes more than one call (Rex takes one); mark through the tables
// if a script needs it.
const maxPurges = 10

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
// its metatable says, keeping its entries in their order.
func (ls *LState) applyMode(tb *LTable) {
	mode := modeOf(tb.Metatable)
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
		ls.G.addWeak(tb.weak)
	}
	for i, k := range keys {
		tb.RawSet(k, values[i])
	}
}

// addWeak notes a new weak table for purgeWeak, dropping those that are
// collected each time the list has doubled.
func (g *Global) addWeak(w *weakTable) {
	if len(g.weakTables) >= g.weakLimit {
		g.weakTables = slices.DeleteFunc(g.weakTables, func(p weak.Pointer[weakTable]) bool { return p.Value() == nil })
		g.weakLimit = max(minWeakBudget, 2*len(g.weakTables))
	}
	g.weakTables = append(g.weakTables, weak.Make(w))
}

// purgeWeak purges every weak table, and reports whether that let go of
// anything the collector may now take.
func (g *Global) purgeWeak() bool {
	freed := false
	for _, p := range g.weakTables {
		if w := p.Value(); w != nil && w.purge() {
			freed = true
		}
	}
	return freed
}

// Strong is tb, or for a weak table an ordinary copy of its live entries,
// for a caller that reads it more than once: a weak table can lose entries
// between two reads.
func (tb *LTable) Strong() *LTable {
	if tb.weak == nil {
		return tb
	}
	s := &LTable{Metatable: tb.Metatable}
	for k, v := tb.Next(LNil); k != LNil; k, v = tb.Next(k) {
		s.RawSet(k, v)
	}
	return s
}

func collectable(v LValue) bool {
	switch v.(type) {
	case *LTable, *LFunction, *LUserData, *LState:
		return true
	}
	return false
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

// addrKey files a collectable key of a weak table in inner by its address,
// which keeps nothing alive, not even once the entry is purged. A lookup
// never makes a weak.Pointer, whose argument escapes, so the key of RawGet
// and Next stays on the caller's stack, as for an ordinary table. Go's
// collector moves nothing, so the address is the key's until it is
// collected.
type addrKey uintptr

// keyedEntry is the value filed under an addrKey: the key, a weak reference
// if the keys are weak, which tells it from a later object at the same
// address, and the value as wrapValue made it.
type keyedEntry struct{ key, value LValue }

func (addrKey) String() string      { return "weak key" }
func (addrKey) Type() LValueType    { return LTNil }
func (keyedEntry) String() string   { return "weak entry" }
func (keyedEntry) Type() LValueType { return LTNil }

// innerKey is the key k is filed under in inner.
func (w *weakTable) innerKey(k LValue) LValue {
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
			if w.mode&weakKeys != 0 {
				k = makeWeakRef(k)
			}
			iv = keyedEntry{k, iv}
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

// purge empties the slots of dead entries, letting go of the half that was
// not weak, and reports whether that half can be collected. The slots
// stay, so a pairs loop that is under way goes on.
func (w *weakTable) purge() bool {
	freed := false
	for ik, iv := w.inner.next(LNil); ik != LNil; ik, iv = w.inner.next(ik) {
		if _, _, ok := entry(ik, iv); ok {
			continue
		}
		if e, ok := iv.(keyedEntry); ok && (collectable(e.key) || collectable(e.value)) {
			freed = true
		}
		w.inner.RawSet(ik, LNil)
	}
	return freed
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
// It cuts the dead ones after that off, so that a list appended to after a
// collection does not pass them again each time.
func (w *weakTable) length() int {
	a := w.inner.array
	n := len(a)
	for ; n > 0; n-- {
		if v, ok := unwrap(a[n-1]); ok && v != LNil {
			break
		}
	}
	clear(a[n:])
	w.inner.array = a[:n]
	return n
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
