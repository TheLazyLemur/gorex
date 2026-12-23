package lua

import (
	"sort"
	"strings"
)

func OpenTable(L *LState) int {
	tabmod := L.RegisterModule(TabLibName, tableFuncs).(*LTable)
	// table.unpack is unpack itself, which OpenBase has set.
	unpack := L.GetGlobal("unpack")
	if _, ok := unpack.(*LFunction); !ok {
		L.RaiseError("table.unpack: open the base library before the table library")
	}
	tabmod.RawSetString("unpack", unpack)
	L.Push(tabmod)
	return 1
}

var tableFuncs = map[string]LGFunction{
	"getn":   tableGetN,
	"concat": tableConcat,
	"insert": tableInsert,
	"maxn":   tableMaxN,
	"move":   tableMove,
	"pack":   tablePack,
	"remove": tableRemove,
	"sort":   tableSort,
}

func tableSort(L *LState) int {
	tbl := L.CheckTable(1)
	values := tbl.array
	if tbl.weak != nil {
		// A weak table's own array is nil: sort a copy of 1 to #t and put it back.
		values = make([]LValue, tbl.Len())
		for i := range values {
			values[i] = tbl.RawGetInt(i + 1)
		}
	}
	sorter := lValueArraySorter{L, nil, values}
	if L.GetTop() != 1 {
		sorter.Fn = L.CheckFunction(2)
	}
	sort.Sort(sorter)
	if tbl.weak != nil {
		for i, v := range values {
			tbl.RawSetInt(i+1, v)
		}
	}
	return 0
}

func tableGetN(L *LState) int {
	L.Push(LNumber(L.CheckTable(1).Len()))
	return 1
}

// tableMaxN is the table's largest positive numeric key, whatever its
// keys, as in Lua 5.1.
func tableMaxN(L *LState) int {
	maxn := LNumber(0)
	L.CheckTable(1).ForEach(func(k, _ LValue) {
		if n, ok := k.(LNumber); ok && n > maxn {
			maxn = n
		}
	})
	L.Push(maxn)
	return 1
}

func tableRemove(L *LState) int {
	tbl := L.CheckTable(1)
	if L.GetTop() == 1 {
		L.Push(tbl.Remove(-1))
	} else if pos := L.CheckInt(2); pos < 1 {
		// As Lua 5.1: a position before the first removes nothing.
		L.Push(LNil)
	} else {
		L.Push(tbl.Remove(pos))
	}
	return 1
}

// tableConcat joins t[i] to t[j] as Lua 5.1 does: from i to j whatever
// the table's length, a value that is no string or number failing.
func tableConcat(L *LState) int {
	tbl := L.CheckTable(1)
	sep := L.OptString(2, "")
	i := L.OptInt(3, 1)
	j := L.OptInt(4, tbl.Len())
	var b strings.Builder
	for k := i; k <= j; k++ {
		v := tbl.RawGetInt(k)
		if !LVCanConvToString(v) {
			L.RaiseError("invalid value (%s) at index %d in table for concat", v.Type().String(), k)
		}
		b.WriteString(LVAsString(v))
		if k == j {
			break
		}
		b.WriteString(sep)
	}
	L.Push(LString(b.String()))
	return 1
}

func tableInsert(L *LState) int {
	tbl := L.CheckTable(1)
	nargs := L.GetTop()
	if nargs == 1 {
		L.RaiseError("wrong number of arguments")
	}
	L.applyMode(tbl)

	if L.GetTop() == 2 {
		tbl.Append(L.Get(2))
		return 0
	}
	tbl.Insert(int(L.CheckInt(2)), L.CheckAny(3))
	return 0
}

// tablePack is table.pack(...): its arguments as a list, with their number
// in n, so that nil ones are counted.
func tablePack(L *LState) int {
	top := L.GetTop()
	tbl := L.CreateTable(top, 1)
	for i := 1; i <= top; i++ {
		tbl.RawSetInt(i, L.Get(i))
	}
	tbl.RawSetString("n", LNumber(top))
	L.Push(tbl)
	return 1
}

// tableMove is table.move(a1, f, e, t[, a2]): a1[f] to a1[e] copied to
// a2[t] on, a2 being a1 by default, through __index and __newindex. The
// numbers are checked before the tables, and a range that is empty moves
// nothing.
func tableMove(L *LState) int {
	f := checkInteger(L, 2)
	e := checkInteger(L, 3)
	t := checkInteger(L, 4)
	a1 := L.CheckTable(1)
	a2 := L.OptTable(5, a1)
	if e >= f {
		if !(f > 0 || e < maxExactInteger+f) {
			L.ArgError(3, "too many elements to move")
		}
		n := e - f + 1
		if !(t <= maxExactInteger-n+1) {
			L.ArgError(4, "destination wrap around")
		}
		// Forwards where the copy cannot overwrite what it has yet to read.
		if t > e || t <= f || a1 != a2 {
			for i := int64(0); i < n; i++ {
				L.SetTable(a2, LNumber(t+i), L.GetTable(a1, LNumber(f+i)))
			}
		} else {
			for i := n - 1; i >= 0; i-- {
				L.SetTable(a2, LNumber(t+i), L.GetTable(a1, LNumber(f+i)))
			}
		}
	}
	L.Push(a2)
	return 1
}
