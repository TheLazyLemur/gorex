package rexlua

import (
	lua "github.com/yuin/gopher-lua"
)

// rex.layout builds the layout tables new_window, new_split and
// new_layer take, calling nothing.

func init() {
	bodies["rex.layout.block"] = func(_ *run, L *lua.LState) int {
		t := L.NewTable()
		t.RawSetString("block", L.CheckTable(1))
		L.Push(t)
		return 1
	}
	bodies["rex.layout.horizontal"] = func(_ *run, L *lua.LState) int { return split(L, "horizontal") }
	bodies["rex.layout.vertical"] = func(_ *run, L *lua.LState) int { return split(L, "vertical") }
	members["layout"] = []string{"block", "horizontal", "vertical"}
}

// split is rex.layout.<direction>(ratio, a, b): a and b split in the
// direction, ratio the share of a.
func split(L *lua.LState, direction string) int {
	ratio := L.CheckNumber(1)
	s := L.NewTable()
	s.RawSetString("direction", lua.LString(direction))
	s.RawSetString("ratio", ratio)
	s.RawSetString("before", L.Get(2))
	s.RawSetString("after", L.Get(3))
	t := L.NewTable()
	t.RawSetString("split", s)
	L.Push(t)
	return 1
}
