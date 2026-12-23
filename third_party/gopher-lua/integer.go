package lua

import "math"

// maxExactInteger is the largest whole number a number holds exactly, and
// the limit of the integers Rex's Lua 5.3 additions take.
const maxExactInteger = 1<<53 - 1

// checkInteger is argument n as a whole number, which must be one a
// number holds exactly: from -2^53 up to below 2^53.
func checkInteger(L *LState, n int) int64 {
	f := float64(L.CheckNumber(n))
	if f != math.Floor(f) || f < -(1<<53) || f >= 1<<53 {
		L.ArgError(n, "number has no integer representation")
	}
	return int64(f)
}

func optInteger(L *LState, n int, def int64) int64 {
	if L.Get(n) == LNil {
		return def
	}
	return checkInteger(L, n)
}
