package lua

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const emptyLString LString = LString("")

func OpenString(L *LState) int {
	var mod *LTable
	//_, ok := L.G.builtinMts[int(LTString)]
	//if !ok {
	mod = L.RegisterModule(StringLibName, strFuncs).(*LTable)
	mod.RawSetString("gmatch", L.NewFunction(strGmatch))
	mod.RawSetString("gfind", L.NewFunction(strGmatch))
	mod.RawSetString("__index", mod)
	L.G.builtinMts[int(LTString)] = mod
	//}
	L.Push(mod)
	return 1
}

var strFuncs = map[string]LGFunction{
	"byte":     strByte,
	"char":     strChar,
	"dump":     strDump,
	"find":     strFind,
	"format":   strFormat,
	"gsub":     strGsub,
	"len":      strLen,
	"lower":    strLower,
	"match":    strMatch,
	"pack":     strPack,
	"packsize": strPackSize,
	"unpack":   strUnpack,
	"rep":      strRep,
	"reverse":  strReverse,
	"sub":      strSub,
	"upper":    strUpper,
}

func strByte(L *LState) int {
	str := L.CheckString(1)
	start := L.OptInt(2, 1) - 1
	end := L.OptInt(3, -1)
	l := len(str)
	if start < 0 {
		start = l + start + 1
	}
	if end < 0 {
		end = l + end + 1
	}

	if L.GetTop() == 2 {
		if start < 0 || start >= l {
			return 0
		}
		L.Push(LNumber(str[start]))
		return 1
	}

	start = intMax(start, 0)
	end = intMin(end, l)
	if end < 0 || end <= start || start >= l {
		return 0
	}

	for i := start; i < end; i++ {
		L.Push(LNumber(str[i]))
	}
	return end - start
}

func strChar(L *LState) int {
	top := L.GetTop()
	bytes := make([]byte, L.GetTop())
	for i := 1; i <= top; i++ {
		c := L.CheckInt(i)
		if c < 0 || c > 255 {
			L.ArgError(i, "invalid value")
		}
		bytes[i-1] = uint8(c)
	}
	L.Push(LString(string(bytes)))
	return 1
}

func strDump(L *LState) int {
	L.RaiseError("GopherLua does not support the string.dump")
	return 0
}

func strFind(L *LState) int {
	str := L.CheckString(1)
	pattern := L.CheckString(2)
	init := luaIndex2StringIndex(str, L.OptInt(3, 1), true)
	if init > len(str) {
		init = len(str)
	}
	plain := false
	if L.GetTop() == 4 {
		plain = LVAsBool(L.Get(4))
	}

	// As Lua's, a pattern with no special character is plain.
	if plain || !strings.ContainsAny(pattern, "^$*+?.([%-") {
		pos := strings.Index(str[init:], pattern)
		if pos < 0 {
			L.Push(LNil)
			return 1
		}
		L.Push(LNumber(init+pos) + 1)
		L.Push(LNumber(init + pos + len(pattern)))
		return 2
	}

	var ms matchState
	ms.init(L, str, pattern)
	start, end := ms.find(init)
	if start < 0 {
		L.Push(LNil)
		return 1
	}
	L.Push(LNumber(start + 1))
	L.Push(LNumber(end))
	return 2 + ms.pushCaptures(start, end, false)
}

func strFormat(L *LState) int {
	str := L.CheckString(1)
	top := L.GetTop()
	// As Rex: each conversion, left to right, has its argument, a verb
	// Rex knows and, for a number's verb, a number or a string.
	arg := 2
	for i := 0; i < len(str); i++ {
		if str[i] != '%' {
			continue
		}
		start := i
		i++
		if i < len(str) && str[i] == '%' {
			continue
		}
		for i < len(str) && strings.IndexByte("-+ #0123456789.", str[i]) >= 0 {
			i++
		}
		if arg > top {
			L.ArgError(arg, "no value")
		}
		if i == len(str) || strings.IndexByte("bcdeEfFgGioqstuvxXU", str[i]) < 0 {
			L.RaiseError("invalid option '%s' to 'format'", str[start:min(i+1, len(str))])
		}
		switch v := L.Get(arg).(type) {
		case LNumber:
			// NaN has no integer for an integer conversion to show.
			if v != v && strings.IndexByte("cdiouxX", str[i]) >= 0 {
				L.ArgError(arg, "number has no integer representation")
			}
		case LString:
		default:
			if strings.IndexByte("qstv", str[i]) < 0 {
				L.TypeError(arg, LTNumber)
			}
		}
		arg++
	}
	var a [64]byte
	if b, ok := appendFormat(a[:0], L, str); ok {
		L.Push(LString(b))
		return 1
	}
	args := make([]interface{}, arg-2)
	for i := range args {
		args[i] = L.Get(i + 2)
	}
	L.Push(LString(fmt.Sprintf(str, args...)))
	return 1
}

// appendFormat appends str, checked by strFormat, formatted with the
// arguments from 2 on as fmt.Sprintf formats them, for %%, %s of a
// string or number, %d of a number and %f of a finite number with at
// most a precision; ok is false at any other conversion, for fmt to do.
func appendFormat(b []byte, L *LState, str string) ([]byte, bool) {
	arg := 2
	for i := 0; i < len(str); i++ {
		if str[i] != '%' {
			b = append(b, str[i])
			continue
		}
		i++
		if str[i] == '%' {
			b = append(b, '%')
			continue
		}
		prec := -1
		if str[i] == '.' {
			prec = 0
			for i++; i < len(str) && str[i] >= '0' && str[i] <= '9' && prec < 100; i++ {
				prec = prec*10 + int(str[i]-'0')
			}
		}
		v := L.Get(arg)
		arg++
		n, isNum := v.(LNumber)
		s, isStr := v.(LString)
		switch {
		case str[i] == 's' && prec < 0 && isNum:
			b = appendLNumber(b, n)
		case str[i] == 's' && prec < 0 && isStr:
			b = append(b, s...)
		case str[i] == 'd' && prec < 0 && isNum:
			b = strconv.AppendInt(b, toInt64(n), 10)
		case str[i] == 'f' && prec < 100 && isNum && !math.IsInf(float64(n), 0) && n == n:
			if prec < 0 {
				prec = 6
			}
			b = strconv.AppendFloat(b, float64(n), 'f', prec, 64)
		default:
			return b, false
		}
	}
	return b, true
}

func strGsub(L *LState) int {
	str := L.CheckString(1)
	pat := L.CheckString(2)
	L.CheckTypes(3, LTString, LTNumber, LTTable, LTFunction)
	repl := L.CheckAny(3)
	if n, ok := repl.(LNumber); ok {
		repl = LString(n.String())
	}
	limit := L.OptInt(4, -1)
	if L.Get(4) != LNil && limit <= 0 {
		L.SetTop(1)
		L.Push(LNumber(0))
		return 2
	}

	var ms matchState
	ms.init(L, str, pat)
	// Replacements are written as each match is found, after the text
	// before it.
	var b strings.Builder
	copied, n := 0, 0
	for s := 0; n != limit; {
		start, end := ms.find(s)
		if start < 0 {
			break
		}
		if n == 0 {
			b.Grow(len(str))
		}
		n++
		b.WriteString(str[copied:start])
		copied = end
		switch lv := repl.(type) {
		case LString:
			if strings.IndexByte(string(lv), '%') < 0 {
				b.WriteString(string(lv))
			} else {
				ms.addString(&b, string(lv), start, end)
			}
		case *LTable:
			writeReplacement(L, &b, L.GetTable(lv, ms.capture(0, start, end)), str[start:end])
		case *LFunction:
			L.Push(lv)
			L.Call(ms.pushCaptures(start, end, true), 1)
			writeReplacement(L, &b, L.reg.Pop(), str[start:end])
		}
		if ms.anchor {
			break
		}
		// An empty match moves on a character.
		s = max(end, start+1)
	}
	if n == 0 {
		L.SetTop(1)
		L.Push(LNumber(0))
		return 2
	}
	b.WriteString(str[copied:])
	L.Push(LString(b.String()))
	L.Push(LNumber(n))
	return 2
}

// writeReplacement writes a table's or function's value for a match, which
// must be a string or a number, or the match itself for false or nil.
func writeReplacement(L *LState, b *strings.Builder, v LValue, match string) {
	switch v.(type) {
	case LString, LNumber:
		b.WriteString(LVAsString(v))
	default:
		if !LVIsFalse(v) {
			L.RaiseError("invalid replacement value (a %s)", v.Type().String())
		}
		b.WriteString(match)
	}
}

// strGmatch returns an iterator of its own, so that it can be stored and
// called with no arguments, and reads a leading ^ as itself, as Lua 5.1's
// gmatch does, matching only as each call reaches the next match.
func strGmatch(L *LState) int {
	str := L.CheckString(1)
	pattern := L.CheckString(2)
	if strings.HasPrefix(pattern, "^") {
		pattern = "%" + pattern
	}
	ms := &matchState{}
	ms.init(L, str, pattern)
	next := 0
	L.Push(L.NewFunction(func(L *LState) int {
		ms.L = L
		start, end := ms.find(next)
		if start < 0 {
			next = len(str) + 1
			return 0
		}
		// An empty match moves on a character.
		next = max(end, start+1)
		return ms.pushCaptures(start, end, true)
	}))
	return 1
}

func strLen(L *LState) int {
	str := L.CheckString(1)
	L.Push(LNumber(len(str)))
	return 1
}

func strLower(L *LState) int {
	str := L.CheckString(1)
	L.Push(LString(strings.ToLower(str)))
	return 1
}

func strMatch(L *LState) int {
	str := L.CheckString(1)
	pattern := L.CheckString(2)
	offset := L.OptInt(3, 1)
	l := len(str)
	if offset < 0 {
		offset = l + offset + 1
	}
	offset--
	if offset < 0 {
		offset = 0
	}

	var ms matchState
	ms.init(L, str, pattern)
	start, end := ms.find(offset)
	if start < 0 {
		L.Push(LNil)
		return 1
	}
	return ms.pushCaptures(start, end, true)
}

func strRep(L *LState) int {
	str := L.CheckString(1)
	n := L.CheckInt(2)
	if n <= 0 || str == "" {
		L.Push(emptyLString)
		return 1
	}
	// shortcut: Rex's exact limit is unprobed (it refuses 1e12 bytes);
	// probe a throwaway Rex between 2^31 and 2^40 if a script needs more.
	if len(str) > math.MaxInt32/n {
		L.RaiseError("resulting string too large")
	}
	L.Push(LString(strings.Repeat(str, n)))
	return 1
}

func strReverse(L *LState) int {
	str := L.CheckString(1)
	bts := []byte(str)
	out := make([]byte, len(bts))
	for i, j := 0, len(bts)-1; j >= 0; i, j = i+1, j-1 {
		out[i] = bts[j]
	}
	L.Push(LString(string(out)))
	return 1
}

func strSub(L *LState) int {
	str := L.CheckString(1)
	start := luaIndex2StringIndex(str, L.CheckInt(2), true)
	end := luaIndex2StringIndex(str, L.OptInt(3, -1), false)
	l := len(str)
	if start >= l || end < start {
		L.Push(emptyLString)
	} else {
		L.Push(LString(str[start:end]))
	}
	return 1
}

func strUpper(L *LState) int {
	str := L.CheckString(1)
	L.Push(LString(strings.ToUpper(str)))
	return 1
}

// luaIndex2StringIndex is Lua's position i in str as an index of it, a
// negative one from its end, clamped to the string: a start's index of
// its first byte, an end's of the byte after its last. Never overflows,
// as for -math.huge.
func luaIndex2StringIndex(str string, i int, start bool) int {
	l := len(str)
	if i < 0 {
		i = l + i + 1
	}
	if start {
		i--
	}
	i = intMax(0, i)
	if !start && i > l {
		i = l
	}
	return i
}

//
