package lua

import (
	"fmt"
	"math"
	"strings"

	"github.com/yuin/gopher-lua/pm"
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
	"byte":    strByte,
	"char":    strChar,
	"dump":    strDump,
	"find":    strFind,
	"format":  strFormat,
	"gsub":    strGsub,
	"len":     strLen,
	"lower":   strLower,
	"match":   strMatch,
	"rep":     strRep,
	"reverse": strReverse,
	"sub":     strSub,
	"upper":   strUpper,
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

	mds, err := pm.Find(pattern, unsafeFastStringToReadOnlyBytes(str), init, 1)
	if err != nil {
		L.RaiseError(err.Error())
	}
	if len(mds) == 0 {
		L.Push(LNil)
		return 1
	}
	md := mds[0]
	L.Push(LNumber(md.Start + 1))
	L.Push(LNumber(md.End))
	return 2 + pushCaptures(L, md, str, false)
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
	args := make([]interface{}, arg-2)
	for i := range args {
		args[i] = L.Get(i + 2)
	}
	L.Push(LString(fmt.Sprintf(str, args...)))
	return 1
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

	mds, err := pm.Find(pat, unsafeFastStringToReadOnlyBytes(str), 0, limit)
	if err != nil {
		L.RaiseError(err.Error())
	}
	if len(mds) == 0 {
		L.SetTop(1)
		L.Push(LNumber(0))
		return 2
	}
	switch lv := repl.(type) {
	case LString:
		L.Push(LString(strGsubStr(L, str, string(lv), mds)))
	case *LTable:
		L.Push(LString(strGsubTable(L, str, lv, mds)))
	case *LFunction:
		L.Push(LString(strGsubFunc(L, str, lv, mds)))
	}
	L.Push(LNumber(len(mds)))
	return 2
}

type replaceInfo struct {
	Indicies []int
	String   string
}

// capture is match m's capture i, from 0, as Lua's: its text, its
// position, or the whole match for a first capture of none. Only reading
// an unfinished capture raises.
func capture(L *LState, m *pm.MatchData, str string, i int) LValue {
	if i >= len(m.Captures) {
		if i > 0 {
			L.RaiseError("invalid capture index")
		}
		return LString(str[m.Start:m.End])
	}
	switch c := m.Captures[i]; c.Len {
	case pm.CapUnfinished:
		L.RaiseError("unfinished capture")
	case pm.CapPosition:
		return LNumber(c.Init + 1)
	default:
		return LString(str[c.Init : c.Init+c.Len])
	}
	return LNil
}

// pushCaptures pushes match m's captures or, with none and whole, the
// whole match.
func pushCaptures(L *LState, m *pm.MatchData, str string, whole bool) int {
	n := len(m.Captures)
	if n == 0 && whole {
		n = 1
	}
	for i := 0; i < n; i++ {
		L.Push(capture(L, m, str, i))
	}
	return n
}

func strGsubDoReplace(str string, info []replaceInfo) string {
	offset := 0
	buf := []byte(str)
	for _, replace := range info {
		oldlen := len(buf)
		b1 := append([]byte(""), buf[0:offset+replace.Indicies[0]]...)
		b2 := []byte("")
		index2 := offset + replace.Indicies[1]
		if index2 <= len(buf) {
			b2 = append(b2, buf[index2:len(buf)]...)
		}
		buf = append(b1, replace.String...)
		buf = append(buf, b2...)
		offset += len(buf) - oldlen
	}
	return string(buf)
}

func strGsubStr(L *LState, str string, repl string, matches []*pm.MatchData) string {
	infoList := make([]replaceInfo, 0, len(matches))
	for _, match := range matches {
		start, end := match.Start, match.End
		sc := newFlagScanner('%', "", "", repl)
		for c, eos := sc.Next(); !eos; c, eos = sc.Next() {
			if !sc.ChangeFlag {
				if sc.HasFlag {
					if c == '0' {
						sc.AppendString(str[start:end])
					} else if c >= '1' && c <= '9' {
						sc.AppendString(LVAsString(capture(L, match, str, int(c)-'1')))
					} else {
						sc.AppendChar('%')
						sc.AppendChar(c)
					}
					sc.HasFlag = false
				} else {
					sc.AppendChar(c)
				}
			}
		}
		infoList = append(infoList, replaceInfo{[]int{start, end}, sc.String()})
	}

	return strGsubDoReplace(str, infoList)
}

func strGsubTable(L *LState, str string, repl *LTable, matches []*pm.MatchData) string {
	infoList := make([]replaceInfo, 0, len(matches))
	for _, match := range matches {
		value := L.GetTable(repl, capture(L, match, str, 0))
		if !LVIsFalse(value) {
			infoList = append(infoList, replaceInfo{[]int{match.Start, match.End}, replacement(L, value)})
		}
	}
	return strGsubDoReplace(str, infoList)
}

func strGsubFunc(L *LState, str string, repl *LFunction, matches []*pm.MatchData) string {
	infoList := make([]replaceInfo, 0, len(matches))
	for _, match := range matches {
		start, end := match.Start, match.End
		L.Push(repl)
		L.Call(pushCaptures(L, match, str, true), 1)
		ret := L.reg.Pop()
		if !LVIsFalse(ret) {
			infoList = append(infoList, replaceInfo{[]int{start, end}, replacement(L, ret)})
		}
	}
	return strGsubDoReplace(str, infoList)
}

// replacement is a table's or function's value for a match, which must
// be a string or a number.
func replacement(L *LState, v LValue) string {
	switch v.(type) {
	case LString, LNumber:
		return LVAsString(v)
	}
	L.RaiseError("invalid replacement value (a %s)", v.Type().String())
	return ""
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
	src := unsafeFastStringToReadOnlyBytes(str)
	next := 0
	L.Push(L.NewFunction(func(L *LState) int {
		if next > len(str) {
			return 0
		}
		mds, err := pm.Find(pattern, src, next, 1)
		if err != nil {
			L.RaiseError(err.Error())
		}
		if len(mds) == 0 {
			next = len(str) + 1
			return 0
		}
		match := mds[0]
		// An empty match moves on a character.
		next = max(match.End, match.Start+1)
		return pushCaptures(L, match, str, true)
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

	mds, err := pm.Find(pattern, unsafeFastStringToReadOnlyBytes(str), offset, 1)
	if err != nil {
		L.RaiseError(err.Error())
	}
	if len(mds) == 0 {
		L.Push(LNil)
		return 1
	}
	return pushCaptures(L, mds[0], str, true)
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
