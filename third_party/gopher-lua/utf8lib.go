package lua

// Utf8LibName is the name of the utf8 Library.
const Utf8LibName = "utf8"

// OpenUtf8 loads utf8, Lua 5.3's functions as Rex has them. A character is
// a code point up to U+10FFFF, surrogates included; the lax argument 5.4
// adds is accepted and ignored.
func OpenUtf8(L *LState) int {
	mod := L.RegisterModule(Utf8LibName, utf8Funcs).(*LTable)
	mod.RawSetString("charpattern", LString("[\x00-\x7F\xC2-\xF4][\x80-\xBF]*"))
	// codes hands out one iterator, as Lua's does.
	iter := L.NewFunction(utf8CodesIter)
	mod.RawSetString("codes", L.NewFunction(func(L *LState) int {
		L.CheckString(1)
		L.Push(iter)
		L.Push(L.Get(1))
		L.Push(LNumber(0))
		return 3
	}))
	L.Push(mod)
	return 1
}

var utf8Funcs = map[string]LGFunction{
	"len":       utf8Len,
	"char":      utf8Char,
	"codepoint": utf8Codepoint,
	"offset":    utf8Offset,
}

const maxUnicode = 0x10FFFF

// posRelat is a position counted from the end when negative, and 0 when
// that is before the start.
func posRelat(pos, n int64) int64 {
	switch {
	case pos >= 0:
		return pos
	case -pos > n:
		return 0
	}
	return n + pos + 1
}

func isCont(s string, i int64) bool { return i < int64(len(s)) && s[i]&0xC0 == 0x80 }

// decodeUTF8 reads the character at the start of s, which is not empty:
// its code point and its length in bytes, or a length of 0 where the bytes
// are no character. Overlong forms and code points past U+10FFFF are not
// characters; surrogates are.
func decodeUTF8(s string) (code uint32, size int) {
	c := s[0]
	var lo uint32
	switch {
	case c < 0x80:
		return uint32(c), 1
	case c >= 0xC2 && c <= 0xDF:
		size, code, lo = 2, uint32(c&0x1F), 0x80
	case c >= 0xE0 && c <= 0xEF:
		size, code, lo = 3, uint32(c&0x0F), 0x800
	case c >= 0xF0 && c <= 0xF4:
		size, code, lo = 4, uint32(c&0x07), 0x10000
	default:
		return 0, 0
	}
	if len(s) < size {
		return 0, 0
	}
	for _, cc := range []byte(s[1:size]) {
		if cc&0xC0 != 0x80 {
			return 0, 0
		}
		code = code<<6 | uint32(cc&0x3F)
	}
	if code < lo || code > maxUnicode {
		return 0, 0
	}
	return code, size
}

// utf8Len is utf8.len(s[, i[, j]]): the characters that start from i to j,
// or nil and the position of the first byte that starts no character.
func utf8Len(L *LState) int {
	s := L.CheckString(1)
	n := int64(len(s))
	posi := posRelat(optInteger(L, 2, 1), n)
	posj := posRelat(optInteger(L, 3, -1), n)
	if !(1 <= posi && posi-1 <= n) {
		L.ArgError(2, "initial position out of string")
	}
	posi--
	posj--
	if !(posj < n) {
		L.ArgError(3, "final position out of string")
	}
	count := int64(0)
	for posi <= posj {
		_, size := decodeUTF8(s[posi:])
		if size == 0 {
			L.Push(LNil)
			L.Push(LNumber(posi + 1))
			return 2
		}
		posi += int64(size)
		count++
	}
	L.Push(LNumber(count))
	return 1
}

// utf8Char is utf8.char(...): the characters of the code points, as one string.
func utf8Char(L *LState) int {
	var b []byte
	for i := 1; i <= L.GetTop(); i++ {
		code := checkInteger(L, i)
		if code < 0 || code > maxUnicode {
			L.ArgError(i, "value out of range")
		}
		b = appendUTF8(b, uint32(code))
	}
	L.Push(LString(b))
	return 1
}

// appendUTF8 writes code as UTF-8 does, a surrogate too, which strings of
// Go's utf8 package refuse.
func appendUTF8(b []byte, code uint32) []byte {
	switch {
	case code < 0x80:
		return append(b, byte(code))
	case code < 0x800:
		return append(b, 0xC0|byte(code>>6), 0x80|byte(code&0x3F))
	case code < 0x10000:
		return append(b, 0xE0|byte(code>>12), 0x80|byte(code>>6&0x3F), 0x80|byte(code&0x3F))
	}
	return append(b, 0xF0|byte(code>>18), 0x80|byte(code>>12&0x3F), 0x80|byte(code>>6&0x3F), 0x80|byte(code&0x3F))
}

// utf8Codepoint is utf8.codepoint(s[, i[, j]]): the code point of each
// character that starts from i to j.
func utf8Codepoint(L *LState) int {
	s := L.CheckString(1)
	n := int64(len(s))
	posi := posRelat(optInteger(L, 2, 1), n)
	pose := posRelat(optInteger(L, 3, posi), n)
	if posi < 1 {
		L.ArgError(2, "out of range")
	}
	if pose > n {
		L.ArgError(3, "out of range")
	}
	count := 0
	for i := posi - 1; i < pose; {
		code, size := decodeUTF8(s[i:])
		if size == 0 {
			L.RaiseError("invalid UTF-8 code")
		}
		L.Push(LNumber(code))
		i += int64(size)
		count++
	}
	return count
}

// utf8CodesIter is the iterator utf8.codes hands out: given the string and
// the position of the character before, the next one's position and code
// point. The byte after a character must not be a continuation byte.
func utf8CodesIter(L *LState) int {
	s := L.CheckString(1)
	n := int64(len(s))
	i := checkInteger(L, 2) - 1
	if i < 0 {
		i = 0
	} else if i < n {
		for i++; isCont(s, i); i++ {
		}
	}
	if i >= n {
		return 0
	}
	code, size := decodeUTF8(s[i:])
	if size == 0 || isCont(s, i+int64(size)) {
		L.RaiseError("invalid UTF-8 code")
	}
	L.Push(LNumber(i + 1))
	L.Push(LNumber(code))
	return 2
}

// utf8Offset is utf8.offset(s, n[, i]): the position where the nth
// character from i starts, counting back from i when n is negative, or the
// start of the character i is in when n is 0.
func utf8Offset(L *LState) int {
	s := L.CheckString(1)
	length := int64(len(s))
	n := checkInteger(L, 2)
	def := int64(1)
	if n < 0 {
		def = length + 1
	}
	posi := posRelat(optInteger(L, 3, def), length)
	if !(1 <= posi && posi-1 <= length) {
		L.ArgError(3, "position out of range")
	}
	posi--
	if n == 0 {
		for posi > 0 && isCont(s, posi) {
			posi--
		}
	} else {
		if isCont(s, posi) {
			L.RaiseError("initial position is a continuation byte")
		}
		if n < 0 {
			for n < 0 && posi > 0 {
				for posi--; posi > 0 && isCont(s, posi); posi-- {
				}
				n++
			}
		} else {
			for n--; n > 0 && posi < length; n-- {
				for posi++; isCont(s, posi); posi++ {
				}
			}
		}
	}
	if n == 0 {
		L.Push(LNumber(posi + 1))
	} else {
		L.Push(LNil)
	}
	return 1
}
