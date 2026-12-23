package lua

import (
	"encoding/binary"
	"math"
	"slices"
)

// string.pack, string.unpack and string.packsize, and the formats of
// buffer.pack and buffer.unpack: Lua 5.3's lstrlib as Rex has it. A
// format means the same on every machine, so l, L, j, J, T and n are 8
// bytes, i and I 4, and ! aligns to 8. Numbers are floats, so a packed
// integer is any whole number the type holds (up to 2^64 for I), and an
// unpacked one must read back exactly.

// maxPackSize is the largest size of a format's result, and the limit of
// the numbers in it.
const maxPackSize = math.MaxInt32

type packKind uint8

const (
	kInt packKind = iota
	kUint
	kFloat
	kDouble
	kChar
	kString
	kZstr
	kPadding
	kPadAlign
	kNop
)

// packFmt is a format being read. arg is the number of the format's
// argument, for the errors that name it.
type packFmt struct {
	L        *LState
	fmt      string
	i        int
	arg      int
	little   bool
	maxalign int
}

func newPackFmt(L *LState, fmt string, arg int) *packFmt {
	return &packFmt{L: L, fmt: fmt, arg: arg, little: true, maxalign: 1}
}

func (h *packFmt) digit() bool { return h.i < len(h.fmt) && h.fmt[h.i] >= '0' && h.fmt[h.i] <= '9' }

func (h *packFmt) num(def int) int {
	if !h.digit() {
		return def
	}
	a := 0
	for {
		a = a*10 + int(h.fmt[h.i]-'0')
		h.i++
		if !h.digit() || a > (maxPackSize-9)/10 {
			return a
		}
	}
}

func (h *packFmt) numLimit(def int) int {
	n := h.num(def)
	if n > 16 || n <= 0 {
		h.L.RaiseError("integral size (%d) out of limits [1,16]", n)
	}
	return n
}

// option reads one option and its size.
func (h *packFmt) option() (packKind, int) {
	c := h.fmt[h.i]
	h.i++
	switch c {
	case 'b':
		return kInt, 1
	case 'B':
		return kUint, 1
	case 'h':
		return kInt, 2
	case 'H':
		return kUint, 2
	case 'l', 'j':
		return kInt, 8
	case 'L', 'J', 'T':
		return kUint, 8
	case 'f':
		return kFloat, 4
	case 'n', 'd':
		return kDouble, 8
	case 'i':
		return kInt, h.numLimit(4)
	case 'I':
		return kUint, h.numLimit(4)
	case 's':
		return kString, h.numLimit(8)
	case 'c':
		n := h.num(-1)
		if n == -1 {
			h.L.RaiseError("missing size for format option 'c'")
		}
		return kChar, n
	case 'z':
		return kZstr, 0
	case 'x':
		return kPadding, 1
	case 'X':
		return kPadAlign, 0
	case ' ':
	case '<', '=':
		h.little = true
	case '>':
		h.little = false
	case '!':
		h.maxalign = h.numLimit(8)
	default:
		h.L.RaiseError("invalid format option '%s'", h.fmt[h.i-1:h.i])
	}
	return kNop, 0
}

// details reads the next option, with the bytes of padding that align it
// after total bytes.
func (h *packFmt) details(total int64) (k packKind, size, pad int) {
	k, size = h.option()
	align := size
	if k == kPadAlign {
		if h.i >= len(h.fmt) {
			h.L.ArgError(h.arg, "invalid next option for option 'X'")
		}
		var next packKind
		next, align = h.option()
		if next == kChar || align == 0 {
			h.L.ArgError(h.arg, "invalid next option for option 'X'")
		}
	}
	if align <= 1 || k == kChar {
		return k, size, 0
	}
	if align > h.maxalign {
		align = h.maxalign
	}
	if align&(align-1) != 0 {
		h.L.ArgError(h.arg, "format asks for alignment not power of 2")
	}
	return k, size, (align - int(total&int64(align-1))) & (align - 1)
}

func (h *packFmt) more() bool { return h.i < len(h.fmt) }

func appendInt(out []byte, n uint64, size int, little, neg bool) []byte {
	var buf [16]byte
	for i := range size {
		var b byte
		if i < 8 {
			b = byte(n >> (8 * i))
		} else if neg {
			b = 0xff
		}
		if little {
			buf[i] = b
		} else {
			buf[size-1-i] = b
		}
	}
	return append(out, buf[:size]...)
}

// packInteger is argument n as a whole number of 64 bits: from -2^63, and
// up to below 2^63, or below 2^64 when unsigned is allowed.
func packInteger(L *LState, n int, unsigned bool) (v uint64, neg bool) {
	f := float64(L.CheckNumber(n))
	if f == math.Floor(f) {
		if f >= -(1<<63) && f < 1<<63 {
			return uint64(int64(f)), f < 0
		}
		if unsigned && f >= 1<<63 && f < 1<<64 {
			return uint64(f), false
		}
	}
	L.ArgError(n, "number has no integer representation")
	return 0, false
}

// packValues packs the arguments after the format, which is argument
// fmtArg, and whose first byte has the position start. A limit of 0 or
// more is the most bytes there are room for: the values past it raise
// "packed values do not fit in the buffer".
func packValues(L *LState, fmt string, fmtArg int, start int64, limit int) []byte {
	h := newPackFmt(L, fmt, fmtArg)
	var out []byte
	arg := fmtArg
	// reserve makes sure n bytes more fit.
	reserve := func(n int) {
		if limit >= 0 && n > limit-len(out) {
			L.RaiseError("packed values do not fit in the buffer")
		}
		if limit < 0 && int64(n) > maxPackSize-start-int64(len(out)) {
			L.RaiseError("resulting string too large")
		}
	}
	pad := func(n int) {
		out = slices.Grow(out, n)
		for range n {
			out = append(out, 0)
		}
	}
	for h.more() {
		k, size, ntoalign := h.details(start + int64(len(out)))
		arg++
		// The room goes before the value is looked at, so that a
		// buffer too small for the next option says so first.
		switch k {
		case kPadAlign, kNop, kZstr:
			reserve(ntoalign)
		case kPadding:
			reserve(ntoalign + 1)
		default:
			reserve(ntoalign + size)
		}
		switch k {
		case kInt:
			n, neg := packInteger(L, arg, false)
			if size < 8 {
				lim := int64(1) << (size*8 - 1)
				if v := int64(n); v < -lim || v >= lim {
					L.ArgError(arg, "integer overflow")
				}
			}
			pad(ntoalign)
			out = appendInt(out, n, size, h.little, neg)
		case kUint:
			n, _ := packInteger(L, arg, true)
			if size < 8 && n >= 1<<(size*8) {
				L.ArgError(arg, "unsigned overflow")
			}
			pad(ntoalign)
			out = appendInt(out, n, size, h.little, false)
		case kFloat, kDouble:
			f := float64(L.CheckNumber(arg))
			pad(ntoalign)
			if k == kFloat {
				out = appendUint32(out, math.Float32bits(float32(f)), h.little)
			} else {
				out = appendUint64(out, math.Float64bits(f), h.little)
			}
		case kChar:
			s := L.CheckString(arg)
			if len(s) > size {
				L.ArgError(arg, "string longer than given size")
			}
			pad(ntoalign)
			out = append(out, s...)
			pad(size - len(s))
		case kString:
			s := L.CheckString(arg)
			if size < 8 && uint64(len(s)) >= 1<<(size*8) {
				L.ArgError(arg, "string length does not fit in given size")
			}
			reserve(ntoalign + size + len(s))
			pad(ntoalign)
			out = appendInt(out, uint64(len(s)), size, h.little, false)
			out = append(out, s...)
		case kZstr:
			s := L.CheckString(arg)
			for i := range len(s) {
				if s[i] == 0 {
					L.ArgError(arg, "string contains zeros")
				}
			}
			reserve(ntoalign + len(s) + 1)
			pad(ntoalign)
			out = append(append(out, s...), 0)
		case kPadding:
			pad(ntoalign + 1)
			arg--
		default:
			// The padding of an X is the only part of it.
			pad(ntoalign)
			arg--
		}
	}
	return out
}

func appendUint32(out []byte, v uint32, little bool) []byte {
	if little {
		return binary.LittleEndian.AppendUint32(out, v)
	}
	return binary.BigEndian.AppendUint32(out, v)
}

func appendUint64(out []byte, v uint64, little bool) []byte {
	if little {
		return binary.LittleEndian.AppendUint64(out, v)
	}
	return binary.BigEndian.AppendUint64(out, v)
}

// readUint reads size bytes of data at pos. over is true when the bytes
// past the eighth are not all zero, so that the value is 2^64 or more.
func readUint[D ~string | ~[]byte](data D, pos, size int, little bool) (v uint64, over bool) {
	at := func(i int) byte {
		if little {
			return data[pos+i]
		}
		return data[pos+size-1-i]
	}
	for i := min(size, 8) - 1; i >= 0; i-- {
		v = v<<8 | uint64(at(i))
	}
	for i := 8; i < size; i++ {
		over = over || at(i) != 0
	}
	return v, over
}

// unpackInteger reads a whole number that a number holds exactly.
func unpackInteger[D ~string | ~[]byte](L *LState, data D, pos, size int, little, signed bool) LNumber {
	v, over := readUint(data, pos, size, little)
	fits := true
	if signed {
		if size < 8 {
			mask := uint64(1) << (size*8 - 1)
			v = (v ^ mask) - mask
		}
		// A signed number past 8 bytes must be the sign of its low 8.
		ext := byte(0)
		if int64(v) < 0 {
			ext = 0xff
		}
		for i := 8; i < size; i++ {
			b := data[pos+i]
			if !little {
				b = data[pos+size-1-i]
			}
			fits = fits && b == ext
		}
		f := float64(int64(v))
		fits = fits && f < 1<<63 && int64(f) == int64(v)
		if fits {
			return LNumber(f)
		}
	} else {
		f := float64(v)
		fits = !over && f < 1<<64 && uint64(f) == v
		if fits {
			return LNumber(f)
		}
	}
	L.RaiseError("%d-byte integer does not fit into a Lua number", size)
	return 0
}

// unpackValues pushes the values the format reads from data at pos, and
// then pos plus base, and returns how many it pushed. A read past the end
// of the data raises short, as an error of argument 2.
func unpackValues[D ~string | ~[]byte](L *LState, fmt string, fmtArg int, data D, pos int64, base int64, short string) int {
	h := newPackFmt(L, fmt, fmtArg)
	ld := int64(len(data))
	n := 0
	for h.more() {
		k, size, ntoalign := h.details(pos)
		if int64(ntoalign+size) > ld-pos {
			L.ArgError(2, short)
		}
		pos += int64(ntoalign)
		p := int(pos)
		n++
		switch k {
		case kInt, kUint:
			L.Push(unpackInteger(L, data, p, size, h.little, k == kInt))
		case kFloat:
			v, _ := readUint(data, p, 4, h.little)
			L.Push(LNumber(math.Float32frombits(uint32(v))))
		case kDouble:
			v, _ := readUint(data, p, 8, h.little)
			L.Push(LNumber(math.Float64frombits(v)))
		case kChar:
			L.Push(LString(string(data[p : p+size])))
		case kString:
			l, over := readUint(data, p, size, h.little)
			if over || l > uint64(ld-pos-int64(size)) {
				L.ArgError(2, short)
			}
			L.Push(LString(string(data[p+size : p+size+int(l)])))
			pos += int64(l)
		case kZstr:
			e := p
			for e < len(data) && data[e] != 0 {
				e++
			}
			if e >= len(data) {
				L.ArgError(2, "unfinished string for format 'z'")
			}
			L.Push(LString(string(data[p:e])))
			pos += int64(e-p) + 1
		default:
			n--
		}
		pos += int64(size)
	}
	L.Push(LNumber(pos + base))
	return n + 1
}

func strPack(L *LState) int {
	L.Push(LString(string(packValues(L, L.CheckString(1), 1, 0, -1))))
	return 1
}

func strUnpack(L *LState) int {
	fmt, data := L.CheckString(1), L.CheckString(2)
	pos := posRelat(optInteger(L, 3, 1), int64(len(data))) - 1
	if pos < 0 || pos > int64(len(data)) {
		L.ArgError(3, "initial position out of string")
	}
	return unpackValues(L, fmt, 1, data, pos, 1, "data string too short")
}

func strPackSize(L *LState) int {
	h := newPackFmt(L, L.CheckString(1), 1)
	var total int64
	for h.more() {
		k, size, ntoalign := h.details(total)
		if k == kString || k == kZstr {
			L.ArgError(1, "variable-length format")
		}
		if total > maxPackSize-int64(size+ntoalign) {
			L.ArgError(1, "format result too large")
		}
		total += int64(size + ntoalign)
	}
	L.Push(LNumber(total))
	return 1
}
