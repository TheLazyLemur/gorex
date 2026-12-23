package lua

import (
	"encoding/binary"
	"fmt"
	"math"
)

// BufferLibName is the name of the buffer Library.
const BufferLibName = "buffer"

// OpenBuffer loads buffer, Luau's blocks of bytes as Rex has them, with
// Rex's own pack and unpack. A buffer is a userdata that holds its bytes
// as a []byte; its offsets count from 0, and its reads and writes are
// little-endian.
func OpenBuffer(L *LState) int {
	mt := L.NewTable()
	methods := L.NewTable()
	mt.RawSetString("__index", methods)
	mt.RawSetString("__metatable", LString("buffer"))
	mt.RawSetString("__len", L.NewFunction(func(L *LState) int {
		L.Push(LNumber(len(checkBuffer(L, 1))))
		return 1
	}))
	mt.RawSetString("__tostring", L.NewFunction(func(L *LState) int {
		L.Push(LString(fmt.Sprintf("buffer: %p", L.Get(1))))
		return 1
	}))
	newBuffer := func(L *LState, b []byte) int {
		ud := L.NewUserData()
		ud.Value = b
		ud.Metatable = mt
		L.Push(ud)
		return 1
	}

	funcs := map[string]LGFunction{
		"create": func(L *LState) int {
			n := bufInteger(L, 1)
			if n < 0 || n > math.MaxInt32 {
				L.ArgError(1, "size must be from 0 to 2147483647")
			}
			return newBuffer(L, make([]byte, int(n)))
		},
		"fromstring": func(L *LState) int { return newBuffer(L, []byte(L.CheckString(1))) },
		"tostring": func(L *LState) int {
			L.Push(LString(string(checkBuffer(L, 1))))
			return 1
		},
		"len": func(L *LState) int {
			L.Push(LNumber(len(checkBuffer(L, 1))))
			return 1
		},
		"readstring": func(L *LState) int {
			b, off, count := checkBuffer(L, 1), bufInteger(L, 2), bufInteger(L, 3)
			checkBounds(L, 2, off, count, len(b))
			L.Push(LString(string(b[int(off):int(off+count)])))
			return 1
		},
		"writestring": func(L *LState) int {
			b, off, s := checkBuffer(L, 1), bufInteger(L, 2), L.CheckString(3)
			count := float64(len(s))
			if L.Get(4) != LNil {
				if count = bufInteger(L, 4); count < 0 || count > float64(len(s)) {
					L.ArgError(4, "count is not within the string")
				}
			}
			checkBounds(L, 2, off, count, len(b))
			copy(b[int(off):], s[:int(count)])
			return 0
		},
		"fill": func(L *LState) int {
			b, off, value := checkBuffer(L, 1), bufInteger(L, 2), bufBits(L, 3)
			count := math.NaN()
			if L.Get(4) != LNil {
				count = bufInteger(L, 4)
			}
			// An offset past either end is out of bounds as it stands,
			// whatever the count.
			checkBounds(L, 2, off, 0, len(b))
			if math.IsNaN(count) {
				count = float64(len(b)) - off
			}
			checkBounds(L, 2, off, count, len(b))
			for i := int(off); i < int(off+count); i++ {
				b[i] = byte(value)
			}
			return 0
		},
		"copy": func(L *LState) int {
			dst, dstOff, src := checkBuffer(L, 1), bufInteger(L, 2), checkBuffer(L, 3)
			srcOff, count := 0.0, math.NaN()
			if L.Get(4) != LNil {
				srcOff = bufInteger(L, 4)
			}
			if L.Get(5) != LNil {
				count = bufInteger(L, 5)
			}
			checkBounds(L, 4, srcOff, 0, len(src))
			if math.IsNaN(count) {
				count = float64(len(src)) - srcOff
			}
			checkBounds(L, 4, srcOff, count, len(src))
			checkBounds(L, 2, dstOff, count, len(dst))
			copy(dst[int(dstOff):int(dstOff+count)], src[int(srcOff):])
			return 0
		},
		"pack": func(L *LState) int {
			b, off, format := checkBuffer(L, 1), bufInteger(L, 2), L.CheckString(3)
			checkBounds(L, 2, off, 0, len(b))
			out := packValues(L, format, 3, int64(off), len(b)-int(off))
			copy(b[int(off):], out)
			L.Push(LNumber(int(off) + len(out)))
			return 1
		},
		"unpack": func(L *LState) int {
			b, off, format := checkBuffer(L, 1), bufInteger(L, 2), L.CheckString(3)
			checkBounds(L, 2, off, 0, len(b))
			return unpackValues(L, format, 3, b, int64(off), 0, "format reads past the end of the buffer")
		},
	}

	type number struct {
		name string
		size int
		get  func(b []byte) float64
		put  func(b []byte, v float64)
	}
	le := binary.LittleEndian
	for _, n := range []number{
		{"u8", 1, func(b []byte) float64 { return float64(b[0]) }, nil},
		{"i8", 1, func(b []byte) float64 { return float64(int8(b[0])) }, nil},
		{"u16", 2, func(b []byte) float64 { return float64(le.Uint16(b)) }, nil},
		{"i16", 2, func(b []byte) float64 { return float64(int16(le.Uint16(b))) }, nil},
		{"u32", 4, func(b []byte) float64 { return float64(le.Uint32(b)) }, nil},
		{"i32", 4, func(b []byte) float64 { return float64(int32(le.Uint32(b))) }, nil},
		{"f32", 4, func(b []byte) float64 { return float64(math.Float32frombits(le.Uint32(b))) },
			func(b []byte, v float64) { le.PutUint32(b, math.Float32bits(float32(v))) }},
		{"f64", 8, func(b []byte) float64 { return math.Float64frombits(le.Uint64(b)) },
			func(b []byte, v float64) { le.PutUint64(b, math.Float64bits(v)) }},
	} {
		funcs["read"+n.name] = func(L *LState) int {
			b, off := checkBuffer(L, 1), bufInteger(L, 2)
			checkBounds(L, 2, off, float64(n.size), len(b))
			L.Push(LNumber(n.get(b[int(off):])))
			return 1
		}
		funcs["write"+n.name] = func(L *LState) int {
			b, off, v := checkBuffer(L, 1), bufInteger(L, 2), L.CheckNumber(3)
			checkBounds(L, 2, off, float64(n.size), len(b))
			if n.put != nil {
				n.put(b[int(off):], float64(v))
				return 0
			}
			bits := bufBits(L, 3)
			for i := range n.size {
				b[int(off)+i] = byte(bits >> (8 * i))
			}
			return 0
		}
	}

	for name, fn := range funcs {
		methods.RawSetString(name, L.NewFunction(fn))
	}
	// A buffer is not a method of itself: create and fromstring take no
	// buffer first, and a method call passes one.
	mod := L.RegisterModule(BufferLibName, nil).(*LTable)
	methods.ForEach(func(k, v LValue) { mod.RawSet(k, v) })
	L.Push(mod)
	return 1
}

func checkBuffer(L *LState, n int) []byte {
	if ud, ok := L.Get(n).(*LUserData); ok {
		if b, ok := ud.Value.([]byte); ok {
			return b
		}
	}
	L.ArgError(n, "buffer expected, got "+L.Get(n).Type().String())
	return nil
}

// bufInteger is argument n as a whole number, which may be as large as a
// number goes: the bounds of the buffer take care of it.
func bufInteger(L *LState, n int) float64 {
	f := float64(L.CheckNumber(n))
	if f != math.Floor(f) { // also NaN
		L.ArgError(n, "number has no integer representation")
	}
	return f
}

// bufBits is the lowest 64 bits of argument n with its fraction cut off,
// as the two's complement of its integer part.
func bufBits(L *LState, n int) uint64 {
	f := float64(L.CheckNumber(n))
	if math.IsNaN(f) || math.IsInf(f, 0) {
		L.ArgError(n, "number has no integer representation")
	}
	t := math.Trunc(f)
	if math.Abs(t) < 1<<63 {
		return uint64(int64(t))
	}
	// Past 2^63 a number is a multiple of 2^11, so Mod is exact.
	m := math.Mod(t, 1<<64)
	if m < 0 {
		m += 1 << 64
	}
	return uint64(m)
}

// checkBounds raises an error of argument n unless size bytes from off
// lie within a buffer of length.
func checkBounds(L *LState, n int, off, size float64, length int) {
	if off < 0 || size < 0 || off+size > float64(length) {
		L.ArgError(n, fmt.Sprintf("out of bounds: offset %s, size %s, buffer length %d", LNumber(off), LNumber(size), length))
	}
}
