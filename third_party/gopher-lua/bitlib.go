package lua

import (
	"math"
	"math/bits"
	"strings"
)

// BitLibName is the name of the bit Library.
const BitLibName = "bit"

// OpenBit loads bit, LuaJIT's bit operations as Rex has them: each works on
// 32 bits and returns a signed number.
func OpenBit(L *LState) int {
	mod := L.RegisterModule(BitLibName, bitFuncs)
	L.Push(mod)
	return 1
}

var bitFuncs = map[string]LGFunction{
	"tobit":   func(L *LState) int { return pushBit(L, checkBit(L, 1)) },
	"bnot":    func(L *LState) int { return pushBit(L, ^checkBit(L, 1)) },
	"band":    bitFold(func(a, b int32) int32 { return a & b }),
	"bor":     bitFold(func(a, b int32) int32 { return a | b }),
	"bxor":    bitFold(func(a, b int32) int32 { return a ^ b }),
	"lshift":  bitShift(func(x uint32, n int) int32 { return int32(x << n) }),
	"rshift":  bitShift(func(x uint32, n int) int32 { return int32(x >> n) }),
	"arshift": bitShift(func(x uint32, n int) int32 { return int32(x) >> n }),
	"rol":     bitShift(func(x uint32, n int) int32 { return int32(bits.RotateLeft32(x, n)) }),
	"ror":     bitShift(func(x uint32, n int) int32 { return int32(bits.RotateLeft32(x, -n)) }),
	"bswap":   func(L *LState) int { return pushBit(L, int32(bits.ReverseBytes32(uint32(checkBit(L, 1))))) },
	"tohex":   bitToHex,
}

// toBit is f as 32 bits: rounded to the nearest whole number, halves to
// the even one, taken modulo 2^32, and NaN and the infinities as 0.
func toBit(f float64) int32 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return int32(uint32(int64(math.Mod(math.RoundToEven(f), 1<<32))))
}

func checkBit(L *LState, n int) int32 { return toBit(float64(L.CheckNumber(n))) }

func pushBit(L *LState, v int32) int {
	L.Push(LNumber(v))
	return 1
}

// bitFold is a function of one or more numbers, folded left to right.
func bitFold(op func(a, b int32) int32) LGFunction {
	return func(L *LState) int {
		acc := checkBit(L, 1)
		for i := 2; i <= L.GetTop(); i++ {
			acc = op(acc, checkBit(L, i))
		}
		return pushBit(L, acc)
	}
}

// bitShift is a function of a number and a count, which counts modulo 32.
func bitShift(op func(x uint32, n int) int32) LGFunction {
	return func(L *LState) int {
		x := checkBit(L, 1)
		n := checkBit(L, 2)
		return pushBit(L, op(uint32(x), int(n&31)))
	}
}

// maxHexDigits is the most digits bit.tohex writes, as Rex's does.
const maxHexDigits = 254

// bitToHex is bit.tohex(x[, n]): the low n digits of x, 8 by default,
// with a negative n for capitals, padded with zeros past 8.
func bitToHex(L *LState) int {
	x := uint32(checkBit(L, 1))
	n := int64(8)
	if L.Get(2) != LNil {
		n = int64(checkBit(L, 2))
	}
	digits := "0123456789abcdef"
	if n < 0 {
		digits = "0123456789ABCDEF"
		n = -n
	}
	n = min(n, maxHexDigits)
	var b strings.Builder
	for i := n - 1; i >= 0; i-- {
		d := byte('0')
		if i < 8 {
			d = digits[x>>(4*uint(i))&0xf]
		}
		b.WriteByte(d)
	}
	L.Push(LString(b.String()))
	return 1
}
