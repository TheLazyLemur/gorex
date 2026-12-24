package lua

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"weak"
)

type LValueType int

const (
	LTNil LValueType = iota
	LTBool
	LTNumber
	LTString
	LTFunction
	LTUserData
	LTThread
	LTTable
	LTChannel
)

var lValueNames = [9]string{"nil", "boolean", "number", "string", "function", "userdata", "thread", "table", "channel"}

func (vt LValueType) String() string {
	return lValueNames[int(vt)]
}

type LValue interface {
	String() string
	Type() LValueType
}

// LVIsFalse returns true if a given LValue is a nil or false otherwise false.
func LVIsFalse(v LValue) bool { return v == LNil || v == LFalse }

// LVIsFalse returns false if a given LValue is a nil or false otherwise true.
func LVAsBool(v LValue) bool { return v != LNil && v != LFalse }

// LVAsString returns string representation of a given LValue
// if the LValue is a string or number, otherwise an empty string.
func LVAsString(v LValue) string {
	switch sn := v.(type) {
	case LString, LNumber:
		return sn.String()
	default:
		return ""
	}
}

// LVCanConvToString returns true if a given LValue is a string or number
// otherwise false.
func LVCanConvToString(v LValue) bool {
	switch v.(type) {
	case LString, LNumber:
		return true
	default:
		return false
	}
}

// LVAsNumber tries to convert a given LValue to a number.
func LVAsNumber(v LValue) LNumber {
	switch lv := v.(type) {
	case LNumber:
		return lv
	case LString:
		if num, err := parseNumber(string(lv)); err == nil {
			return num
		}
	}
	return LNumber(0)
}

type LNilType struct{}

func (nl *LNilType) String() string   { return "nil" }
func (nl *LNilType) Type() LValueType { return LTNil }

var LNil = LValue(&LNilType{})

type LBool bool

func (bl LBool) String() string {
	if bool(bl) {
		return "true"
	}
	return "false"
}
func (bl LBool) Type() LValueType { return LTBool }

var LTrue = LBool(true)
var LFalse = LBool(false)

type LString string

func (st LString) String() string   { return string(st) }
func (st LString) Type() LValueType { return LTString }

// fmt.Formatter interface
func (st LString) Format(f fmt.State, c rune) {
	switch c {
	case 'd', 'i':
		if nm, err := parseNumber(string(st)); err != nil {
			defaultFormat(nm, f, 'd')
		} else {
			defaultFormat(string(st), f, 's')
		}
	case 'c', 'e', 'E', 'f', 'g', 'G', 'o', 'u', 'x', 'X':
		if nm, err := parseNumber(string(st)); err == nil {
			nm.Format(f, c)
		} else {
			defaultFormat(string(st), f, c)
		}
	default:
		defaultFormat(string(st), f, c)
	}
}

// String is nm as Rex's Lua prints it: inf, -inf, nan and -0 spelt so
// on every CPU, a whole number within int64's range in digits, and any
// other number as Go writes a float64.
func (nm LNumber) String() string {
	var a [32]byte
	return string(appendLNumber(a[:0], nm))
}

// appendLNumber appends nm as String spells it: any other number as the
// shortest digits that read back the same, in fixed notation from 1e-4 up
// to below 1e21 (padded with zeros) and with an exponent outside that, as
// Rex does. strconv's 'g' with the shortest digits turns to an exponent at
// 1e6 instead.
func appendLNumber(b []byte, nm LNumber) []byte {
	f := float64(nm)
	switch {
	case f != f:
		return append(b, "nan"...)
	case math.IsInf(f, 1):
		return append(b, "inf"...)
	case math.IsInf(f, -1):
		return append(b, "-inf"...)
	case f == 0 && math.Signbit(f):
		return append(b, "-0"...)
	case isInteger(nm):
		return strconv.AppendInt(b, int64(nm), 10)
	}
	if abs := math.Abs(f); abs < 1e-4 || abs >= 1e21 {
		return strconv.AppendFloat(b, f, 'e', -1, 64)
	}
	return strconv.AppendFloat(b, f, 'f', -1, 64)
}

func (nm LNumber) Type() LValueType { return LTNumber }

// fmt.Formatter interface
func (nm LNumber) Format(f fmt.State, c rune) {
	switch c {
	case 'q', 's', 'v':
		defaultFormat(nm.String(), f, c)
	case 'b', 'c', 'd', 'U':
		defaultFormat(toInt64(nm), f, c)
	case 'o', 'x', 'X':
		// As C's printf: a negative number in two's complement.
		defaultFormat(uint64(toInt64(nm)), f, c)
	case 'u':
		defaultFormat(uint64(toInt64(nm)), f, 'd')
	case 'e', 'E', 'f', 'F', 'g', 'G':
		if fl := float64(nm); math.IsInf(fl, 0) || fl != fl {
			// As C's printf: inf, -inf or nan, padded to the width.
			s := nm.String()
			if f.Flag('+') && s[0] != '-' {
				s = "+" + s
			}
			w, _ := f.Width()
			if f.Flag('-') {
				fmt.Fprintf(f, "%-*s", w, s)
			} else {
				fmt.Fprintf(f, "%*s", w, s)
			}
			return
		}
		defaultFormat(float64(nm), f, c)
	case 'i':
		defaultFormat(toInt64(nm), f, 'd')
	default:
		if isInteger(nm) {
			defaultFormat(int64(nm), f, c)
		} else {
			defaultFormat(float64(nm), f, c)
		}
	}
}

type LTable struct {
	Metatable LValue

	array   []LValue
	dict    map[LValue]LValue
	strdict map[string]LValue
	keys    []LValue
	k2i     map[LValue]int
	// weak holds the entries of a table whose metatable sets __mode; its
	// own storage above is then nil (see weak.go).
	weak *weakTable
}

func (tb *LTable) String() string   { return fmt.Sprintf("table: %p", tb) }
func (tb *LTable) Type() LValueType { return LTTable }

type LFunction struct {
	IsG       bool
	Env       *LTable
	Proto     *FunctionProto
	GFunction LGFunction
	Upvalues  []*Upvalue
}
type LGFunction func(*LState) int

func (fn *LFunction) String() string   { return fmt.Sprintf("function: %p", fn) }
func (fn *LFunction) Type() LValueType { return LTFunction }

type Global struct {
	MainThread    *LState
	CurrentThread *LState
	Registry      *LTable
	Global        *LTable

	builtinMts map[int]LValue
	tempFiles  []*os.File
	gccount    int32
	// random is math.random's generator, the state's own, so that
	// math.randomseed gives each script the same numbers.
	random *rand.Rand
	// profile is the profile that runs, nil for none.
	profile *profiler
	// weakTables are the state's weak tables, for collectgarbage; the list
	// is pruned when it reaches weakLimit.
	weakTables []weak.Pointer[weakTable]
	weakLimit  int
}

type LState struct {
	G       *Global
	Parent  *LState
	Env     *LTable
	Panic   func(*LState)
	Dead    bool
	Options Options

	stop         int32
	reg          *registry
	stack        callFrameStack
	alloc        *allocator
	currentFrame *callFrame
	wrapped      bool
	resumedByGo  bool   // a coroutine Resume runs, which keeps where it failed
	failedAt     string // the traceback of its error
	uvcache      *Upvalue
	hasErrorFunc bool
	// cCalls counts the Lua a Go function runs on this thread, as pcall,
	// a metamethod or a sort's comparison does, which cannot yield.
	cCalls      int
	mainLoop    func(*LState, *callFrame)
	ctx         context.Context
	ctxCancelFn context.CancelFunc
	// done is ctx.Done(), taken once, as the main loop checks it at
	// every instruction.
	done <-chan struct{}
}

func (ls *LState) String() string   { return fmt.Sprintf("thread: %p", ls) }
func (ls *LState) Type() LValueType { return LTThread }

type LUserData struct {
	Value     interface{}
	Env       *LTable
	Metatable LValue
}

func (ud *LUserData) String() string   { return fmt.Sprintf("userdata: %p", ud) }
func (ud *LUserData) Type() LValueType { return LTUserData }

type LChannel chan LValue

func (ch LChannel) String() string   { return fmt.Sprintf("channel: %p", ch) }
func (ch LChannel) Type() LValueType { return LTChannel }
