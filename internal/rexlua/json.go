package rexlua

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
)

// Lua values become JSON as they do in an API call: a table whose keys
// are 1 to n an array, any other table an object whose keys are strings
// or numbers, an empty one too unless its metatable's __jsontype is
// "array" (rex.json.array), and rex.json.null null. JSON becomes Lua with
// null left out, in an array too, unless decode is asked to keep it as
// rex.json.null.

func init() {
	bodies["rex.json.encode"] = (*run).jsonEncode
	bodies["rex.json.decode"] = (*run).jsonDecode
	bodies["rex.json.array"] = (*run).jsonArray
	members["json"] = []string{"encode", "decode", "array"}
}

// jsonNull is what rex.json.null's userdata holds.
type jsonNull struct{}

// isNull is whether v is rex.json.null.
func isNull(v *lua.LUserData) bool {
	_, ok := v.Value.(jsonNull)
	return ok
}

// isEmptyArray is whether t is a table with no members whose metatable
// marks it as an array, as rex.json.array does. Only the metatable's own
// fields count, as in Rex.
func isEmptyArray(t *lua.LTable) bool {
	if !isArrayMeta(t.Metatable) { // first: almost no table has a metatable, and Next boxes an array's first key
		return false
	}
	k, _ := t.Next(lua.LNil)
	return k == lua.LNil
}

func isArrayMeta(mt lua.LValue) bool {
	m, ok := mt.(*lua.LTable)
	return ok && m.RawGetString("__jsontype") == lua.LString("array")
}

// goValue is a Lua value as encoding/json takes it; seen are the tables
// v lies in, which it may not contain.
func goValue(v lua.LValue, seen ...*lua.LTable) (any, error) {
	switch v := v.(type) {
	case *lua.LNilType:
		return nil, nil
	case lua.LBool:
		return bool(v), nil
	case lua.LString:
		return string(v), nil
	case lua.LNumber:
		f := float64(v)
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errors.New("cannot encode infinity or NaN as JSON")
		}
		return f, nil
	case *lua.LTable:
		for _, t := range seen {
			if t == v {
				return nil, errors.New("cannot encode a table that contains itself")
			}
		}
		seen = append(seen, v)
		v = v.Strong()
		if isEmptyArray(v) {
			return []any{}, nil
		}
		count := 0
		v.ForEach(func(lua.LValue, lua.LValue) { count++ })
		if n := v.MaxN(); n > 0 && n == count {
			arr := make([]any, n)
			for i := range n {
				e, err := goValue(v.RawGetInt(i+1), seen...)
				if err != nil {
					return nil, err
				}
				arr[i] = e
			}
			return arr, nil
		}
		obj := map[string]any{}
		var err error
		v.ForEach(func(k, e lua.LValue) {
			if err != nil {
				return
			}
			if k.Type() != lua.LTString && k.Type() != lua.LTNumber {
				err = fmt.Errorf("cannot encode Lua table key %s as JSON object key", k.Type())
				return
			}
			obj[lua.LVAsString(k)], err = goValue(e, seen...)
		})
		return obj, err
	case *lua.LUserData:
		if h, ok := v.Value.(*blockHandle); ok {
			return h.block, nil
		}
		if isNull(v) {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("cannot encode Lua %s as JSON", v.Type())
}

// jsonDepth is how deeply tables may nest in JSON, and jsonValues how many
// values there may be, as in Rex.
const (
	jsonDepth  = 10000
	jsonValues = 8 << 20
)

var errJSONValues = fmt.Errorf("cannot encode more than %d values, counting a table once for every place it appears", jsonValues)

// jsonEncoder writes a Lua value as JSON straight into buf, as Rex's
// does: a first pass finds the first error in the order pairs visits,
// the second writes.
type jsonEncoder struct {
	buf     []byte
	stack   []*lua.LTable // the tables the pass is in, outermost first
	values  int           // how many the first pass has seen
	members []jsonMember  // the members of the objects being written
}

type jsonMember struct {
	key   string
	value lua.LValue
}

var jsonEncoders = sync.Pool{New: func() any { return new(jsonEncoder) }}

// getEncoder is a pooled encoder, its buf empty.
func getEncoder() *jsonEncoder {
	e := jsonEncoders.Get().(*jsonEncoder)
	e.buf = e.buf[:0]
	return e
}

func putEncoder(e *jsonEncoder) {
	if cap(e.buf) > 64<<10 { // one huge value should not pin its buffer
		return
	}
	clear(e.stack[:cap(e.stack)])
	jsonEncoders.Put(e)
}

// encodeJSON is v as JSON, compact or indented two spaces, with <, > and
// & escaped as encoding/json escapes them.
func encodeJSON(v lua.LValue, indent bool) ([]byte, error) {
	e := getEncoder()
	defer putEncoder(e)
	if err := e.encode(v, indent); err != nil {
		return nil, err
	}
	return slices.Clone(e.buf), nil
}

// encode writes v to e.buf, or says why it has no JSON form.
func (e *jsonEncoder) encode(v lua.LValue, indent bool) error {
	e.values = 0
	if err := e.check(v); err != nil {
		return err
	}
	e.write(v, indent, 0)
	return nil
}

// check is the first error writing v would meet, in the order pairs
// visits a table's members, a table's own cycle before its depth.
func (e *jsonEncoder) check(v lua.LValue) error {
	if e.values++; e.values > jsonValues {
		return errJSONValues
	}
	switch v := v.(type) {
	case *lua.LNilType, lua.LBool, lua.LString:
		return nil
	case lua.LNumber:
		if f := float64(v); math.IsInf(f, 0) || math.IsNaN(f) {
			return errors.New("cannot encode infinity or NaN as JSON")
		}
		return nil
	case *lua.LTable:
		if slices.Contains(e.stack, v) {
			return errors.New("cannot encode a table that contains itself")
		}
		if len(e.stack) == jsonDepth {
			return fmt.Errorf("cannot encode tables nested more than %d deep", jsonDepth)
		}
		e.stack = append(e.stack, v)
		defer func() { e.stack = e.stack[:len(e.stack)-1] }()
		for k, x := v.Next(lua.LNil); k != lua.LNil; k, x = v.Next(k) {
			if t := k.Type(); t != lua.LTString && t != lua.LTNumber {
				return fmt.Errorf("cannot encode Lua table key %s as JSON object key", t)
			}
			if err := e.check(x); err != nil {
				return err
			}
		}
		return nil
	case *lua.LUserData:
		if _, ok := v.Value.(*blockHandle); ok || isNull(v) {
			return nil
		}
	}
	return fmt.Errorf("cannot encode Lua %s as JSON", v.Type())
}

// jsonArrayLen is n when t's keys are 1 to n, which makes it a JSON
// array, and 0 when it is an object.
func jsonArrayLen(t *lua.LTable) int {
	n := t.MaxN()
	if n == 0 {
		return 0
	}
	for i := 1; i <= n; i++ {
		if t.RawGetInt(i) == lua.LNil {
			return 0
		}
	}
	if k, _ := t.Next(lua.LNumber(n)); k != lua.LNil {
		return 0
	}
	return n
}

// write appends v, which check passed, at the indent level depth.
func (e *jsonEncoder) write(v lua.LValue, indent bool, depth int) {
	switch v := v.(type) {
	case *lua.LNilType:
		e.buf = append(e.buf, "null"...)
	case lua.LBool:
		e.buf = strconv.AppendBool(e.buf, bool(v))
	case lua.LString:
		e.buf = appendJSONString(e.buf, string(v))
	case lua.LNumber:
		e.buf = appendJSONNumber(e.buf, float64(v))
	case *lua.LUserData:
		if isNull(v) {
			e.buf = append(e.buf, "null"...)
		} else {
			e.buf = appendJSONString(e.buf, v.Value.(*blockHandle).block)
		}
	case *lua.LTable:
		v = v.Strong()
		if isEmptyArray(v) {
			e.buf = append(e.buf, "[]"...)
			return
		}
		if n := jsonArrayLen(v); n > 0 {
			e.buf = append(e.buf, '[')
			for i := 1; i <= n; i++ {
				e.separate(i > 1, indent, depth+1)
				e.write(v.RawGetInt(i), indent, depth+1)
			}
			e.separate(false, indent, depth)
			e.buf = append(e.buf, ']')
			return
		}
		e.writeObject(v, indent, depth)
	default:
		panic("rexlua: writing JSON check refused: " + v.Type().String())
	}
}

// writeObject appends t's members sorted by key, the last pairs visits
// winning where a number and a string make the same key.
//
// shortcut: Rex keeps an integer key past a hole, as t[10] in an empty t,
// in the hash part in the order it was set, and GoRex's gopher-lua in the
// array part, so a string key the same as such a number can win
// differently; match Rex's table layout if that ever matters.
func (e *jsonEncoder) writeObject(t *lua.LTable, indent bool, depth int) {
	start := len(e.members)
	for k, x := t.Next(lua.LNil); k != lua.LNil; k, x = t.Next(k) {
		key, ok := k.(lua.LString)
		if !ok { // a number, which Rex writes in full, 1e100 too
			key = lua.LString(strconv.FormatFloat(float64(k.(lua.LNumber)), 'f', -1, 64))
		}
		e.members = append(e.members, jsonMember{string(key), x})
	}
	ms := e.members[start:]
	slices.SortStableFunc(ms, func(a, b jsonMember) int { return strings.Compare(a.key, b.key) })
	e.buf = append(e.buf, '{')
	first := true
	for i, m := range ms {
		if i+1 < len(ms) && ms[i+1].key == m.key {
			continue
		}
		e.separate(!first, indent, depth+1)
		first = false
		e.buf = appendJSONString(e.buf, m.key)
		e.buf = append(e.buf, ':')
		if indent {
			e.buf = append(e.buf, ' ')
		}
		e.write(m.value, indent, depth+1)
	}
	clear(ms)
	e.members = e.members[:start]
	if !first {
		e.separate(false, indent, depth)
	}
	e.buf = append(e.buf, '}')
}

// separate appends what comes before an element at depth, and before an
// array's or object's end, which an empty one has none of.
func (e *jsonEncoder) separate(comma, indent bool, depth int) {
	if comma {
		e.buf = append(e.buf, ',')
	}
	if indent {
		e.buf = append(e.buf, '\n')
		for range depth {
			e.buf = append(e.buf, "  "...)
		}
	}
}

// appendJSONNumber appends f as encoding/json writes a float64.
func appendJSONNumber(b []byte, f float64) []byte {
	if abs := math.Abs(f); abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		b = strconv.AppendFloat(b, f, 'e', -1, 64)
		// 1e-07 is 1e-7
		if n := len(b); n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
			b[n-2] = b[n-1]
			b = b[:n-1]
		}
		return b
	}
	return strconv.AppendFloat(b, f, 'f', -1, 64)
}

// appendJSONString appends s quoted as encoding/json quotes it, <, > and &
// escaped too, but each byte that is not UTF-8 a U+FFFD, as in Rex.
func appendJSONString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= ' ' && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
				i++
				continue
			}
			b = append(b, s[start:i]...)
			switch c {
			case '"', '\\':
				b = append(b, '\\', c)
			case '\b':
				b = append(b, '\\', 'b')
			case '\f':
				b = append(b, '\\', 'f')
			case '\n':
				b = append(b, '\\', 'n')
			case '\r':
				b = append(b, '\\', 'r')
			case '\t':
				b = append(b, '\\', 't')
			default:
				b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b = append(b, s[start:i]...)
			b = append(b, "\uFFFD"...)
		case r == '\u2028' || r == '\u2029':
			b = append(b, s[start:i]...)
			b = append(b, '\\', 'u', '2', '0', '2', hex[r&0xF])
		default:
			i += size
			continue
		}
		i += size
		start = i
	}
	b = append(b, s[start:]...)
	return append(b, '"')
}

// toJSON is a binding's arguments as JSON, with <, > and & as they are.
func toJSON(t *lua.LTable) (json.RawMessage, error) {
	v, err := goValue(t)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// fromJSON is a JSON value as Lua has it.
func fromJSON(L *lua.LState, raw json.RawMessage) lua.LValue {
	v, _ := decodeJSON(raw)
	return luaValue(L, v, nil)
}

// decodeJSON is one JSON value, its numbers json.Numbers, so that one
// too big for a float64 becomes an infinity in Lua, as in Rex.
func decodeJSON(text []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(text))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("more than one JSON value")
	}
	return v, nil
}

// luaValue is v as Lua has it, a null there as null, which is left out
// where null is nil.
func luaValue(L *lua.LState, v any, null lua.LValue) lua.LValue {
	switch v := v.(type) {
	case bool:
		return lua.LBool(v)
	case string:
		return lua.LString(v)
	case json.Number:
		f, _ := strconv.ParseFloat(string(v), 64) // ±Inf or 0 past a float64's range
		return lua.LNumber(f)
	case []any:
		t := L.CreateTable(len(v), 0) // sized: NewTable's default room costs more than a call
		for _, e := range v {
			if e != nil || null != nil {
				t.Append(luaValue(L, e, null))
			}
		}
		return t
	case map[string]any:
		t := L.CreateTable(0, len(v))
		for k, e := range v {
			if e != nil || null != nil {
				t.RawSetString(k, luaValue(L, e, null))
			}
		}
		return t
	}
	if null != nil { // a JSON null
		return null
	}
	return lua.LNil
}

// jsonEncode is rex.json.encode(value[, opts]): the text, or nil and why
// not.
func (r *run) jsonEncode(L *lua.LState) int {
	indent := false
	switch opts := L.Get(2).(type) {
	case *lua.LTable:
		indent = lua.LVAsBool(L.GetField(opts, "indent"))
	case *lua.LNilType:
	default:
		return failed(L, "rex.json.encode: options must be a table, got "+opts.Type().String())
	}
	e := getEncoder()
	defer putEncoder(e)
	if err := e.encode(L.Get(1), indent); err != nil {
		return failed(L, "rex.json.encode: "+err.Error())
	}
	L.Push(lua.LString(e.buf))
	return 1
}

// jsonDecode is rex.json.decode(text[, opts]): the value, or nil and why
// not. opts.keep_null, when true in Lua's sense, keeps null as
// rex.json.null.
func (r *run) jsonDecode(L *lua.LState) int {
	text, ok := L.Get(1).(lua.LString)
	if !ok {
		return failed(L, fmt.Sprintf("rex.json.decode: text is a string, not %s", L.Get(1).Type()))
	}
	v, err := decodeJSON([]byte(text))
	if err != nil {
		return failed(L, "rex.json.decode: text is not valid JSON")
	}
	var null lua.LValue
	if opts, ok := L.Get(2).(*lua.LTable); ok && lua.LVAsBool(L.GetField(opts, "keep_null")) {
		null = r.jsonNull(L)
	}
	L.Push(luaValue(L, v, null))
	return 1
}

// jsonNull is the run's rex.json.null, made on first use: the same
// userdata every time, so that decoded nulls compare equal to it.
func (r *run) jsonNull(L *lua.LState) *lua.LUserData {
	if r.null == nil {
		mt := L.NewTable()
		mt.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LString("null"))
			return 1
		}))
		mt.RawSetString("__metatable", lua.LString("rex.json.null"))
		r.null = &lua.LUserData{Value: jsonNull{}, Metatable: mt}
	}
	return r.null
}

// jsonArray is rex.json.array([t]): t, or a new table, which encodes as
// an array when empty. Every one shares a metatable, whose __jsontype is
// "array"; a table with another metatable is refused, which marking it
// would replace.
func (r *run) jsonArray(L *lua.LState) int {
	var t *lua.LTable
	switch v := L.Get(1).(type) {
	case *lua.LNilType:
		t = L.NewTable()
	case *lua.LTable:
		t = v
	default:
		L.RaiseError("rex.json.array: value must be a table, got %s", v.Type())
	}
	switch mt := t.Metatable.(type) {
	case *lua.LNilType:
		if r.arrayMeta == nil {
			r.arrayMeta = L.NewTable()
			r.arrayMeta.RawSetString("__jsontype", lua.LString("array"))
		}
		L.SetMetatable(t, r.arrayMeta)
	default:
		if !isArrayMeta(mt) {
			L.RaiseError("rex.json.array: table already has a metatable, which marking it would replace")
		}
	}
	L.Push(t)
	return 1
}

// failed returns nil and msg, as a function that fails without raising
// an error does.
func failed(L *lua.LState, msg string) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(msg))
	return 2
}
