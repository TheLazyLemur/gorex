package rexlua

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	lua "github.com/yuin/gopher-lua"
)

// Lua values become JSON as they do in an API call: a table whose keys
// are 1 to n an array, any other table, an empty one too, an object
// whose keys are strings or numbers. JSON becomes Lua with null left
// out, in an array too.

func init() {
	bodies["rex.json.encode"] = (*run).jsonEncode
	bodies["rex.json.decode"] = (*run).jsonDecode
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
	}
	return nil, fmt.Errorf("cannot encode Lua %s as JSON", v.Type())
}

// encodeJSON is v as JSON, compact or indented two spaces, with <, > and
// & escaped as encoding/json escapes them.
func encodeJSON(v lua.LValue, indent bool) ([]byte, error) {
	g, err := goValue(v)
	if err != nil {
		return nil, err
	}
	if indent {
		return json.MarshalIndent(g, "", "  ")
	}
	return json.Marshal(g)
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
	return luaValue(L, v)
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

func luaValue(L *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case bool:
		return lua.LBool(v)
	case string:
		return lua.LString(v)
	case json.Number:
		f, _ := strconv.ParseFloat(string(v), 64) // ±Inf or 0 past a float64's range
		return lua.LNumber(f)
	case []any:
		t := L.NewTable()
		for _, e := range v {
			if e != nil {
				t.Append(luaValue(L, e))
			}
		}
		return t
	case map[string]any:
		t := L.NewTable()
		for k, e := range v {
			if e != nil {
				t.RawSetString(k, luaValue(L, e))
			}
		}
		return t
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
	b, err := encodeJSON(L.Get(1), indent)
	if err != nil {
		return failed(L, "rex.json.encode: "+err.Error())
	}
	L.Push(lua.LString(b))
	return 1
}

// jsonDecode is rex.json.decode(text): the value, or nil and why not.
func (r *run) jsonDecode(L *lua.LState) int {
	text, ok := L.Get(1).(lua.LString)
	if !ok {
		return failed(L, fmt.Sprintf("rex.json.decode: text is a string, not %s", L.Get(1).Type()))
	}
	v, err := decodeJSON([]byte(text))
	if err != nil {
		return failed(L, "rex.json.decode: the text is not JSON")
	}
	L.Push(luaValue(L, v))
	return 1
}

// failed returns nil and msg, as a function that fails without raising
// an error does.
func failed(L *lua.LState, msg string) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(msg))
	return 2
}
