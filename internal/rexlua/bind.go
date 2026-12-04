package rexlua

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"gorex/internal/keys"

	lua "github.com/yuin/gopher-lua"
)

// Binding is a key the configuration file binds: to an action by its
// name, with its arguments, or to a Lua function, which the keymap names
// client.key.forward.
type Binding struct {
	// Keys are the keys pressed, one for each in a sequence, each in its
	// standard spelling; Mode the mode the binding belongs to, empty
	// outside every mode.
	Keys   []string
	Mode   string
	Action string
	// Args are the action's arguments as JSON, nil when there are none.
	Args json.RawMessage
	// Source is where it was bound, as keys.lua:3, the file named from
	// the configuration file's directory.
	Source string
	fn     *lua.LFunction
	// where is Source with the file's full path, as rex.bindings gives it.
	where string
}

// Forward is the action the keymap gives a key bound to a Lua function:
// the client sends such a key to client.key.
const Forward = "client.key.forward"

// Removal is what the configuration file takes off the keymap's layers
// beneath it: Keys, in Mode, bound to Action, or to anything when Action
// is empty; with no Keys, the whole of Mode.
type Removal struct {
	Keys         []string
	Mode, Action string
	Source       string
}

// Mode is a mode the configuration file declares with rex.mode.
type Mode struct {
	Name      string
	Exclusive bool
	Source    string
	where     string
}

// layer is what a run of the configuration file binds, removes and
// declares, in order, and the tables rex.bindings gave for its bindings.
type layer struct {
	bindings []*Binding
	removals []Removal
	modes    []*Mode
	tables   map[*lua.LTable]*Binding
}

func init() {
	bodies["rex.bind"] = (*run).bind
	bodies["rex.unbind"] = (*run).unbind
	bodies["rex.mode"] = (*run).mode
	bodies["rex.bindings"] = (*run).bindingsOf
	bodies["rex.modes"] = (*run).modesOf
}

// typeError is a function's diagnostic for an argument of the wrong type.
func typeError(fn, want string, v lua.LValue) string {
	return fmt.Sprintf("%s: expected %s, got %s", fn, want, v.Type())
}

// fail reports an error at the line that called the running function,
// which then does nothing.
func (r *run) fail(L *lua.LState, msg string, mode string) {
	r.diags = append(r.diags, Diagnostic{Severity: "error", Source: r.where(L), Message: msg, Mode: mode})
}

// fullWhere is the file and line that called the running function, the
// file by its full path.
func fullWhere(L *lua.LState) string {
	return luaWhere(L)
}

// keyArg reads a binding's keys, a string or a number, as the
// configuration file writes them, reporting a mistake as fn's.
func (r *run) keyArg(L *lua.LState, fn string, v lua.LValue) (mode string, ks []string, ok bool) {
	if v.Type() != lua.LTString && v.Type() != lua.LTNumber {
		r.fail(L, typeError(fn, "a string", v), "")
		return "", nil, false
	}
	mode, ks, err := keys.ParseBinding(lua.LVAsString(v))
	if err != nil {
		r.fail(L, err.Error(), "")
		return "", nil, false
	}
	return mode, ks, true
}

// bind is rex.bind(key, action[, args]) and rex.bind(key, fn): after the
// file has loaded, only a function can be bound, and only a key already
// bound to one as it loaded reaches it.
func (r *run) bind(L *lua.LState) int {
	key, target, args := L.Get(1), L.Get(2), L.Get(3)
	if key.Type() != lua.LTString && key.Type() != lua.LTNumber {
		r.fail(L, typeError("rex.bind", "a string", key), "")
		return 0
	}
	fn, isFn := target.(*lua.LFunction)
	if !isFn && target.Type() != lua.LTString {
		r.fail(L, typeError("rex.bind", "an action name or function", target), "")
		return 0
	}
	if r.ctx == configLater && !isFn {
		L.RaiseError("rex.bind: an action is bound as the file loads; once it has loaded, only a function can be")
	}
	if !isFn && args != lua.LNil && args.Type() != lua.LTTable {
		r.fail(L, typeError("rex.bind", "a table", args), "")
		return 0
	}
	mode, ks, ok := r.keyArg(L, "rex.bind", key)
	if !ok {
		return 0
	}
	b := &Binding{Keys: ks, Mode: mode, Source: r.where(L), where: fullWhere(L)}
	switch {
	case isFn && mode != "":
		r.fail(L, fmt.Sprintf("rex.bind: %q is in a mode, where a key can run an action only, not a function: bind it to an action rex.action defines", lua.LVAsString(key)), mode)
		return 0
	case isFn:
		b.fn = fn
	case lua.LVAsString(target) == "":
		L.RaiseError("action name is required")
	default:
		b.Action = lua.LVAsString(target)
		if t, ok := args.(*lua.LTable); ok {
			raw, err := toJSON(t)
			if err != nil {
				L.RaiseError("binding arguments: %v", err)
			}
			b.Args = raw
		}
	}
	r.keys.bindings = append(r.keys.bindings, b)
	return 0
}

// unbind is rex.unbind(key[, target]), rex.unbind{ mode = name } and
// rex.unbind(binding): it takes the file's own bindings off at once, and
// but for a function or a binding of rex.bindings, the layers' beneath
// as the keymap stacks them. It returns how many of the file's own
// bindings it took off.
func (r *run) unbind(L *lua.LState) int {
	arg := L.Get(1)
	if t, ok := arg.(*lua.LTable); ok {
		return r.unbindTable(L, t)
	}
	if arg.Type() != lua.LTString && arg.Type() != lua.LTNumber {
		r.fail(L, typeError("rex.unbind", "a string", arg), "")
		L.Push(lua.LNumber(0))
		return 1
	}
	target := L.Get(2)
	fn, isFn := target.(*lua.LFunction)
	if target != lua.LNil && !isFn && target.Type() != lua.LTString {
		r.fail(L, typeError("rex.unbind", "an action name or function", target), "")
		L.Push(lua.LNumber(0))
		return 1
	}
	mode, ks, ok := r.keyArg(L, "rex.unbind", arg)
	if !ok {
		L.Push(lua.LNumber(0))
		return 1
	}
	action := ""
	if target.Type() == lua.LTString {
		action = lua.LVAsString(target)
	}
	n := r.takeOff(func(b *Binding) bool {
		return b.Mode == mode && slices.Equal(b.Keys, ks) && (target == lua.LNil || isFn && b.fn == fn || !isFn && b.fn == nil && b.Action == action)
	})
	if !isFn && r.ctx == configLoad {
		r.keys.removals = append(r.keys.removals, Removal{Keys: ks, Mode: mode, Action: action, Source: r.where(L)})
	}
	L.Push(lua.LNumber(n))
	return 1
}

// unbindTable is rex.unbind{ mode = name } and rex.unbind(binding).
func (r *run) unbindTable(L *lua.LState, t *lua.LTable) int {
	if b, ok := r.keys.tables[t]; ok {
		n := r.takeOff(func(o *Binding) bool { return o == b })
		if n == 0 {
			r.fail(L, "rex.unbind: the binding rex.bindings gave is no longer bound", "")
		}
		L.Push(lua.LNumber(n))
		return 1
	}
	var other string
	t.ForEach(func(k, _ lua.LValue) {
		if other == "" && lua.LVAsString(k) != "mode" {
			other = lua.LVAsString(k)
		}
	})
	mode, isString := L.GetField(t, "mode").(lua.LString)
	switch {
	case other != "":
		r.fail(L, fmt.Sprintf("rex.unbind: a table names a whole mode, as { mode = name }, or is a binding rex.bindings gave, but this one has %q", other), "")
	case !isString:
		r.fail(L, "rex.unbind: a table names a whole mode, as { mode = name }, or is a binding rex.bindings gave", "")
	default:
		if err := keys.CheckMode(string(mode)); err != nil {
			r.fail(L, "rex.unbind: "+err.Error(), "")
			break
		}
		name := string(mode)
		n := r.takeOff(func(b *Binding) bool { return b.Mode == name })
		r.keys.removals = slices.DeleteFunc(r.keys.removals, func(rm Removal) bool { return rm.Mode == name })
		r.keys.modes = slices.DeleteFunc(r.keys.modes, func(m *Mode) bool { return m.Name == name })
		if r.ctx == configLoad {
			r.keys.removals = append(r.keys.removals, Removal{Mode: name, Source: r.where(L)})
		}
		L.Push(lua.LNumber(n))
		return 1
	}
	L.Push(lua.LNumber(0))
	return 1
}

// takeOff removes the file's bindings that match, and returns how many.
func (r *run) takeOff(match func(*Binding) bool) int {
	n := len(r.keys.bindings)
	r.keys.bindings = slices.DeleteFunc(r.keys.bindings, match)
	return n - len(r.keys.bindings)
}

// mode is rex.mode(name[, options]).
func (r *run) mode(L *lua.LState) int {
	name, opts := L.Get(1), L.Get(2)
	if name.Type() != lua.LTString {
		r.fail(L, typeError("rex.mode", "a string", name), "")
		return 0
	}
	if err := keys.CheckMode(lua.LVAsString(name)); err != nil {
		r.fail(L, "rex.mode: "+err.Error(), "")
		return 0
	}
	m := &Mode{Name: lua.LVAsString(name), Source: r.where(L), where: fullWhere(L)}
	if opts != lua.LNil {
		t, ok := opts.(*lua.LTable)
		if !ok {
			r.fail(L, typeError("rex.mode", "a table", opts), "")
			return 0
		}
		var unknown []string
		bad := false
		t.ForEach(func(k, v lua.LValue) {
			switch {
			case lua.LVAsString(k) != "exclusive":
				unknown = append(unknown, lua.LVAsString(k))
			case v.Type() != lua.LTBool:
				bad = true
				r.fail(L, fmt.Sprintf("rex.mode: exclusive is true or false, not a %s", v.Type()), "")
			default:
				m.Exclusive = v == lua.LTrue
			}
		})
		if bad {
			return 0
		}
		slices.Sort(unknown)
		for _, u := range unknown {
			r.warn(r.where(L), fmt.Sprintf("rex.mode: GoRex has no option %q, so it is left out", u))
		}
	}
	if i := slices.IndexFunc(r.keys.modes, func(o *Mode) bool { return o.Name == m.Name }); i >= 0 {
		r.diags = append(r.diags, Diagnostic{Severity: "warning", Source: m.Source, Mode: m.Name,
			Message: fmt.Sprintf("mode %q was declared before, at %s; these options replace those", m.Name, r.keys.modes[i].where)})
		r.keys.modes = slices.Delete(r.keys.modes, i, i+1)
	}
	r.keys.modes = append(r.keys.modes, m)
	return 0
}

// bindingsOf is rex.bindings([filter]): the file's bindings so far, as
// tables, each of which rex.unbind takes to remove it.
func (r *run) bindingsOf(L *lua.LState) int {
	filter := L.Get(1)
	var key []string
	var mode, action lua.LValue = lua.LNil, lua.LNil
	if filter != lua.LNil {
		t, ok := filter.(*lua.LTable)
		if !ok {
			r.fail(L, typeError("rex.bindings", "a table", filter), "")
			L.Push(L.NewTable())
			return 1
		}
		var bad string
		t.ForEach(func(k, _ lua.LValue) {
			if name := lua.LVAsString(k); bad == "" && name != "key" && name != "mode" && name != "action" {
				bad = name
			}
		})
		if bad != "" {
			r.fail(L, fmt.Sprintf("rex.bindings: a filter has key, mode and action alone, not %q", bad), "")
			L.Push(L.NewTable())
			return 1
		}
		mode, action = L.GetField(t, "mode"), L.GetField(t, "action")
		if k := L.GetField(t, "key"); k != lua.LNil {
			m, ks, err := keys.ParseBinding(lua.LVAsString(k))
			switch {
			case err != nil:
				r.fail(L, "rex.bindings: "+err.Error(), "")
				L.Push(L.NewTable())
				return 1
			case m != "":
				r.fail(L, fmt.Sprintf("rex.bindings: key %q names mode %q, which the filter gives as mode", lua.LVAsString(k), m), "")
				L.Push(L.NewTable())
				return 1
			}
			key = ks
		}
	}
	out := L.NewTable()
	if r.keys.tables == nil {
		r.keys.tables = map[*lua.LTable]*Binding{}
	}
	for _, b := range r.keys.bindings {
		if key != nil && !slices.Equal(b.Keys, key) || mode != lua.LNil && lua.LVAsString(mode) != b.Mode ||
			action != lua.LNil && lua.LVAsString(action) != b.Action {
			continue
		}
		t := L.NewTable()
		L.SetField(t, "key", lua.LString(strings.Join(b.Keys, ">")))
		if b.Mode != "" {
			L.SetField(t, "mode", lua.LString(b.Mode))
		}
		if b.fn != nil {
			L.SetField(t, "fn", b.fn)
		} else {
			L.SetField(t, "action", lua.LString(b.Action))
		}
		if b.Args != nil {
			L.SetField(t, "args", fromJSON(L, b.Args))
		}
		L.SetField(t, "source", lua.LString(b.where))
		r.keys.tables[t] = b
		out.Append(t)
	}
	L.Push(out)
	return 1
}

// modesOf is rex.modes(): the modes the file declared or bound so far.
func (r *run) modesOf(L *lua.LState) int {
	out := L.NewTable()
	for _, m := range r.keys.modeList() {
		t := L.NewTable()
		L.SetField(t, "name", lua.LString(m.Name))
		L.SetField(t, "exclusive", lua.LBool(m.Exclusive))
		L.SetField(t, "source", lua.LString(m.where))
		out.Append(t)
	}
	L.Push(out)
	return 1
}

// modeList is the layer's modes: those it declares, then those only its
// bindings name, in the order each first came.
func (l *layer) modeList() []*Mode {
	out := slices.Clone(l.modes)
	for _, b := range l.bindings {
		if b.Mode != "" && !slices.ContainsFunc(out, func(m *Mode) bool { return m.Name == b.Mode }) {
			out = append(out, &Mode{Name: b.Mode, Source: b.Source, where: b.where})
		}
	}
	return out
}

// toJSON is a Lua table as JSON: an array when its keys are 1 to n, an
// object otherwise, its keys strings or numbers.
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

// goValue is a Lua value as encoding/json takes it.
func goValue(v lua.LValue) (any, error) {
	switch v := v.(type) {
	case lua.LBool:
		return bool(v), nil
	case lua.LString:
		return string(v), nil
	case lua.LNumber:
		f := float64(v)
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, fmt.Errorf("JSON has no infinity or NaN")
		}
		return f, nil
	case *lua.LTable:
		n := v.Len()
		count := 0
		v.ForEach(func(lua.LValue, lua.LValue) { count++ })
		if n > 0 && n == count {
			arr := make([]any, n)
			for i := range n {
				e, err := goValue(v.RawGetInt(i + 1))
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
				err = fmt.Errorf("a JSON object's keys are strings, so a %s key cannot be one", k.Type())
				return
			}
			obj[lua.LVAsString(k)], err = goValue(e)
		})
		return obj, err
	}
	return nil, fmt.Errorf("JSON has no %s", v.Type())
}

// fromJSON is a JSON value as Lua has it.
func fromJSON(L *lua.LState, raw json.RawMessage) lua.LValue {
	var v any
	json.Unmarshal(raw, &v)
	return luaValue(L, v)
}

func luaValue(L *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case bool:
		return lua.LBool(v)
	case string:
		return lua.LString(v)
	case float64:
		return lua.LNumber(v)
	case []any:
		t := L.NewTable()
		for _, e := range v {
			t.Append(luaValue(L, e))
		}
		return t
	case map[string]any:
		t := L.NewTable()
		for k, e := range v {
			t.RawSetString(k, luaValue(L, e))
		}
		return t
	}
	return lua.LNil
}
