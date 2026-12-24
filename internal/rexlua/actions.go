package rexlua

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// Action is an action rex.action defines, as client.keymap lists it.
type Action struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Title       string          `json:"title"`
	Description string          `json:"description,omitempty"`
	Category    string          `json:"category,omitempty"`
	Keywords    string          `json:"keywords,omitempty"`
	Args        json.RawMessage `json:"args,omitempty"`
	Repeats     bool            `json:"repeats,omitempty"`
	// Source is where it was defined, as init.lua:3.
	Source string `json:"source"`
	// where is the same by its full path, as a warning names it.
	where string
	run   *lua.LFunction
}

// actions are a run's actions, in the order they were defined.
type actions []*Action

func (as actions) find(name string) *Action {
	for _, a := range as {
		if a.Name == name {
			return a
		}
	}
	return nil
}

func init() {
	bodies["rex.action"] = (*run).action
}

// actionName is what a custom action's name may be.
var actionName = regexp.MustCompile(`^[a-z0-9_]+$`)

// argTypes are the types an action's args may give in short.
var argTypes = []string{"string", "number", "integer", "boolean", "object", "array", "any"}

// action is rex.action{ ... }: a mistake is reported at the line and the
// action left out; a field GoRex does not know is left out with a
// warning.
func (r *run) action(L *lua.LState) int {
	t, ok := L.Get(1).(*lua.LTable)
	if !ok {
		r.fail(L, typeError("rex.action", "a table", L.Get(1)), "")
		return 0
	}
	a := &Action{Kind: "lua", Category: "Actions", Source: r.where(L), where: fullWhere(L)}
	strs := map[string]*string{"name": &a.Name, "title": &a.Title, "description": &a.Description, "category": &a.Category, "keywords": &a.Keywords}
	var unknown []string
	var bad string
	t.ForEach(func(k, v lua.LValue) {
		key := lua.LVAsString(k)
		switch {
		case bad != "":
		case strs[key] != nil:
			if v.Type() != lua.LTString {
				bad = fmt.Sprintf("rex.action: %s is a string, not %s", key, v.Type())
				return
			}
			*strs[key] = string(v.(lua.LString))
		case key == "run":
			fn, ok := v.(*lua.LFunction)
			if !ok {
				bad = fmt.Sprintf("rex.action: run is a function, not %s", v.Type())
				return
			}
			a.run = fn
		case key == "repeats":
			a.Repeats = lua.LVAsBool(v)
		case key == "args":
			schema, err := argsSchema(v)
			if err != nil {
				// As Rex's, err goes on from `field "args"`.
				bad = `rex.action: field "args"` + err.Error()
				return
			}
			a.Args = schema
		default:
			unknown = append(unknown, key)
		}
	})
	switch {
	case bad != "":
	case a.Name == "":
		bad = "rex.action: field \"name\" is required"
	case a.Title == "":
		bad = "rex.action: an action needs a title"
	case a.run == nil:
		bad = "rex.action: an action needs a run function"
	case strings.Contains(a.Name, "."):
		bad = fmt.Sprintf("rex.action: %q has a dot, which only a client's or a block's actions have", a.Name)
	case !actionName.MatchString(a.Name):
		bad = fmt.Sprintf("rex.action: action name %q must match [a-z0-9_]+", a.Name)
	}
	if bad != "" {
		r.fail(L, bad, "")
		return 0
	}
	slices.Sort(unknown)
	for _, u := range unknown {
		r.warn(a.Source, fmt.Sprintf("rex.action: GoRex has no field %q, so it is left out", u))
	}
	if i := slices.IndexFunc(r.actions, func(o *Action) bool { return o.Name == a.Name }); i >= 0 {
		r.warn(a.Source, fmt.Sprintf("action %q is already defined at %s, so this definition replaces it", a.Name, r.actions[i].where))
		r.actions = slices.Delete(r.actions, i, i+1)
	}
	r.actions = append(r.actions, a)
	return 0
}

// argsSchema is an action's args as a JSON Schema: a table with a type
// is one as written; otherwise each field names an argument and its type,
// a trailing ? making it optional.
func argsSchema(v lua.LValue) (json.RawMessage, error) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return nil, fmt.Errorf(" must be a table, got %s", v.Type())
	}
	if t.RawGetString("type") != lua.LNil {
		g, err := goValue(t)
		if err != nil {
			return nil, fmt.Errorf(": %w", err)
		}
		return json.Marshal(g)
	}
	props := map[string]any{}
	required := []string{}
	var err error
	eachNamed(t, func(name string, v lua.LValue, wrong lua.LValueType) {
		if err != nil {
			return
		}
		if wrong != lua.LTNil {
			err = fmt.Errorf(": shorthand names must be strings, got %s", wrong)
			return
		}
		s, ok := v.(lua.LString)
		if !ok {
			err = fmt.Errorf(": shorthand type for %q must be a string, got %s", name, v.Type())
			return
		}
		typ, optional := strings.CutSuffix(string(s), "?")
		if !slices.Contains(argTypes, typ) {
			err = fmt.Errorf(": unknown shorthand type %q for %q", s, name)
			return
		}
		prop := map[string]any{}
		if typ != "any" {
			prop["type"] = typ
		}
		props[name] = prop
		if !optional {
			required = append(required, name)
		}
	})
	if err != nil {
		return nil, err
	}
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		slices.Sort(required)
		schema["required"] = required
	}
	return json.Marshal(schema)
}

// act runs an action for scope, as origin asks, and returns what it
// returned, nil for nothing or true, and the client actions it queued.
// An error is where it happened, as init.lua:4: and what happened.
func (r *run) act(L *lua.LState, a *Action, args json.RawMessage, scope Scope, origin string) (lua.LValue, []Queued, error) {
	ctx, argsT := r.actArgs(L, args, scope, origin)
	saved, savedQueue, savedOrigin := r.scope, r.queued, r.origin
	queued := []Queued{}
	r.scope, r.queued, r.origin = scope, &queued, origin
	if savedQueue == nil {
		// Invoked by a function bound to a key, whose result carries no
		// client actions: the action's rex.client.queue fails, as Rex's.
		r.queued = nil
	}
	r.depth++
	defer func() { r.scope, r.queued, r.origin = saved, savedQueue, savedOrigin; r.depth-- }()
	if err := L.CallByParam(lua.P{Fn: a.run, NRet: 1, Protect: true}, ctx, argsT); err != nil {
		return lua.LNil, nil, r.luaError(err)
	}
	res := L.Get(-1)
	L.Pop(1)
	return res, queued, nil
}

// actArgs are an action's ctx, which names scope and origin, and args,
// the table of the JSON object args.
func (r *run) actArgs(L *lua.LState, args json.RawMessage, scope Scope, origin string) (*lua.LTable, lua.LValue) {
	ctx := L.NewTable()
	for k, v := range map[string]string{"session_id": scope.SessionID, "block_id": scope.BlockID, "client_id": scope.ClientID, "origin": origin, "server": scope.Server} {
		if v != "" {
			ctx.RawSetString(k, lua.LString(v))
		}
	}
	argsT := fromJSON(L, args)
	if _, ok := argsT.(*lua.LTable); !ok {
		argsT = L.NewTable()
	}
	return ctx, argsT
}

// luaError is an error Lua raised, as its message alone, a place in the
// file named from the run's directory.
func (r *run) luaError(err error) error {
	var msg string
	if api, ok := err.(*lua.ApiError); ok {
		msg = api.Object.String()
	} else {
		msg = err.Error()
	}
	if !r.named {
		msg = strings.Replace(msg, r.dir+string(os.PathSeparator), "", 1)
	}
	return &LuaError{Message: msg}
}

// LuaError is an error Lua code raised.
type LuaError struct{ Message string }

func (e *LuaError) Error() string { return e.Message }
