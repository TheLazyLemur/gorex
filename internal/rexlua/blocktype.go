package rexlua

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	lua "github.com/yuin/gopher-lua"

	"gorex/internal/blockplugin"
	"gorex/internal/keys"
	"gorex/internal/tui"
)

// rex.block_type{ ... } declares a block type in a Lua module that
// rex.plugin names. What it takes and what it says of a mistake are Rex
// 1.1.0-preview.2's.

func init() {
	bodies["rex.block_type"] = (*run).blockType
}

// blockType is a declared block type.
type blockType struct {
	// name is creator and flavor, joined by a dot.
	name, creator, flavor string
	title, description    string
	// source is where it was declared.
	source  string
	options *schema
	// own are the functions of the declaration that self does not have:
	// create, close and key. proto is the table rex.block_type returned,
	// where self finds what it has not itself.
	own, proto *lua.LTable
	// The rest is read from proto once the file has loaded.
	draw, create, close, key *lua.LFunction

	keys    map[string]namedFunction
	on      map[string]*lua.LFunction
	methods map[string]*typeMethod
	events  map[string]*schema
}

// namedFunction is a function and the name it was given under.
type namedFunction struct {
	name string
	fn   *lua.LFunction
}

// typeMethod is a method of a block type, and as the plugin's catalog has
// it: fields is what a declaration alike has too.
type typeMethod struct {
	run    *lua.LFunction
	input  *schema
	source string
	typ    string
	entry  methodEntry
}

type methodEntry struct {
	Description string          `json:"description,omitzero"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	Actions     []methodAction  `json:"actions,omitempty"`
}

type methodAction struct {
	Name        string          `json:"name"`
	Title       string          `json:"title"`
	Description string          `json:"description,omitzero"`
	Category    string          `json:"category,omitzero"`
	Keywords    string          `json:"keywords,omitzero"`
	Args        json.RawMessage `json:"args,omitempty"`
	Repeats     bool            `json:"repeats,omitzero"`
}

// schema is a JSON Schema, as the catalog has it and as it checks a value.
type schema struct {
	raw      json.RawMessage
	resolved *jsonschema.Resolved
}

// check is what is wrong with the JSON value raw, if anything.
func (s *schema) check(raw json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	return s.resolved.Validate(v)
}

// blockSchema reads the args, options or events' fields of a block type as
// a schema; its error goes on from the name of what holds v. A field it does
// not name is a mistake, but not for args, which let it through.
func blockSchema(v lua.LValue, args bool) (*schema, error) {
	raw, err := argsSchema(v)
	if err != nil {
		return nil, err
	}
	js := new(jsonschema.Schema)
	if err := json.Unmarshal(raw, js); err != nil {
		return nil, fmt.Errorf(": %w", err)
	}
	s := new(schema)
	if s.raw, err = json.Marshal(js); err != nil {
		return nil, fmt.Errorf(": %w", err)
	}
	if args {
		js.AdditionalProperties = nil
	}
	if s.resolved, err = js.Resolve(nil); err != nil {
		return nil, fmt.Errorf(": %w", err)
	}
	return s, nil
}

// typeFields are the fields rex.block_type takes, and what each is.
var typeFields = map[string]lua.LValueType{
	"name": lua.LTString, "title": lua.LTString, "description": lua.LTString,
	"draw": lua.LTFunction, "key": lua.LTFunction, "create": lua.LTFunction, "close": lua.LTFunction,
	"options": lua.LTTable, "events": lua.LTTable, "methods": lua.LTTable, "keys": lua.LTTable, "on": lua.LTTable,
}

var (
	creatorName = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
	flavorName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	memberName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

const notDeclared = ", so this block type is not declared"

// kinds are the words for what a field is to be.
var kinds = map[lua.LValueType]string{lua.LTString: "a string", lua.LTFunction: "a function", lua.LTTable: "a table", lua.LTBool: "a boolean"}

// field reads t's field, which is to be of a kind, nil for none.
func field(t *lua.LTable, name string, kind lua.LValueType) (lua.LValue, error) {
	v := t.RawGetString(name)
	if v != lua.LNil && v.Type() != kind {
		return nil, fmt.Errorf("field %q must be %s, got %s", name, kinds[kind], v.Type())
	}
	return v, nil
}

// blockType is rex.block_type{ ... }. It returns the type's prototype, for
// a declaration with a mistake too, so that the file goes on.
func (r *run) blockType(L *lua.LState) int {
	t := &blockType{source: r.where(L), own: L.NewTable(), proto: L.NewTable()}
	for _, name := range []string{"keys", "on", "methods", "events"} {
		t.proto.RawSetString(name, L.NewTable())
	}
	L.Push(t.proto)
	decl, ok := L.Get(1).(*lua.LTable)
	if !ok {
		r.typeError(t, fmt.Errorf("expected a table, got %s", L.Get(1).Type()))
		return 1
	}
	if err := r.readType(t, decl); err != nil {
		r.typeError(t, err)
		return 1
	}
	if i := slices.IndexFunc(r.types, func(o *blockType) bool { return o.name == t.name }); i >= 0 {
		r.typeWarn(t, fmt.Sprintf("block type %q is already declared at %s, so this declaration replaces it", t.name, r.types[i].source))
		r.types = slices.Delete(r.types, i, i+1)
	}
	r.types = append(r.types, t)
	return 1
}

func (r *run) typeError(t *blockType, err error) {
	r.report(Diagnostic{Severity: "error", Source: t.source, Message: "rex.block_type: " + err.Error() + notDeclared})
}

func (r *run) typeWarn(t *blockType, msg string) {
	r.warn(t.source, "rex.block_type: "+msg)
}

// readType reads a declaration into t, or says why it is none.
func (r *run) readType(t *blockType, decl *lua.LTable) error {
	var unknown []string
	for k, v := decl.Next(lua.LNil); k != lua.LNil; k, v = decl.Next(k) { // in the order of pairs
		name, ok := k.(lua.LString)
		if !ok {
			return fmt.Errorf("field names must be strings, got %s", k.Type())
		}
		kind, ok := typeFields[string(name)]
		if !ok {
			unknown = append(unknown, string(name))
			continue
		}
		if _, err := field(decl, string(name), kind); err != nil {
			return err
		}
		switch name {
		case "key", "create", "close":
			t.own.RawSetString(string(name), v)
		case "draw", "keys", "on", "methods", "events":
			t.proto.RawSetString(string(name), v)
		}
	}
	slices.Sort(unknown)
	for _, name := range unknown {
		r.typeWarn(t, fmt.Sprintf("field %q is not supported by this version of Rex and was ignored", name))
	}
	t.name = lua.LVAsString(decl.RawGetString("name"))
	if t.name == "" {
		return errors.New(`field "name" is required`)
	}
	dot := strings.LastIndexByte(t.name, '.')
	if dot < 0 || !creatorName.MatchString(t.name[:dot]) || t.name[dot+1:] == "" {
		return fmt.Errorf(`block type name %q must be a creator name with at least two labels and a flavor, such as "example.demo.counter"`, t.name)
	}
	t.creator, t.flavor = t.name[:dot], t.name[dot+1:]
	if !flavorName.MatchString(t.flavor) {
		return fmt.Errorf("block type name %q: flavor %q must match %s", t.name, t.flavor, flavorName)
	}
	t.title = lua.LVAsString(decl.RawGetString("title"))
	if strings.TrimSpace(t.title) == "" {
		return fmt.Errorf(`block type %q: field "title" is required`, t.name)
	}
	if t.description = lua.LVAsString(decl.RawGetString("description")); t.description == "" {
		t.description = t.title
	}
	if v := decl.RawGetString("options"); v != lua.LNil {
		s, err := blockSchema(v, false)
		if err != nil {
			return fmt.Errorf(`block type %q: field "options"%w`, t.name, err)
		}
		t.options = s
	}
	return nil
}

// readProto reads what t's prototype holds, which a file may change until
// it has loaded.
func (r *run) readProto(t *blockType) error {
	in := func(err error) error { return fmt.Errorf("block type %q: %w", t.name, err) }
	function := func(name string) *lua.LFunction {
		for _, from := range []*lua.LTable{t.proto, t.own} {
			if fn, ok := from.RawGetString(name).(*lua.LFunction); ok {
				return fn
			}
		}
		return nil
	}
	t.draw, t.create, t.close, t.key = function("draw"), function("create"), function("close"), function("key")
	table := func(name string) *lua.LTable {
		if v, ok := t.proto.RawGetString(name).(*lua.LTable); ok {
			return v
		}
		return new(lua.LTable)
	}
	if err := r.readEvents(t, table("events")); err != nil {
		return in(err)
	}
	if err := r.readMethods(t, table("methods")); err != nil {
		return in(err)
	}
	warn := func(format string, args ...any) {
		r.typeWarn(t, fmt.Sprintf("block type %q: ", t.name)+fmt.Sprintf(format, args...))
	}
	t.keys = map[string]namedFunction{}
	eachNamed(table("keys"), func(name string, v lua.LValue, wrong lua.LValueType) {
		fn, isFn := v.(*lua.LFunction)
		if wrong != lua.LTNil {
			warn("keys: a key must be a string, got %s", wrong)
			return
		}
		key, err := blockKey(name)
		switch {
		case err != nil:
			warn("keys: %v, so it is ignored", err)
		case !isFn:
			warn("keys[%q] must be a function, got %s", name, v.Type())
		case t.keys[key].fn != nil:
			warn("keys %q and %q are the same key, so %q is ignored", t.keys[key].name, name, name)
		default:
			t.keys[key] = namedFunction{name, fn}
		}
	})
	t.on = map[string]*lua.LFunction{}
	eachNamed(table("on"), func(name string, v lua.LValue, wrong lua.LValueType) {
		fn, isFn := v.(*lua.LFunction)
		switch {
		case wrong != lua.LTNil:
			warn("on: an event name must be a string, got %s", wrong)
		case name == "":
			warn(`on[""]: an event name is required, so it is ignored`)
		case name == "key":
			warn(`on["key"]: keys are bound in the keys table, so it is ignored`)
		case !strings.Contains(name, ".") && !slices.Contains(blockEvents, name):
			warn("on[%q]: a block never receives this event, so it is ignored", name)
		case !isFn:
			warn("on[%q] must be a function, got %s", name, v.Type())
		default:
			t.on[name] = fn
		}
	})
	return nil
}

// blockEvents are the events a block may hear beside those of blocks, whose
// names have dots.
var blockEvents = []string{"paste", "mouse", "focus", "resize", "block_event", "client_connected", "block_created", "session_view_changed",
	"block_closed", "block_owner_changed", "client_connection_changed", "client_disconnected", "creator_changed"}

// eachNamed calls fn for each member of t, in order of their names; one
// whose name is no string comes first, with the type of its name as wrong.
func eachNamed(t *lua.LTable, fn func(name string, v lua.LValue, wrong lua.LValueType)) {
	members := map[string]lua.LValue{}
	t.ForEach(func(k, v lua.LValue) {
		if name, ok := k.(lua.LString); ok {
			members[string(name)] = v
		} else {
			fn("", v, k.Type())
		}
	})
	for _, name := range slices.Sorted(maps.Keys(members)) {
		fn(name, members[name], lua.LTNil)
	}
}

// blockKey is the standard spelling of a key a block's keys table names,
// which is one key, and may be one a US keyboard types with shift, as ?.
func blockKey(name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", fmt.Errorf("key sequence %q has an empty key", name)
	}
	mods, last := "", name
	if i := strings.LastIndexByte(strings.TrimSuffix(name, "+"), '+'); i >= 0 {
		mods, last = name[:i+1], name[i+1:]
	}
	if i := strings.Index(tui.Shifted, last); i >= 0 && len(last) == 1 && last != "+" {
		return keys.Parse(mods + "shift+" + tui.Unshifted[i:i+1])
	}
	if len(last) == 1 && last != strings.ToLower(last) {
		last = "shift+" + last
	}
	key, err := keys.Parse(mods + last)
	if err != nil {
		if mods == "" {
			_, err = keys.Parse(name)
		}
		return "", err
	}
	base := key[strings.LastIndexByte(strings.TrimSuffix(key, "+"), '+')+1:]
	switch {
	case len(base) == 1, slices.Contains([]string{"backspace", "enter", "space", "tab", "delete", "end", "home", "insert", "esc",
		"pageup", "pagedown", "up", "down", "left", "right"}, base):
	case base[0] == 'f' && len(base) < 4 && base != "f25" && strings.Trim(base[1:], "0123456789") == "":
	default:
		if strings.HasPrefix(base, "key_") || strings.HasPrefix(base, "digit_") {
			return "", fmt.Errorf("unknown key %q", name)
		}
		return "", fmt.Errorf("key %q never reaches a block", name)
	}
	return key, nil
}

// screenMembers are the methods and events Rex gives a block with a screen.
var screenMembers = map[string][]string{"method": {"write", "resize", "title", "ports"}, "event": {"bell", "title_changed"}}

func (r *run) readEvents(t *blockType, events *lua.LTable) (err error) {
	t.events = map[string]*schema{}
	eachNamed(events, func(name string, v lua.LValue, wrong lua.LValueType) {
		if err != nil {
			return
		}
		if err = checkMember("events", name, wrong); err != nil {
			return
		}
		fields, ok := v.(*lua.LTable)
		if !ok {
			err = fmt.Errorf("events.%s: must be a table that describes the fields, got %s", name, v.Type())
			return
		}
		var s *schema
		if !empty(fields) {
			var bad error
			if s, bad = blockSchema(fields, false); bad != nil {
				err = fmt.Errorf("events.%s%w", name, bad)
				return
			}
		}
		t.events[name] = s
	})
	return err
}

func checkMember(table, name string, wrong lua.LValueType) error {
	switch {
	case wrong != lua.LTNil:
		return fmt.Errorf("%s: a name must be a string, got %s", table, wrong)
	case !memberName.MatchString(name):
		return fmt.Errorf("%s: the name %q must be letters, digits and underscores, and not start with a digit", table, name)
	}
	return nil
}

func (r *run) readMethods(t *blockType, methods *lua.LTable) (err error) {
	t.methods = map[string]*typeMethod{}
	eachNamed(methods, func(name string, v lua.LValue, wrong lua.LValueType) {
		if err != nil {
			return
		}
		if err = checkMember("methods", name, wrong); err != nil {
			return
		}
		m := &typeMethod{source: t.source, typ: t.name}
		switch v := v.(type) {
		case *lua.LFunction:
			m.run = v
		case *lua.LTable:
			if err = r.readMethod(t, name, v, m); err != nil {
				if !strings.HasPrefix(err.Error(), "defining ") {
					err = fmt.Errorf("methods.%s: %w", name, err)
				}
				return
			}
		default:
			err = fmt.Errorf("methods.%s: must be a function or a table, got %s", name, v.Type())
			return
		}
		t.methods[name] = m
	})
	return err
}

// actionFields read what a method with a title and an action both have.
func actionFields(t *lua.LTable, a *methodAction) error {
	for _, f := range []struct {
		name string
		to   *string
	}{{"title", &a.Title}, {"description", &a.Description}, {"category", &a.Category}, {"keywords", &a.Keywords}} {
		v, err := field(t, f.name, lua.LTString)
		if err != nil {
			return err
		}
		*f.to = lua.LVAsString(v)
	}
	v, err := field(t, "repeats", lua.LTBool)
	if err != nil {
		return err
	}
	a.Repeats = v == lua.LTrue
	return nil
}

func (r *run) readMethod(t *blockType, name string, decl *lua.LTable, m *typeMethod) error {
	var bad error
	decl.ForEach(func(k, _ lua.LValue) {
		if k.Type() != lua.LTString {
			bad = fmt.Errorf("field names must be strings, got %s", k.Type())
		}
	})
	if bad != nil {
		return bad
	}
	r.unsupported(t, "methods."+name, decl, "run", "description", "title", "category", "keywords", "repeats", "args", "actions")
	run, err := field(decl, "run", lua.LTFunction)
	if err != nil {
		return err
	}
	if run == lua.LNil {
		return errors.New(`field "run" is required`)
	}
	m.run = run.(*lua.LFunction)
	own := methodAction{Name: name}
	if err := actionFields(decl, &own); err != nil {
		return err
	}
	m.entry.Description = own.Description
	hasTitle := decl.RawGetString("title") != lua.LNil
	switch {
	case hasTitle && strings.TrimSpace(own.Title) == "":
		return errors.New(`field "title" must not be empty`)
	case !hasTitle && (decl.RawGetString("category") != lua.LNil || decl.RawGetString("keywords") != lua.LNil || decl.RawGetString("repeats") != lua.LNil):
		return errors.New("category, keywords and repeats describe an action, so the method needs a title too")
	}
	var needs error // why the method cannot be called without arguments
	if v := decl.RawGetString("args"); v != lua.LNil {
		if m.input, err = blockSchema(v, true); err != nil {
			return fmt.Errorf(`field "args"%w`, err)
		}
		m.entry.InputSchema = m.input.raw
		needs = m.input.check([]byte("{}"))
	}
	if hasTitle {
		if needs != nil {
			return fmt.Errorf("a title makes the method an action, which is called with no arguments, but args needs some (%w). "+
				"Leave the title out, and give the arguments in actions, such as actions = { %s_example = { title = %q, args = { ... } } }", needs, name, own.Title)
		}
		m.entry.Actions = append(m.entry.Actions, own)
	}
	actions, err := field(decl, "actions", lua.LTTable)
	if err != nil || actions == lua.LNil {
		return err
	}
	eachNamed(actions.(*lua.LTable), func(an string, v lua.LValue, wrong lua.LValueType) {
		if err != nil {
			return
		}
		if wrong != lua.LTNil {
			an, wrong = "1", lua.LTNil // Rex reads a list's place as a name
		}
		if err = checkMember("actions", an, wrong); err != nil {
			return
		}
		decl, ok := v.(*lua.LTable)
		if !ok {
			err = fmt.Errorf("actions.%s must be a table, got %s", an, v.Type())
			return
		}
		r.unsupported(t, "methods."+name+".actions."+an, decl, "title", "args", "keywords", "repeats", "category", "description")
		a := methodAction{Name: an}
		if err = actionFields(decl, &a); err == nil && strings.TrimSpace(a.Title) == "" {
			if err = errors.New(`field "title" must not be empty`); decl.RawGetString("title") == lua.LNil {
				err = errors.New(`field "title" is required`)
			}
		}
		if err != nil {
			err = fmt.Errorf("actions.%s: %w", an, err)
			return
		}
		args, bad := field(decl, "args", lua.LTTable)
		switch {
		case bad != nil:
			err = fmt.Errorf("actions.%s: %w", an, bad)
		case args == lua.LNil && needs != nil:
			err = fmt.Errorf("actions.%s needs args, because the method does (%w)", an, needs)
		case args == lua.LNil:
		case m.input == nil && empty(args.(*lua.LTable)):
		case m.input == nil:
			err = fmt.Errorf("defining API method %q: action %q: method has no input schema, so the action cannot have args", name, an)
		default:
			if a.Args, bad = encodeObject(args); bad != nil {
				err = fmt.Errorf("actions.%s: field \"args\": %w", an, bad)
			} else if bad = m.input.check(a.Args); bad != nil {
				err = fmt.Errorf("defining API method %q: action %q: validating args: %w", name, an, bad)
			}
		}
		m.entry.Actions = append(m.entry.Actions, a)
	})
	return err
}

func empty(t *lua.LTable) bool {
	k, _ := t.Next(lua.LNil)
	return k == lua.LNil
}

// unsupported warns of the fields of t's member at path that are not known.
func (r *run) unsupported(t *blockType, path string, decl *lua.LTable, known ...string) {
	eachNamed(decl, func(name string, _ lua.LValue, wrong lua.LValueType) {
		if wrong == lua.LTNil && !slices.Contains(known, name) {
			r.typeWarn(t, fmt.Sprintf("block type %q: %s: field %q is not supported by this version of Rex and was ignored", t.name, path, name))
		}
	})
}

// encodeObject is a table as JSON, an object when it is empty.
func encodeObject(v lua.LValue) (json.RawMessage, error) {
	b, err := encodeJSON(v, false)
	if err == nil && string(b) == "[]" {
		b = []byte("{}")
	}
	return b, err
}

// catalog reads what the file left of each type's prototype and is what the
// plugin offers: a creator for each creator name, with a flavor for each of
// its types and the methods and events they share. A type that disagrees
// with one before it is left out.
func (r *run) catalog() []blockplugin.Creator {
	type creator struct {
		blockplugin.Creator
		types   []*blockType
		methods map[string]*typeMethod
		events  map[string]*typeEvent
	}
	var list []*creator
	byName := map[string]*creator{}
	kept := r.types[:0]
	for _, t := range r.types {
		err := r.readProto(t)
		c := byName[t.creator]
		if c == nil {
			c = &creator{Creator: blockplugin.Creator{Name: t.creator, Title: t.title, Description: t.description}, methods: map[string]*typeMethod{}, events: map[string]*typeEvent{}}
		}
		if err == nil {
			err = agrees(t, c.types, c.methods, c.events)
		}
		if err != nil {
			r.typeError(t, err)
			continue
		}
		if byName[t.creator] == nil {
			byName[t.creator] = c
			list = append(list, c)
		}
		for name, m := range t.methods {
			if c.methods[name] == nil {
				c.methods[name] = m
			}
		}
		for name, s := range t.events {
			if c.events[name] == nil {
				c.events[name] = &typeEvent{s, t}
			}
		}
		c.types = append(c.types, t)
		kept = append(kept, t)
	}
	r.types = kept
	slices.SortFunc(list, func(a, b *creator) int { return strings.Compare(a.Name, b.Name) })
	out := []blockplugin.Creator{}
	for _, c := range list {
		for _, t := range c.types {
			f := blockplugin.Flavor{Name: t.flavor, Title: t.title, Description: t.description}
			if t.draw != nil {
				f.UI = []string{"terminal"}
			}
			if t.options != nil {
				f.OptionsSchema = t.options.raw
			}
			c.Flavors = append(c.Flavors, f)
		}
		slices.SortFunc(c.Flavors, func(a, b blockplugin.Flavor) int { return strings.Compare(a.Name, b.Name) })
		api := struct {
			Events  map[string]json.RawMessage `json:"events,omitempty"`
			Methods map[string]methodEntry     `json:"methods,omitempty"`
		}{map[string]json.RawMessage{}, map[string]methodEntry{}}
		for name, m := range c.methods {
			api.Methods[name] = m.entry
		}
		for name, e := range c.events {
			api.Events[name] = e.raw()
		}
		if len(api.Events)+len(api.Methods) > 0 {
			b, err := json.Marshal(api)
			if err != nil {
				panic(fmt.Sprintf("rexlua: a catalog of names and schemas does not encode: %v", err))
			}
			c.API = b
		}
		out = append(out, c.Creator)
	}
	return out
}

// typeEvent is an event and the type that declared it.
type typeEvent struct {
	fields *schema
	typ    *blockType
}

func (e *typeEvent) raw() json.RawMessage {
	if e.fields == nil {
		return json.RawMessage("null")
	}
	return e.fields.raw
}

// actionNames is what is wrong with the names of the methods' actions, if
// anything: they are one list, apart from the methods' own.
func actionNames(methods map[string]*typeMethod) error {
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(methods)) {
		for _, a := range methods[name].entry.Actions {
			if a.Name != name && methods[a.Name] != nil {
				return fmt.Errorf("defining API method %q: action %q: name is used by method %q", name, a.Name, a.Name)
			}
			if seen[a.Name] {
				return fmt.Errorf("defining API method %q: action %q: duplicate name", name, a.Name)
			}
			seen[a.Name] = true
		}
	}
	return nil
}

// agrees is why t cannot share a creator with the types before it, which
// have methods and events: a member declared otherwise, or one that Rex
// gives each block with a screen.
func agrees(t *blockType, types []*blockType, methods map[string]*typeMethod, events map[string]*typeEvent) error {
	screen := t.draw != nil || slices.ContainsFunc(types, func(o *blockType) bool { return o.draw != nil })
	taken := func(kind, article, name string) error {
		if screen && slices.Contains(screenMembers[kind], name) {
			return fmt.Errorf("block type %q: %ss.%s needs another name, because Rex gives every block with a screen %s %s named %s, and a type of this creator has draw",
				t.name, kind, name, article, kind, name)
		}
		return nil
	}
	differs := func(kind, name, what, other, source string) error {
		return fmt.Errorf("block type %q: %ss.%s is also declared by %q, at %s, with different %s. Types that share the creator %s share its %ss, so declare it the same way in both, or use another name",
			t.name, kind, name, other, source, what, t.creator, kind)
	}
	for name := range methods {
		if err := taken("method", "a", name); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.methods)) {
		if err := taken("method", "a", name); err != nil {
			return err
		}
		m, o := t.methods[name], methods[name]
		if o == nil {
			continue
		}
		ma, _ := json.Marshal(m.entry.Actions)
		oa, _ := json.Marshal(o.entry.Actions)
		switch {
		case string(ma) != string(oa):
			return differs("method", name, "actions", o.typ, o.source)
		case string(m.entry.InputSchema) != string(o.entry.InputSchema):
			return differs("method", name, "args", o.typ, o.source)
		}
	}
	if err := actionNames(t.methods); err != nil {
		return fmt.Errorf("block type %q: %w", t.name, err)
	}
	all := maps.Clone(methods)
	maps.Copy(all, t.methods)
	if err := actionNames(all); err != nil {
		return fmt.Errorf("block type %q: together with the other types of the creator %s: %w", t.name, t.creator, err)
	}
	for name := range events {
		if err := taken("event", "an", name); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.events)) {
		if err := taken("event", "an", name); err != nil {
			return err
		}
		if o := events[name]; o != nil && string(o.raw()) != string((&typeEvent{fields: t.events[name]}).raw()) {
			return differs("event", name, "fields", o.typ.name, o.typ.source)
		}
	}
	return nil
}
