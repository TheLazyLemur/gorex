//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
)

// method is one of Rex's methods as the server has it: what help.all says
// of it, and how it runs.
type method struct {
	name, description string
	// input and output are the schemas of the arguments and the result,
	// made from their types.
	input, output    *jsonschema.Schema
	request, respond string
	notes            []string
	// readOnly tells a method that changes nothing to save, and local
	// one that only a client of the local socket or pipe may call.
	readOnly, local bool
	// caller marks a method that always acts as the calling client.
	caller bool
	// gate is why the method may not run now, before its arguments are
	// read, as Rex's device policy refuses Tailscale's; nil when it may.
	gate func(*Server) error
	// mayOmit are required fields a request may leave out, as Rex lets
	// it.
	mayOmit []string
	// rexIn is the name of the type Rex decodes the arguments into,
	// which its JSON errors name.
	rexIn string
	// resolved is input resolved, which a session method that reads its
	// session_id first checks its arguments against.
	resolved func() (*jsonschema.Resolved, error)
	// nullIDs are required IDs that may be null, which the method looks
	// up as the zero ID, where Rex refuses the rest.
	nullIDs []string
	inType  reflect.Type
	outType reflect.Type
	run     func(s *Server, c *ctrl, params json.RawMessage) (any, error)
}

// def makes a method whose arguments decode into In and whose result is
// an Out, their schemas made from the types.
func def[In, Out any](name, description string, fn func(*Server, *ctrl, In) (Out, error)) *method {
	m := &method{name: name, description: description, rexIn: rexInput(name), inType: reflect.TypeFor[In](), outType: reflect.TypeFor[Out]()}
	m.input = schemaOf[In]()
	m.output = schemaOf[Out]()
	m.resolved = sync.OnceValues(func() (*jsonschema.Resolved, error) { return lenient(m.input).Resolve(nil) })
	m.run = func(s *Server, c *ctrl, params json.RawMessage) (any, error) {
		var in In
		if err := m.decode(params, &in); err != nil {
			return nil, err
		}
		return fn(s, c, in)
	}
	return m
}

// rexInputs are the types Rex decodes arguments into that rexInput does
// not name from the method: "" is an anonymous struct.
var rexInputs = map[string]string{
	"session.create": "CreateSessionInput", "session.destroy": "DestroySessionInput", "session.move": "MoveSessionInput",
	"session.transfer_window": "TransferWindowInput", "client.key": "", "client.set_script": "",
}

// rexInput is the name of the type Rex decodes a method's arguments
// into: the method's name in Go's case with Input after it, as
// ClientInspectInput, without the session of a session method that reads
// its session_id first, as CloseWindowInput.
func rexInput(name string) string {
	if in, ok := rexInputs[name]; ok {
		return in
	}
	if scopedSession(name) {
		name = strings.TrimPrefix(name, "session.")
	}
	return goCase(name) + "Input"
}

// goCase is a method's name as Go names a type, as ClientInspect.
func goCase(name string) string {
	var b strings.Builder
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '_' }) {
		b.WriteString(strings.ToUpper(w[:1]) + w[1:])
	}
	return b.String()
}

// decode decodes the method's arguments into v as Rex does, then refuses
// those it lacks, each in the words of the layer of Rex that does it for
// the method:
//   - a method that acts as its caller decodes them in the client's
//     handler, "client ... request: decoding m input", and refuses a
//     required field missing or null, "client ... request: f is required";
//   - a session method that reads its session_id first decodes the rest
//     as its "decoding input", then checks them against its JSON schema,
//     "validating input", where a null ID is there, and then refuses a
//     required ID that is null, "input: validating: f is required";
//   - the rest decode them in Rex's API layer, "netapi: decoding args",
//     and refuse a required field missing, "f is required".
//
// As Rex, it ignores the fields it does not know, so that a newer client
// can call an older server.
func (m *method) decode(params json.RawMessage, v any) error {
	fields, err := argFields(params)
	if err != nil {
		return err
	}
	if scopedSession(m.name) {
		return m.validate(params, v, fields)
	}
	prefix := fmt.Sprintf("netapi: decoding args for %q: ", m.name)
	if m.caller {
		prefix = fmt.Sprintf("%s: decoding %s input: ", callerRequest(m.name), m.name)
	}
	if msg := unmarshal(params, v, m.rexIn); msg != "" {
		return apiErr(CodeBadRequest, "%s%s", prefix, msg)
	}
	for _, name := range m.input.Required {
		raw, ok := fields[name]
		if slices.Contains(m.mayOmit, name) || ok && !(m.caller && string(raw) == "null") {
			continue
		}
		if m.caller {
			return apiErr(CodeBadRequest, "%s: %s is required", callerRequest(m.name), name)
		}
		return apiErr(CodeBadRequest, "%s is required", name)
	}
	return nil
}

// validate decodes a session method's arguments as decodeInput does,
// then refuses a required ID that is null.
func (m *method) validate(params json.RawMessage, v any, fields map[string]json.RawMessage) error {
	if err := decodeInput(params, v, m.rexIn, m.resolved); err != nil {
		return err
	}
	for _, name := range m.input.Required {
		if idKinds[name] != "" && string(fields[name]) == "null" && !slices.Contains(m.nullIDs, name) {
			return apiErr(CodeBadRequest, "input: validating: %s is required", name)
		}
	}
	return nil
}

// decodeInput decodes a request's input into v as Rex's session layer
// and block methods do, "decoding input", into Rex's type in, package
// and all, then checks it against its schema, "validating input", where
// a null field is there.
func decodeInput(params json.RawMessage, v any, in string, resolved func() (*jsonschema.Resolved, error)) error {
	fields, err := argFields(params)
	if err != nil {
		return apiErr(CodeBadRequest, "decoding input: json: cannot unmarshal %s into Go value of type %s", jsonKind(params), in)
	}
	if msg := unmarshal(params, v, in[strings.LastIndexByte(in, '.')+1:]); msg != "" {
		return apiErr(CodeBadRequest, "decoding input: %s", msg)
	}
	rs, err := resolved()
	if err != nil {
		panic(fmt.Sprintf("rex: the schema of %s does not resolve: %v", in, err))
	}
	instance := map[string]any{}
	for name, raw := range fields {
		var v any
		json.Unmarshal(raw, &v)
		instance[name] = v
	}
	if err := rs.Validate(instance); err != nil {
		return apiErr(CodeBadRequest, "validating input: %v", err)
	}
	return nil
}

// lenient is s without its additionalProperties false, which Rex's
// checks of a request leave out: a field it does not know is ignored.
func lenient(s *jsonschema.Schema) *jsonschema.Schema {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	var v any
	json.Unmarshal(b, &v)
	var strip func(v any)
	strip = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if v["additionalProperties"] == false {
				delete(v, "additionalProperties")
			}
			for _, e := range v {
				strip(e)
			}
		case []any:
			for _, e := range v {
				strip(e)
			}
		}
	}
	strip(v)
	b, _ = json.Marshal(v)
	out := new(jsonschema.Schema)
	if err := json.Unmarshal(b, out); err != nil {
		panic(err)
	}
	return out
}

// argFields are the top-level fields of a request's arguments, none
// when it has none.
func argFields(params json.RawMessage) (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	if p := bytes.TrimSpace(params); len(p) == 0 || bytes.Equal(p, []byte("null")) {
		return fields, nil
	}
	if err := json.Unmarshal(params, &fields); err != nil {
		return nil, apiErr(CodeBadRequest, "the arguments must be a JSON object")
	}
	return fields, nil
}

// unmarshal decodes params into v, and words a failure as Go's JSON
// words Rex's, "" when there is none: a field of the wrong type is a
// field of the type in, Rex's, of its rex tag's type, Rex's name for it,
// or else of its Go type, and an element of a list tagged so of the
// tag's element type. The error of a type that decodes itself, as some
// of Rex's do, is its own message.
func unmarshal(params json.RawMessage, v any, in string) string {
	if p := bytes.TrimSpace(params); len(p) == 0 || bytes.Equal(p, []byte("null")) {
		params = []byte("{}")
	}
	err := json.Unmarshal(params, v)
	var te *json.UnmarshalTypeError
	if err == nil {
		return ""
	} else if !errors.As(err, &te) || te.Field == "" {
		return err.Error()
	}
	typ := te.Type.String()
	name, rest, _ := strings.Cut(te.Field, ".")
	if f, ok := jsonField(reflect.TypeOf(v).Elem(), name); ok && f.Tag.Get("rex") != "" {
		switch tag := f.Tag.Get("rex"); {
		case rest == "":
			typ = tag
		case index(rest):
			typ = strings.TrimPrefix(tag, "[]")
		}
	}
	// Rex's JSON is Go's v1 on v2, which leaves "Go struct field" out of
	// a path that ends at an element of a list.
	into := "Go struct field "
	if index(te.Field[strings.LastIndexByte(te.Field, '.')+1:]) {
		into = ""
	}
	return fmt.Sprintf("json: cannot unmarshal %s into %s%s.%s of type %s", te.Value, into, in, te.Field, typ)
}

// index reports whether a step of a JSON path is an index into a list.
func index(step string) bool { return step != "" && strings.Trim(step, "0123456789") == "" }

// jsonField is the field of struct t, or of a struct it embeds, that JSON
// names name.
func jsonField(t reflect.Type, name string) (reflect.StructField, bool) {
	for _, f := range reflect.VisibleFields(t) {
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.IsExported() && !f.Anonymous && tag == name {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// readsOnly marks a method that changes nothing to save.
func (m *method) readsOnly() *method {
	m.readOnly = true
	return m
}

// optional lets a request leave out required fields, which Rex's
// schema requires but its server does not.
func (m *method) optional(fields ...string) *method {
	m.mayOmit = fields
	return m
}

// localOnly marks a method that only a client on the server's own
// machine, over its socket or pipe, may call.
func (m *method) localOnly() *method {
	m.local = true
	return m
}

// gatedBy refuses the method while gate gives an error.
func (m *method) gatedBy(gate func(*Server) error) *method {
	m.gate = gate
	return m
}

// looksUpNull lets a request give the required IDs ids as null, which
// the method looks up as the zero ID, as Rex's does.
func (m *method) looksUpNull(ids ...string) *method {
	m.nullIDs = ids
	return m
}

// asCaller marks a method that always acts as the calling client: a
// client_id is accepted only when it is the caller's own, as Lua's
// rex.client calls fill it in.
func (m *method) asCaller() *method {
	m.caller = true
	run := m.run
	m.run = func(s *Server, c *ctrl, params json.RawMessage) (any, error) {
		var fields map[string]json.RawMessage
		json.Unmarshal(params, &fields)
		raw, ok := fields["client_id"]
		var id string
		isString := json.Unmarshal(raw, &id) == nil
		switch {
		case !ok || isString && id == c.id:
			return run(s, c, params)
		case !isString:
			return nil, apiErr(CodeBadRequest, "%s: decoding %s input: \"client_id\" is not accepted: the request always acts as the calling client, %s", callerRequest(m.name), m.name, c.id)
		}
		return nil, apiErr(CodeBadRequest, "%s: decoding %s input: \"client_id\" is not accepted: the request always acts as the calling client, %s, and cannot act as %s", callerRequest(m.name), m.name, c.id, id)
	}
	return m
}

// example gives a request and its response, of the method's own types.
func (m *method) example(in, out any) *method {
	if reflect.TypeOf(in) != m.inType || reflect.TypeOf(out) != m.outType {
		panic("rex: the example of " + m.name + " is not of its types")
	}
	m.request, m.respond = indent(in), indent(out)
	return m
}

func (m *method) note(notes ...string) *method {
	m.notes = append(m.notes, notes...)
	return m
}

func indent(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(b)
}

// The schemas of types that are not made from their Go types: an ID that
// may be null, the enums, a layout a request gives, which Rex leaves
// open, and a view's layout, which nests itself.
var typeSchemas = map[reflect.Type]*jsonschema.Schema{
	reflect.TypeFor[ID]():         {Types: []string{"string", "null"}},
	reflect.TypeFor[hostRef]():    {Types: []string{"string", "null"}},
	reflect.TypeFor[direction]():  {Type: "string", Enum: []any{"horizontal", "vertical"}},
	reflect.TypeFor[side]():       {Type: "string", Enum: []any{"before", "after"}},
	reflect.TypeFor[compass]():    {Type: "string", Enum: []any{"left", "right", "up", "down"}},
	reflect.TypeFor[LayoutNode](): {Type: "object"},
	reflect.TypeFor[keyName]():    {Type: "string", Enum: keyNames()},
	reflect.TypeFor[keyAction]():  {Type: "string", Enum: []any{"press", "release", "repeat"}},
	reflect.TypeFor[ViewNode]():   viewNodeSchema(),
	reflect.TypeFor[rect]():       rectSchema(),
	reflect.TypeFor[position]():   positionSchema,
	// A variable's new value, or false or null to remove it.
	reflect.TypeFor[EnvVars](): {Type: "object", AdditionalProperties: &jsonschema.Schema{AnyOf: []*jsonschema.Schema{
		{Types: []string{"string", "number", "null"}}, {Const: jsonschema.Ptr[any](false)}}}},
	// A block method's own arguments, which block.method leaves open.
	reflect.TypeFor[json.RawMessage](): {},
}

// positionSchema is Rex's for a position.
var positionSchema = &jsonschema.Schema{Types: []string{"null", "string", "object"}, AnyOf: []*jsonschema.Schema{
	{Type: "string", Description: "The string cursor, the cell the cursor is on."},
	{Type: "object", Properties: map[string]*jsonschema.Schema{
		"tag": {Type: "string", Description: "Where x and y count from: active from the top left of the live screen, screen from the first row of the scrollback through the live screen, history from the first row of the scrollback to the last above the live screen. While a full-screen program runs, active and screen are its screen, and history has no rows."},
		"x":   {Type: "integer", Minimum: jsonschema.Ptr(0.0), Description: "The column, from 0 at the left."},
		"y":   {Type: "integer", Minimum: jsonschema.Ptr(0.0), Description: "The row, from 0 at the top."},
	}},
	{Type: "null"},
}}

// direction is a split's direction, side the side of a split a new
// layout goes on, and compass a way to move the focus.
type (
	direction string
	side      string
	compass   string
)

func (d *direction) UnmarshalJSON(b []byte) error {
	return nameJSON(b, (*string)(d), "split direction", "horizontal", "vertical")
}

func (s *side) UnmarshalJSON(b []byte) error {
	return nameJSON(b, (*string)(s), "side", "before", "after")
}

func (c *compass) UnmarshalJSON(b []byte) error {
	return nameJSON(b, (*string)(c), "direction", "left", "right", "up", "down")
}

// nameJSON decodes into v one of the names of a kind, as Rex's types that
// decode themselves do: null is "", which is no name, and the errors are
// their own, not a field's, so that Go's JSON neither names the field
// nor goes on past it.
func nameJSON(b []byte, v *string, kind string, names ...string) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(err.Error())
	}
	if !slices.Contains(names, s) {
		return fmt.Errorf("unknown %s %q", kind, s)
	}
	*v = s
	return nil
}

// rectSchema is a floating layer's bounds: an array, or an object.
func rectSchema() *jsonschema.Schema {
	n := func(d string) *jsonschema.Schema { return &jsonschema.Schema{Type: "number", Description: d} }
	return &jsonschema.Schema{AnyOf: []*jsonschema.Schema{
		{Type: "array", Items: &jsonschema.Schema{Type: "number"}, MinItems: jsonschema.Ptr(4), MaxItems: jsonschema.Ptr(4),
			Description: "x, y, width and height, each a fraction of the window's width or height."},
		{Type: "object", Description: "The same as an object, as earlier clients send it.",
			Properties:    map[string]*jsonschema.Schema{"x": n("The left edge."), "y": n("The top edge."), "w": n("The width."), "h": n("The height.")},
			PropertyOrder: []string{"x", "y", "w", "h"}, Required: []string{"x", "y", "w", "h"}},
	}}
}

func viewNodeSchema() *jsonschema.Schema {
	rect := &jsonschema.Schema{Type: "array", Items: &jsonschema.Schema{Type: "number"}, MinItems: jsonschema.Ptr(4), MaxItems: jsonschema.Ptr(4),
		Description: "Where the node is: x, y, width and height, as fractions of the window."}
	node := func(d string) *jsonschema.Schema { return &jsonschema.Schema{Ref: "#view-layout-node", Description: d} }
	return &jsonschema.Schema{
		Types:  []string{"object", "null"},
		Anchor: "view-layout-node",
		Properties: map[string]*jsonschema.Schema{
			"rect":     rect,
			"block_id": {Types: []string{"string", "null"}, Description: "The block, when the node is one."},
			"split": {
				Types:       []string{"object", "null"},
				Description: "The split, when the node is one.",
				Properties: map[string]*jsonschema.Schema{
					"split_id":  {Types: []string{"string", "null"}, Description: "The split."},
					"direction": {Type: "string", Enum: []any{"horizontal", "vertical"}, Description: "horizontal puts before left of after, vertical puts it above."},
					"ratio":     {Type: "number", Description: "The share of the space before has."},
					"before":    node("The node left of or above the split."),
					"after":     node("The node right of or below the split."),
				},
				PropertyOrder: []string{"split_id", "direction", "ratio", "before", "after"},
				Required:      []string{"split_id", "direction", "ratio", "before", "after"},
			},
		},
		PropertyOrder: []string{"rect", "block_id", "split"},
		Required:      []string{"rect"},
	}
}

func schemaOf[T any]() *jsonschema.Schema {
	s, err := jsonschema.For[T](&jsonschema.ForOptions{TypeSchemas: typeSchemas})
	if err != nil {
		panic(err)
	}
	return s
}

// decode decodes a block method's arguments. As Rex, it ignores the
// fields it does not know, but refuses a required field missing or a
// field of the wrong type.
func decode(schema *jsonschema.Schema, params json.RawMessage, v any) error {
	fields, err := argFields(params)
	if err != nil {
		return err
	}
	for _, name := range schema.Required {
		if _, ok := fields[name]; !ok {
			return apiErr(CodeBadRequest, "%s is required", name)
		}
	}
	if len(fields) == 0 {
		params = []byte("{}")
	}
	if err := json.Unmarshal(params, v); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return apiErr(CodeBadRequest, "%s must be of type %s", te.Field, schemaType(schema, te.Field))
		}
		return apiErr(CodeBadRequest, "input: %v", err)
	}
	return nil
}

// schemaType names the type a top-level field's schema wants.
func schemaType(s *jsonschema.Schema, field string) string {
	p := s.Properties[field]
	switch {
	case p == nil:
		return "another"
	case p.Type != "":
		return p.Type
	}
	return fmt.Sprint(p.Types)
}

// methods are the server's methods by name, made when first asked for:
// building their schemas and examples is most of what the package
// would otherwise do as the command line starts.
func methods() map[string]*method {
	methodsOnce.Do(func() { methodTable = makeMethods() })
	return methodTable
}

// Not a sync.OnceValue, whose initialiser would reach methods through
// the methods' own calls: Go refuses that as an initialisation cycle.
var (
	methodsOnce sync.Once
	methodTable map[string]*method
)

func makeMethods() map[string]*method {
	// help.all's result holds schemas, whose type nests itself, so it has
	// none of its own, as in Rex.
	help := &method{
		name:        "help.all",
		description: "Describe every method of the server, with its arguments, result, examples and notes.",
		readOnly:    true,
		notes: []string{
			"The result lists the methods in methods, and in block_types each creator whose blocks have methods of their own, with its flavors and those methods.",
			"It describes the server that answers, so it always fits that server's version.",
		},
		run: func(s *Server, _ *ctrl, _ json.RawMessage) (any, error) { return helpAll(s.offered()), nil },
	}
	all := slices.Concat(sessionMethods(), attachMethods(), ownerMethods(), focusMethods(), layerMethods(), blockPlaceMethods(), listBlocksMethods(),
		clientMethods(), performMethods(), keymapMethods(), actionMethods(), laterClientMethods(), dataMethods(), blockMethods(), blockEventMethods(), serverMethods(), pairingMethods(), tailscaleMethods(), hostsMethods(), targetMethods(), []*method{help})
	table := map[string]*method{}
	for _, m := range all {
		if table[m.name] != nil {
			panic("rex: method " + m.name + " is defined twice")
		}
		table[m.name] = m
	}
	return table
}

// HelpAll is help.all's answer.
type HelpAll struct {
	Methods []MethodHelp `json:"methods"`
	// BlockTypes are the creators whose blocks have methods of their own.
	BlockTypes []blockType `json:"block_types"`
}

// MethodHelp is what help.all says of a method.
type MethodHelp struct {
	Name            string             `json:"name"`
	Description     string             `json:"description"`
	Invoke          Invoke             `json:"invoke"`
	Local           bool               `json:"local,omitempty"`
	InputSchema     *jsonschema.Schema `json:"input_schema,omitempty"`
	OutputSchema    *jsonschema.Schema `json:"output_schema,omitempty"`
	RequestExample  string             `json:"request_example,omitempty"`
	ResponseExample string             `json:"response_example,omitempty"`
	ValidationNotes []string           `json:"validation_notes,omitempty"`
}

// Invoke is how to call a method.
type Invoke struct {
	Method string `json:"method"`
}

// helpAll is help.all's answer for a server with the creators cs.
func helpAll(cs []*blockCreator) HelpAll {
	out := HelpAll{Methods: []MethodHelp{}, BlockTypes: blockTypes(cs)}
	for _, m := range methods() {
		if since[m.name] > apiRevision {
			continue // no connection can call it yet
		}
		out.Methods = append(out.Methods, MethodHelp{
			Name: m.name, Description: m.description, Invoke: Invoke{m.name}, Local: m.local,
			InputSchema: m.input, OutputSchema: m.output,
			RequestExample: m.request, ResponseExample: m.respond, ValidationNotes: m.notes,
		})
	}
	slices.SortFunc(out.Methods, func(a, b MethodHelp) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// call runs one of Rex's methods.
func (s *Server) call(c *ctrl, name string, params json.RawMessage, anySession bool) (any, *method, error) {
	m := methods()[name]
	var cr *blockCreator
	if m == nil {
		if cr, _ = s.creatorCalled(name); cr == nil {
			return nil, nil, apiErr(CodeMethodNotFound, "netapi: no handler for method %q", name)
		}
	}
	byName := cr != nil
	if m != nil && m.local && !c.principal.local() {
		// Rex's code and message, with a status of its own.
		return nil, m, &APIError{Code: CodeInternal, Msg: fmt.Sprintf("method %q requires the local Unix socket", name), Status: 403}
	}
	if m != nil && m.gate != nil {
		if err := m.gate(s); err != nil {
			return nil, m, err
		}
	}
	if err := checkKey(name, params); err != nil {
		return nil, m, err
	}
	params = canonicalIDs(m, params)
	if !anySession {
		if err := s.checkAttached(c, name, params); err != nil {
			return nil, m, err
		}
	}
	asked := name
	if byName {
		asked = "block.method"
	}
	if err := checkIDs(m, asked, params); err != nil {
		return nil, m, err
	}
	if byName {
		out, err := s.callBlockByName(c, name, params)
		return out, methods()["block.method"], err
	}
	out, err := s.once(c, m, params, func() (any, error) { return m.run(s, c, params) })
	return out, m, err
}
