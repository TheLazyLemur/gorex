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
	inType  reflect.Type
	outType reflect.Type
	run     func(s *Server, c *ctrl, params json.RawMessage) (any, error)
}

// def makes a method whose arguments decode into In and whose result is
// an Out, their schemas made from the types.
func def[In, Out any](name, description string, fn func(*Server, *ctrl, In) (Out, error)) *method {
	m := &method{name: name, description: description, inType: reflect.TypeFor[In](), outType: reflect.TypeFor[Out]()}
	m.input = schemaOf[In]()
	m.output = schemaOf[Out]()
	m.run = func(s *Server, c *ctrl, params json.RawMessage) (any, error) {
		var in In
		if err := decode(m.input, params, &in, m.mayOmit...); err != nil {
			if m.caller {
				// As Rex, which decodes the request in the client's handler.
				return nil, apiErr(CodeBadRequest, "%s: %s", callerRequest(m.name), err.(*APIError).Msg)
			}
			return nil, err
		}
		return fn(s, c, in)
	}
	return m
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
		if !ok || json.Unmarshal(raw, &id) == nil && id == c.id {
			return run(s, c, params)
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

// decode decodes a method's arguments. As Rex, it ignores the fields it
// does not know, so that a newer client can call an older server, but
// refuses a required field missing or a field of the wrong type.
func decode(schema *jsonschema.Schema, params json.RawMessage, v any, mayOmit ...string) error {
	if len(bytes.TrimSpace(params)) == 0 || bytes.Equal(bytes.TrimSpace(params), []byte("null")) {
		params = []byte("{}")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(params, &fields); err != nil {
		return apiErr(CodeBadRequest, "the arguments must be a JSON object")
	}
	for _, name := range schema.Required {
		if _, ok := fields[name]; !ok && !slices.Contains(mayOmit, name) {
			return apiErr(CodeBadRequest, "%s is required", name)
		}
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

// methods are the server's methods by name.
var methods = map[string]*method{}

func init() {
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
		clientMethods(), performMethods(), keymapMethods(), actionMethods(), laterClientMethods(), dataMethods(), blockMethods(), blockEventMethods(), serverMethods(), tailscaleMethods(), hostsMethods(), targetMethods(), []*method{help})
	for _, m := range all {
		if methods[m.name] != nil {
			panic("rex: method " + m.name + " is defined twice")
		}
		methods[m.name] = m
	}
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
	for _, m := range methods {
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
func (s *Server) call(c *ctrl, name string, params json.RawMessage) (any, *method, error) {
	m := methods[name]
	cr, _ := creatorCalled(name)
	byName := m == nil && cr != nil
	if m == nil && !byName {
		return nil, nil, apiErr(CodeMethodNotFound, "netapi: no handler for method %q", name)
	}
	if m != nil && m.local && !c.principal.local() {
		// Rex's code and message, with a status of its own.
		return nil, m, &APIError{Code: CodeInternal, Msg: fmt.Sprintf("method %q requires the local Unix socket", name), Status: 403}
	}
	if m != nil && m.gate != nil {
		if err := m.gate(s); err != nil {
			return nil, m, err
		}
	}
	params = canonicalIDs(m, params)
	if err := s.checkAttached(c, name, params); err != nil {
		return nil, m, err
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
		return out, methods["block.method"], err
	}
	out, err := s.once(c, m, params, func() (any, error) { return m.run(s, c, params) })
	return out, m, err
}
