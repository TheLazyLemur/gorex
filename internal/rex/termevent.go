//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"go.mitchellh.com/libghostty"
)

// block.event sends a block what a person does at its terminal: a key,
// a paste, the mouse, the wheel, the focus. A terminal encodes each as
// its program asked, by the modes it set, with libghostty's encoders.

type blockEventIn struct {
	SessionID string     `json:"session_id" jsonschema:"The session of the block."`
	BlockID   string     `json:"block_id" jsonschema:"The block the event goes to."`
	Event     inputEvent `json:"event" jsonschema:"The event: its type, as paste, and its payload."`
}

type inputEvent struct {
	Type    string          `json:"type" jsonschema:"What happened: key, paste, mouse, wheel or focus."`
	Payload json.RawMessage `json:"payload,omitempty" jsonschema:"The event's fields; left out, an empty object."`
	// sent tells an event sent, if only as null, from none.
	sent bool
}

// UnmarshalJSON decodes an event as Rex decodes its envelope.
func (e *inputEvent) UnmarshalJSON(b []byte) error {
	type plain inputEvent
	e.sent = true
	if k := jsonKind(b); k != "object" && k != "null" {
		return fmt.Errorf("decoding event envelope: json: cannot unmarshal %s into Go value of type event.jsonEventEnvelope", k)
	}
	err := json.Unmarshal(b, (*plain)(e))
	if te, ok := err.(*json.UnmarshalTypeError); ok {
		return fmt.Errorf("decoding event envelope: json: cannot unmarshal %s into Go struct field jsonEventEnvelope.%s of type %s", te.Value, te.Field, te.Type)
	}
	return err
}

// keyEvent is a key event's payload, as client.key takes its key.
type keyEvent struct {
	Key                keyName   `json:"key" jsonschema:"The key by its place, its W3C code in snake case, as key_a; unidentified for another."`
	Mods               string    `json:"mods" jsonschema:"The modifiers held, joined with +, as shift+ctrl; empty for none."`
	ConsumedMods       string    `json:"consumed_mods" jsonschema:"The modifiers the keyboard layout used to make the text, written as mods."`
	Text               string    `json:"text" jsonschema:"The text the key typed, empty for none."`
	UnshiftedCodepoint int32     `json:"unshifted_codepoint" jsonschema:"The code point the key types without shift, 0 for none."`
	Composing          bool      `json:"composing" jsonschema:"Whether the key is part of an unfinished composition."`
	Action             keyAction `json:"action" jsonschema:"press, release or repeat."`
}

// mouseEvent is a mouse event's payload: x and y are the cell's column
// and row, from 0.
type mouseEvent struct {
	Action string `json:"action"`
	Button string `json:"button"`
	Mods   string `json:"mods"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	// Buttons and Pixel are for plugins, as Rex passes them on.
	Buttons map[string]bool `json:"buttons"`
	Pixel   *pixelPoint     `json:"pixel"`
}

type pixelPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type wheelEvent struct {
	X         int         `json:"x"`
	Y         int         `json:"y"`
	DeltaX    float64     `json:"delta_x"`
	DeltaY    float64     `json:"delta_y"`
	DeltaZ    float64     `json:"delta_z"`
	DeltaMode string      `json:"delta_mode"`
	Mods      string      `json:"mods"`
	Pixel     *pixelPoint `json:"pixel"`
}

type pasteEvent struct {
	Text string `json:"text"`
}

type focusEvent struct {
	Action string `json:"action"`
}

// clientEvents are the block events a client may send.
var clientEvents = []string{"key", "paste", "mouse", "wheel", "focus"}

func blockEventMethods() []*method {
	m := def("block.event", "Send a block what a person does at it, such as a key or a paste.", (*Server).blockEvent).
		example(blockEventIn{SessionID: exSession, BlockID: exBlock, Event: inputEvent{Type: "paste", Payload: json.RawMessage(`{"text":"echo hello\n"}`)}}, struct{}{}).
		note("A client sends only key, paste, mouse, wheel and focus events; the server sends the others. A paste's payload is {\"text\": \"...\"}, a focus's {\"action\": \"in\"} or {\"action\": \"out\"}.",
			"A key's payload is the key of client.key; a mouse's has action (press, release or motion), button, mods, and x and y, the cell's column and row from 0; a wheel's has x, y, delta_x, delta_y, delta_mode (pixel, line or page) and mods.",
			"The event goes to the block itself, past any key bindings.",
			"On one connection, block.event calls run one at a time, in the order sent, so that the block gets them in that order.",
			"The call returns once the block has the event, maybe before it has acted on it.",
			"A missing event, an empty or unknown type, a type only the server sends, or a payload of the wrong shape fails with bad_request; a session that does not exist with session_not_found, and a block not in the session with not_found.")
	// As Rex, the server looks for the session before it looks at the
	// rest: a missing session_id names no session, a missing block_id no
	// block, which is not found.
	m.optional("session_id", "block_id", "event")
	// The event's own fields are left open, as Rex leaves them.
	m.input.Properties["event"].AdditionalProperties = nil
	return []*method{m}
}

func (s *Server) blockEvent(c *ctrl, in blockEventIn) (struct{}, error) {
	e := in.Event
	// As in Rex, the session is looked for before the event is read.
	s.mu.Lock()
	_, err := s.rsession(in.SessionID)
	s.mu.Unlock()
	if err != nil {
		return struct{}{}, err
	}
	switch {
	case !e.sent && e.Type == "":
		return struct{}{}, apiErr(CodeBadRequest, "event is required")
	case e.Type == "":
		return struct{}{}, apiErr(CodeBadRequest, "netapi: decoding args for \"block.event\": event type is required")
	case !slices.Contains(clientEvents, e.Type):
		return struct{}{}, apiErr(CodeBadRequest, "event type %q is not supported by this server", e.Type)
	}
	payload := e.Payload
	if len(payload) == 0 || string(payload) == "null" {
		payload = json.RawMessage("{}")
	}
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return struct{}{}, err
	}
	b := s.blocks[in.BlockID]
	if !rs.hasBlock(in.BlockID) || b == nil {
		s.mu.Unlock()
		return struct{}{}, apiErr(CodeNotFound, "block not found: %s", quotedID("block", in.BlockID))
	}
	tui := b.tui // which a plugin's block may get when its plugin starts again
	away := b.availability
	s.mu.Unlock()
	if (b.plug != nil || b.far != nil) && tui == nil {
		v, err := decodeEvent(e.Type, payload)
		if err != nil {
			return struct{}{}, apiErr(CodeBadRequest, "netapi: decoding args for \"block.event\": decoding %s event payload: %v", e.Type, err)
		}
		if b.far != nil {
			if !completeEvent(v) {
				return struct{}{}, nil
			}
			return struct{}{}, s.eventFar(b, away, e.Type, v)
		}
		return struct{}{}, s.typeToPlugin(b, e.Type, v)
	}
	data, err := b.encode(e.Type, payload)
	if err != nil {
		return struct{}{}, apiErr(CodeBadRequest, "netapi: decoding args for \"block.event\": decoding %s event payload: %v", e.Type, err)
	}
	if tui != nil {
		s.mu.Lock()
		a := b.availability
		s.mu.Unlock()
		if a != nil && e.Type != "focus" {
			return struct{}{}, a.refusal(b.id)
		}
		if startsUI(e.Type, payload) && tui.revive() {
			return struct{}{}, nil // it asked for the start, and is not typed, as in Rex
		}
	}
	if len(data) > 0 {
		b.input(data)
	}
	return struct{}{}, nil
}

// startsUI reports whether an event starts a terminal UI that ended: a
// paste, or any key but one let go.
func startsUI(typ string, payload json.RawMessage) bool {
	v, err := decodeEvent(typ, payload)
	k, isKey := v.(*keyEvent)
	return err == nil && (typ == "paste" || isKey && k.Action != "release")
}

// decodeEvent reads an event of the types clients may send.
func decodeEvent(typ string, payload json.RawMessage) (v any, err error) {
	switch typ {
	case "key":
		v = &keyEvent{}
	case "mouse":
		v = &mouseEvent{}
	case "wheel":
		v = &wheelEvent{}
	case "paste":
		v = &pasteEvent{}
	case "focus":
		v = &focusEvent{}
	}
	return v, json.Unmarshal(payload, v)
}

// encode returns what the program reads for an event, as the terminal's
// modes ask.
func (b *block) encode(typ string, payload json.RawMessage) ([]byte, error) {
	v, err := decodeEvent(typ, payload)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.vt == nil { // as in Rex, a block without a terminal takes any and does nothing
		return nil, nil
	}
	switch e := v.(type) {
	case *keyEvent:
		return b.encodeKey(e)
	case *mouseEvent:
		return b.encodeMouse(e)
	case *wheelEvent:
		return b.encodeWheel(e)
	case *pasteEvent:
		bracketed, _ := b.vt.Mode(libghostty.ModeBracketedPaste)
		return libghostty.PasteEncode([]byte(e.Text), bracketed)
	case *focusEvent:
		return b.encodeFocus(e)
	}
	return nil, nil
}

// mods reads modifiers as Rex does: names it does not know are left out.
func mods(s string) libghostty.Mods {
	var out libghostty.Mods
	for _, name := range strings.FieldsFunc(s, func(r rune) bool { return r == '+' || r == ',' }) {
		m, _ := libghostty.ParseMods(name)
		out |= m
	}
	return out
}

func (b *block) encodeKey(e *keyEvent) ([]byte, error) {
	action := map[string]libghostty.KeyAction{"": libghostty.KeyActionPress, "press": libghostty.KeyActionPress,
		"release": libghostty.KeyActionRelease, "repeat": libghostty.KeyActionRepeat}
	a, ok := action[string(e.Action)]
	if !ok {
		return nil, fmt.Errorf("unknown key action %q", e.Action)
	}
	key, err := libghostty.ParseKey(string(e.Key))
	if err != nil {
		key = libghostty.KeyUnidentified
	}
	enc, err := libghostty.NewKeyEncoder()
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	if err := enc.SetFromTerminal(b.vt); err != nil {
		return nil, err
	}
	// Alt sends ESC first, on macOS too, as in Rex.
	if err := enc.SetOptionAsAlt(libghostty.OptionAsAltTrue); err != nil {
		return nil, err
	}
	ev, err := libghostty.NewKeyEvent()
	if err != nil {
		return nil, err
	}
	defer ev.Close()
	for _, set := range []error{ev.SetAction(a), ev.SetKey(key), ev.SetMods(mods(e.Mods)), ev.SetConsumedMods(mods(e.ConsumedMods)),
		ev.SetComposing(e.Composing), ev.SetUTF8(e.Text), ev.SetUnshiftedCodepoint(rune(e.UnshiftedCodepoint))} {
		if set != nil {
			return nil, set
		}
	}
	return enc.Encode(ev)
}

// mouse encodes a mouse event at a cell, as the terminal's mouse modes
// ask.
func (b *block) mouse(action libghostty.MouseAction, button libghostty.MouseButton, m libghostty.Mods, x, y int) ([]byte, error) {
	enc, err := libghostty.NewMouseEncoder()
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	if err := enc.SetFromTerminal(b.vt); err != nil {
		return nil, err
	}
	err = enc.SetSize(libghostty.MouseEncoderSize{ScreenWidth: uint32(b.cols * b.cellW), ScreenHeight: uint32(b.rows * b.cellH),
		CellWidth: uint32(b.cellW), CellHeight: uint32(b.cellH)})
	if err == nil {
		err = enc.SetAnyButtonPressed(b.pressed)
	}
	if err != nil {
		return nil, err
	}
	ev, err := libghostty.NewMouseEvent()
	if err != nil {
		return nil, err
	}
	defer ev.Close()
	// A cell's middle, in the pixels the encoder takes, which puts one
	// off the screen at its edge.
	pos := libghostty.MousePosition{X: float32(x*b.cellW + b.cellW/2), Y: float32(y*b.cellH + b.cellH/2)}
	for _, set := range []error{ev.SetAction(action), ev.SetMods(m), ev.SetPosition(pos)} {
		if set != nil {
			return nil, set
		}
	}
	if button != libghostty.MouseButtonUnknown {
		if err := ev.SetButton(button); err != nil {
			return nil, err
		}
	}
	return enc.Encode(ev)
}

func (b *block) encodeMouse(e *mouseEvent) ([]byte, error) {
	action := map[string]libghostty.MouseAction{"": libghostty.MouseActionPress, "press": libghostty.MouseActionPress,
		"release": libghostty.MouseActionRelease, "motion": libghostty.MouseActionMotion}
	a, ok := action[string(e.Action)]
	if !ok {
		return nil, fmt.Errorf("unknown mouse action %q", e.Action)
	}
	button, err := libghostty.ParseMouseButton(e.Button)
	if err != nil {
		button = libghostty.MouseButtonUnknown
	}
	m := mods(e.Mods)
	switch a {
	case libghostty.MouseActionPress:
		if button == libghostty.MouseButtonLeft && b.selects(m, e.X, e.Y) {
			return nil, b.selectPress(e.X, e.Y)
		}
		// As in Rex, one off the screen does not go to the program.
		if e.X < 0 || e.Y < 0 || e.X >= b.cols || e.Y >= b.rows {
			return nil, nil
		}
		b.pressed = true
	case libghostty.MouseActionMotion:
		if b.selecting {
			return nil, b.selectDrag(e.X, e.Y)
		}
	case libghostty.MouseActionRelease:
		if b.selecting {
			return nil, b.selectRelease(e.X, e.Y)
		}
		b.pressed = false
	}
	return b.mouse(a, button, m, e.X, e.Y)
}

// encodeWheel reports a turn of the wheel to a program that tracks the
// mouse, as Rex does: one press of a wheel button, up or down when it
// turned so, else left or right; otherwise the program hears nothing.
func (b *block) encodeWheel(e *wheelEvent) ([]byte, error) {
	if e.DeltaMode != "" && e.DeltaMode != "pixel" && e.DeltaMode != "line" && e.DeltaMode != "page" {
		return nil, fmt.Errorf("unknown wheel delta mode %q", e.DeltaMode)
	}
	if tracking, _ := b.vt.MouseTracking(); !tracking {
		return nil, nil
	}
	var button libghostty.MouseButton
	switch {
	case e.DeltaY < 0:
		button = libghostty.MouseButtonFour
	case e.DeltaY > 0:
		button = libghostty.MouseButtonFive
	case e.DeltaX < 0:
		button = libghostty.MouseButtonSix
	case e.DeltaX > 0:
		button = libghostty.MouseButtonSeven
	default:
		return nil, nil
	}
	return b.mouse(libghostty.MouseActionPress, button, mods(e.Mods), e.X, e.Y)
}

// encodeFocus reports a change of focus to a program that asked for
// focus events; a terminal starts with the focus.
func (b *block) encodeFocus(e *focusEvent) ([]byte, error) {
	var focused bool
	switch e.Action {
	case "", "in":
		focused = true
	case "out":
	default:
		return nil, fmt.Errorf("unknown focus action %q", e.Action)
	}
	if focused == !b.unfocused {
		return nil, nil
	}
	b.unfocused = !focused
	if on, _ := b.vt.Mode(libghostty.ModeFocusEvent); !on {
		return nil, nil
	}
	ev := libghostty.FocusGained
	if !focused {
		ev = libghostty.FocusLost
	}
	return libghostty.FocusEncode(ev)
}
