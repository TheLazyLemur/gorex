package tui

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EventKind is what a person did.
type EventKind uint8

const (
	Key EventKind = iota
	Paste
	Mouse
	Focus
	Scheme
)

// Event is one thing a person did in a terminal UI.
type Event struct {
	Kind EventKind
	// Mods are the modifiers held, joined with + in the order ctrl, alt,
	// shift, cmd.
	Mods string
	// Name is a key's, as j, or up; Text what it types, "" for none, or
	// what was pasted.
	Name, Text string
	// Button is a mouse button's name, and Action press, release or move;
	// a turn of the wheel has Wheel, -1 for up and 1 for down, instead.
	Button, Action string
	Wheel          int
	// X and Y are the mouse's cell, from 1.
	X, Y int
	// On is whether the terminal got the focus, or its background is light.
	On bool
}

// Key is a key's name with its modifiers, as ctrl+shift+a.
func (e Event) Key() string {
	if e.Mods == "" {
		return e.Name
	}
	return e.Mods + "+" + e.Name
}

// Decoder reads what a terminal sends as events. A sequence may come in
// parts.
type Decoder struct {
	buf []byte
	// pasting is whether a paste began that has not ended, its text pasted.
	pasting bool
	pasted  []byte
}

// Pending is whether part of a sequence came, or an escape alone, which is
// the key when nothing follows it soon.
func (d *Decoder) Pending() bool { return len(d.buf) > 0 && !d.pasting }

// Flush gives up on the rest of a sequence: an escape alone is the key.
func (d *Decoder) Flush() []Event {
	if d.pasting {
		return nil
	}
	esc := len(d.buf) == 1 && d.buf[0] == 0x1b
	d.buf = nil
	if esc {
		return []Event{{Kind: Key, Name: "esc"}}
	}
	return nil
}

// longest is how long a sequence without an end may be.
const longest = 1 << 16

var pasteEnd = []byte("\x1b[201~")

// Feed reads p, after what came before it.
func (d *Decoder) Feed(p []byte) (out []Event) {
	d.buf = append(d.buf, p...)
	for len(d.buf) > 0 {
		if d.pasting {
			i := bytes.Index(d.buf, pasteEnd)
			if i < 0 {
				// What may be the start of the end stays.
				keep := min(len(d.buf), len(pasteEnd)-1)
				for !bytes.HasPrefix(pasteEnd, d.buf[len(d.buf)-keep:]) {
					keep--
				}
				d.pasted = append(d.pasted, d.buf[:len(d.buf)-keep]...)
				d.buf = bytes.Clone(d.buf[len(d.buf)-keep:])
				return out
			}
			text := strings.ToValidUTF8(string(append(d.pasted, d.buf[:i]...)), "\uFFFD")
			d.buf, d.pasting, d.pasted = d.buf[i+len(pasteEnd):], false, nil
			out = append(out, Event{Kind: Paste, Text: text})
			continue
		}
		n, e, ok := d.next()
		if n == 0 {
			return out
		}
		d.buf = d.buf[n:]
		if ok {
			out = append(out, e)
		}
	}
	d.buf = nil
	return out
}

// next reads the event d.buf begins with and how long it is, 0 when more is
// to come; ok is false for what is none.
func (d *Decoder) next() (n int, e Event, ok bool) {
	b := d.buf
	if b[0] != 0x1b {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && !utf8.FullRune(b) {
			return 0, e, false
		}
		e, ok = typed(r, 0)
		return n, e, ok
	}
	if len(b) == 1 {
		return 0, e, false
	}
	switch b[1] {
	case '[':
		for i := 2; i < len(b); i++ {
			switch c := b[i]; {
			case c >= 0x40 && c <= 0x7e:
				e, ok = d.csi(string(b[2:i]), c)
				return i + 1, e, ok
			case c < 0x20 || c > 0x7e:
				return i, e, false // not a sequence after all
			}
		}
		if len(b) > longest {
			return len(b), e, false
		}
		return 0, e, false
	case 'O':
		if len(b) < 3 {
			return 0, e, false
		}
		e, ok = letterKey(b[2], 0)
		return 3, e, ok
	case ']', 'P', '_', '^':
		// A terminal's answer to a question nobody here asks: it ends with
		// ST, or BEL for an OSC.
		for i := 2; i < len(b); i++ {
			if b[i] == 0x07 && b[1] == ']' {
				return i + 1, e, false
			}
			if b[i] == '\\' && b[i-1] == 0x1b {
				return i + 1, e, false
			}
		}
		if len(b) > longest {
			return len(b), e, false
		}
		return 0, e, false
	case 0x1b:
		return 1, Event{Kind: Key, Name: "esc"}, true
	}
	r, n := utf8.DecodeRune(b[1:])
	if r == utf8.RuneError && !utf8.FullRune(b[1:]) {
		return 0, e, false
	}
	e, ok = typed(r, modAlt)
	return n + 1, e, ok
}

// The modifiers, as kitty's keyboard protocol and xterm number them.
const (
	modShift = 1 << iota
	modAlt
	modCtrl
	modCmd
)

func modNames(m int) string {
	var names []string
	for _, n := range []struct {
		bit  int
		name string
	}{{modCtrl, "ctrl"}, {modAlt, "alt"}, {modShift, "shift"}, {modCmd, "cmd"}} {
		if m&n.bit != 0 {
			names = append(names, n.name)
		}
	}
	return strings.Join(names, "+")
}

// Shifted are the characters a US keyboard types with shift, and Unshifted
// what the same keys type without.
const (
	Shifted   = "~!@#$%^&*()_+{}|:\"<>?"
	Unshifted = "`1234567890-=[]\\;',./"
)

// typed is the key that types r, or that r, a control character, is.
func typed(r rune, mods int) (Event, bool) {
	name, text := "", ""
	switch {
	case r == 0x7f || r == 0x08:
		name = "backspace"
	case r == '\r' || r == '\n':
		name = "enter"
	case r == '\t':
		name = "tab"
	case r == 0x1b:
		name = "esc"
	case r == 0:
		name, mods = "space", mods|modCtrl
	case r < 0x1b:
		name, mods = string('a'+r-1), mods|modCtrl
	case r < 0x20:
		// ^\ to ^_ are typed so.
		e, ok := typed('\\'+r-0x1c, mods|modCtrl)
		e.Text = ""
		return e, ok
	case control(r) || r == utf8.RuneError || !utf8.ValidRune(r) || r >= 0xe000 && r <= 0xf8ff:
		return Event{}, false // kitty's numbers for keys that type nothing are private-use ones
	case r == ' ':
		name, text = "space", " "
	default:
		name, text = string(r), string(r)
		if i := strings.IndexRune(Shifted, r); i >= 0 {
			name, mods = Unshifted[i:i+1], mods|modShift
		} else if lower := unicode.ToLower(r); lower != r {
			name, mods = string(lower), mods|modShift
		}
	}
	if mods&^modShift != 0 {
		text = ""
	}
	return Event{Kind: Key, Mods: modNames(mods), Name: name, Text: text}, true
}

// letterKey is the key a sequence that ends in a letter names.
func letterKey(c byte, mods int) (Event, bool) {
	name := map[byte]string{'A': "up", 'B': "down", 'C': "right", 'D': "left", 'H': "home", 'F': "end", 'P': "f1", 'Q': "f2", 'R': "f3", 'S': "f4"}[c]
	if c == 'Z' {
		name, mods = "tab", mods|modShift
	}
	return Event{Kind: Key, Mods: modNames(mods), Name: name}, name != ""
}

var tildeKeys = map[int]string{1: "home", 2: "insert", 3: "delete", 4: "end", 5: "pageup", 6: "pagedown", 7: "home", 8: "end",
	11: "f1", 12: "f2", 13: "f3", 14: "f4", 15: "f5", 17: "f6", 18: "f7", 19: "f8", 20: "f9", 21: "f10", 23: "f11", 24: "f12"}

// csi is the event of a control sequence.
func (d *Decoder) csi(params string, final byte) (Event, bool) {
	if final == 'M' || final == 'm' {
		return mouse(params, final == 'm')
	}
	if final == 'n' {
		scheme, ok := strings.CutPrefix(params, "?997;")
		return Event{Kind: Scheme, On: scheme == "2"}, ok
	}
	if params == "" && (final == 'I' || final == 'O') {
		return Event{Kind: Focus, On: final == 'I'}, true
	}
	parts := strings.Split(params, ";")
	first, _, _ := strings.Cut(parts[0], ":")
	code, _ := strconv.Atoi(first)
	mods := 0
	if len(parts) > 1 {
		held, _, _ := strings.Cut(parts[1], ":")
		if n, err := strconv.Atoi(held); err == nil && n > 0 {
			mods = (n - 1) & (modShift | modAlt | modCtrl | modCmd)
		}
	}
	switch final {
	case 'u':
		if code <= 0 || code > unicode.MaxRune {
			return Event{}, false
		}
		return typed(rune(code), mods)
	case '~':
		if code == 200 {
			d.pasting = true
			return Event{}, false
		}
		if code == 27 && len(parts) == 3 { // xterm's way to say 'u'
			if code, _ = strconv.Atoi(parts[2]); code <= 0 || code > unicode.MaxRune {
				return Event{}, false
			}
			return typed(rune(code), mods)
		}
		name := tildeKeys[code]
		return Event{Kind: Key, Mods: modNames(mods), Name: name}, name != ""
	}
	return letterKey(final, mods)
}

// mouse is the event of an SGR mouse report.
func mouse(params string, release bool) (Event, bool) {
	rest, ok := strings.CutPrefix(params, "<")
	parts := strings.Split(rest, ";")
	if !ok || len(parts) != 3 {
		return Event{}, false
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return Event{}, false
		}
		n[i] = v
	}
	mods := 0
	for bit, mod := range map[int]int{4: modShift, 8: modAlt, 16: modCtrl} {
		if n[0]&bit != 0 {
			mods |= mod
		}
	}
	const far = 1 << 20
	e := Event{Kind: Mouse, Mods: modNames(mods), X: min(max(n[1], 1), far), Y: min(max(n[2], 1), far)}
	switch b := n[0] &^ (4 | 8 | 16); b {
	case 64, 65:
		e.Wheel = (b-64)*2 - 1
		return e, true
	default:
		e.Action = "press"
		if release {
			e.Action = "release"
		} else if b&32 != 0 {
			e.Action = "move"
		}
		e.Button = map[int]string{0: "left", 1: "middle", 2: "right", 128: "back", 129: "forward"}[b&^32]
		return e, e.Button != ""
	}
}
