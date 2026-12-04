package cli

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// keyEvent is a key as client.key takes it.
type keyEvent struct {
	Key                string `json:"key"`
	Mods               string `json:"mods"`
	ConsumedMods       string `json:"consumed_mods"`
	Text               string `json:"text"`
	UnshiftedCodepoint int    `json:"unshifted_codepoint"`
	Composing          bool   `json:"composing"`
	Action             string `json:"action"`
}

// modNames are the names a modifier may be written with, and the
// modifier each is; modOrder is the order client.key lists them in.
var (
	modNames = map[string]string{
		"shift": "shift",
		"ctrl":  "ctrl", "control": "ctrl",
		"alt": "alt", "opt": "alt", "option": "alt",
		"super": "super", "cmd": "super", "command": "super", "meta": "super", "win": "super",
	}
	modOrder = []string{"shift", "ctrl", "alt", "super"}
)

// usKey is a key that types text on a US keyboard: its name, and what
// it types with shift.
type usKey struct {
	name    string
	shifted rune
}

// usKeys are the keys that type text, by the character each types
// without shift.
var usKeys = func() map[rune]usKey {
	keys := map[rune]usKey{
		'`': {"backquote", '~'}, '-': {"minus", '_'}, '=': {"equal", '+'},
		'[': {"bracket_left", '{'}, ']': {"bracket_right", '}'}, '\\': {"backslash", '|'},
		';': {"semicolon", ':'}, '\'': {"quote", '"'}, ',': {"comma", '<'},
		'.': {"period", '>'}, '/': {"slash", '?'}, ' ': {"space", ' '},
		// + has no key of its own on a US keyboard, but is typed as one.
		'+': {"unidentified", '+'},
	}
	for r := 'a'; r <= 'z'; r++ {
		keys[r] = usKey{"key_" + string(r), unicode.ToUpper(r)}
	}
	for i, r := range "0123456789" {
		keys[r] = usKey{"digit_" + string(r), rune(")!@#$%^&*("[i])}
	}
	return keys
}()

// namedKeys are the keys written by a name, and the key each is: the
// name client.key has for it, or the character it types.
var namedKeys = func() map[string]string {
	keys := map[string]string{
		"backspace": "backspace", "enter": "enter", "tab": "tab", "escape": "escape", "esc": "escape",
		"delete": "delete", "insert": "insert", "home": "home", "end": "end",
		"page_up": "page_up", "pageup": "page_up", "page_down": "page_down", "pagedown": "page_down",
		"up": "arrow_up", "down": "arrow_down", "left": "arrow_left", "right": "arrow_right",
		// The characters that key bindings use for themselves.
		"space": " ", "plus": "+", "bracketleft": "[", "bracketright": "]",
	}
	for i := 1; i <= 25; i++ {
		keys[fmt.Sprintf("f%d", i)] = fmt.Sprintf("f%d", i)
	}
	return keys
}()

// physicalKeys are the keys written by place, as [KeyA], by their W3C
// code in lower case, and the name client.key has for each.
var physicalKeys = func() map[string]string {
	codes := []string{
		"Backquote", "Backslash", "BracketLeft", "BracketRight", "Comma", "Equal", "IntlBackslash", "IntlRo", "IntlYen",
		"Minus", "Period", "Quote", "Semicolon", "Slash", "Backspace", "CapsLock", "Enter", "Space", "Tab",
		"Delete", "End", "Home", "Insert", "PageDown", "PageUp", "ArrowDown", "ArrowLeft", "ArrowRight", "ArrowUp",
		"NumpadAdd", "NumpadComma", "NumpadDecimal", "NumpadDivide", "NumpadEnter", "NumpadEqual", "NumpadMultiply",
		"NumpadSubtract", "Escape", "Pause",
	}
	for i := 0; i <= 9; i++ {
		codes = append(codes, fmt.Sprintf("Digit%d", i), fmt.Sprintf("Numpad%d", i))
	}
	for r := 'A'; r <= 'Z'; r++ {
		codes = append(codes, "Key"+string(r))
	}
	for i := 1; i <= 25; i++ {
		codes = append(codes, fmt.Sprintf("F%d", i))
	}
	keys := map[string]string{}
	for _, c := range codes {
		var b strings.Builder
		for i, r := range c {
			if i > 0 && (unicode.IsUpper(r) || unicode.IsDigit(r) && !unicode.IsDigit(rune(c[i-1]))) {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		}
		keys[strings.ToLower(c)] = b.String()
	}
	return keys
}()

// parseKey reads a key written as a key binding is: modifiers and one
// key, joined with +, as ctrl+c, shift+left or ctrl+[KeyQ]. Like a US
// keyboard, it types text for a key that has some, with shift or not,
// when no other modifier is held.
func parseKey(binding string) (keyEvent, error) {
	b := strings.TrimSpace(binding)
	if b == "" {
		return keyEvent{}, errors.New("the key binding is empty")
	}
	tokens, ok := keyTokens(b)
	if !ok {
		return keyEvent{}, fmt.Errorf("%q is not a key binding", b)
	}
	held := map[string]bool{}
	var key string
	for _, tok := range tokens {
		if m, ok := modNames[strings.ToLower(tok)]; ok {
			held[m] = true
			continue
		}
		if key != "" {
			return keyEvent{}, fmt.Errorf("the key binding %q has more than one key", b)
		}
		k, err := lookupKey(tok)
		if err != nil {
			return keyEvent{}, err
		}
		key = k
	}
	if key == "" {
		return keyEvent{}, fmt.Errorf("the key binding %q has no key", b)
	}
	var mods []string
	for _, m := range modOrder {
		if held[m] {
			mods = append(mods, m)
		}
	}
	e := keyEvent{Key: key, Mods: strings.Join(mods, "+")}
	r, _ := utf8.DecodeRuneInString(key)
	us, types := usKeys[r]
	if !types || utf8.RuneCountInString(key) != 1 {
		return e, nil
	}
	e.Key, e.UnshiftedCodepoint = us.name, int(r)
	switch e.Mods {
	case "":
		e.Text = string(r)
	case "shift":
		e.Text, e.ConsumedMods = string(us.shifted), "shift"
	}
	return e, nil
}

// keyTokens splits a key binding at its +s, trimmed; a + that ends it
// after another is the + key.
func keyTokens(b string) ([]string, bool) {
	switch {
	case b == "+":
		return []string{"+"}, true
	case strings.HasSuffix(b, "++"):
		rest, ok := keyTokens(b[:len(b)-2])
		return append(rest, "+"), ok
	}
	tokens := strings.Split(b, "+")
	for i, t := range tokens {
		tokens[i] = strings.TrimSpace(t)
		if tokens[i] == "" {
			return nil, false
		}
	}
	return tokens, true
}

// lookupKey reads the key of a binding: a character a US keyboard types,
// a key's name, or a key's place, its W3C code in brackets. A key that
// types a character is returned as the character.
func lookupKey(tok string) (string, error) {
	if utf8.RuneCountInString(tok) > 1 && strings.ContainsAny(tok, "[]") {
		if len(tok) < 3 || tok[0] != '[' || tok[len(tok)-1] != ']' {
			return "", fmt.Errorf("%q is not a key's place, as [KeyA]", tok)
		}
		name, ok := physicalKeys[strings.ToLower(tok[1:len(tok)-1])]
		if !ok {
			return "", fmt.Errorf("no key has the place %q", tok)
		}
		for r, us := range usKeys {
			if us.name == name {
				return string(r), nil
			}
		}
		return name, nil
	}
	lower := strings.ToLower(tok)
	r, _ := utf8.DecodeRuneInString(lower)
	if _, ok := usKeys[r]; ok && utf8.RuneCountInString(lower) == 1 {
		return lower, nil
	}
	if k, ok := namedKeys[lower]; ok {
		return k, nil
	}
	return "", fmt.Errorf("no key is called %q", tok)
}
