// Package keys reads keys as Rex writes them in a binding: modifiers and
// one key joined with +, as shift+cmd+d; keys pressed one after another
// joined with >, as ctrl+b>c; and a mode before a slash, as resize/left.
// Each key comes back in Rex's standard spelling, and each mistake with
// Rex's message, so that the configuration file, the server and the app
// read keys alike.
package keys

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// modifiers are the names a modifier may be written with, lowercase, and
// the modifier each is; Order is the order a key spells them in.
var (
	modifiers = map[string]string{
		"shift": "shift",
		"ctrl":  "ctrl", "control": "ctrl",
		"alt": "alt", "opt": "alt", "option": "alt",
		"cmd": "cmd", "command": "cmd", "super": "cmd", "meta": "cmd", "win": "cmd",
	}
	Order = []string{"ctrl", "alt", "shift", "cmd"}
)

// named are the keys written by a name, lowercase, and how a key spells
// each: those below, and each of keyCodes in snake case, as numpad_up;
// f1 to f25 are read apart.
var named = func() map[string]string {
	m := map[string]string{
		"backspace": "backspace", "enter": "enter", "space": "space", "tab": "tab", "delete": "delete",
		"end": "end", "home": "home", "insert": "insert", "esc": "esc", "escape": "esc",
		"pageup": "pageup", "page_up": "pageup", "pagedown": "pagedown", "page_down": "pagedown",
		"up": "up", "down": "down", "left": "left", "right": "right",
		"arrow_up": "up", "arrow_down": "down", "arrow_left": "left", "arrow_right": "right",
		// The characters a binding uses for itself.
		"plus": "+", "bracketleft": "[", "bracketright": "]",
	}
	for _, c := range keyCodes {
		if _, ok := m[snake(c)]; !ok {
			m[snake(c)] = snake(c)
		}
	}
	return m
}()

// snake is a W3C code as client.key names its key, as numpad_up for
// NumpadUp.
func snake(code string) string {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && (unicode.IsUpper(r) || unicode.IsDigit(r) && !unicode.IsDigit(rune(code[i-1]))) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// chars are the characters a key may be, beside letters and digits:
// those a US keyboard types without shift.
const chars = "'+,-./;=>[\\]`"

// Codes are the W3C codes of the keys a binding may name by their place,
// as [KeyA].
var Codes = func() []string {
	codes := append([]string{
		"Backquote", "Backslash", "BracketLeft", "BracketRight", "Comma", "Equal", "IntlBackslash", "IntlRo", "IntlYen",
		"Minus", "Period", "Quote", "Semicolon", "Slash",
	}, keyCodes...)
	for i := 0; i <= 9; i++ {
		codes = append(codes, fmt.Sprintf("Digit%d", i))
	}
	for r := 'A'; r <= 'Z'; r++ {
		codes = append(codes, "Key"+string(r))
	}
	for i := 1; i <= 25; i++ {
		codes = append(codes, fmt.Sprintf("F%d", i))
	}
	return codes
}()

// keyCodes are the W3C codes of the keys, f1 to f25 apart, that type no
// character, which a binding may name by their place or by name.
var keyCodes = func() []string {
	codes := []string{
		"Backspace", "CapsLock", "ContextMenu", "Enter", "Space", "Tab", "Convert", "KanaMode", "NonConvert",
		"Delete", "End", "Help", "Home", "Insert", "PageDown", "PageUp", "ArrowDown", "ArrowLeft", "ArrowRight", "ArrowUp",
		"NumLock", "NumpadAdd", "NumpadBackspace", "NumpadClear", "NumpadClearEntry", "NumpadComma", "NumpadDecimal",
		"NumpadDivide", "NumpadEnter", "NumpadEqual", "NumpadMemoryAdd", "NumpadMemoryClear", "NumpadMemoryRecall",
		"NumpadMemoryStore", "NumpadMemorySubtract", "NumpadMultiply", "NumpadParenLeft", "NumpadParenRight",
		"NumpadSubtract", "NumpadSeparator", "NumpadUp", "NumpadDown", "NumpadRight", "NumpadLeft", "NumpadBegin",
		"NumpadHome", "NumpadEnd", "NumpadInsert", "NumpadDelete", "NumpadPageUp", "NumpadPageDown",
		"Escape", "Fn", "FnLock", "PrintScreen", "ScrollLock", "Pause", "BrowserBack", "BrowserFavorites",
		"BrowserForward", "BrowserHome", "BrowserRefresh", "BrowserSearch", "BrowserStop", "Eject", "LaunchApp1",
		"LaunchApp2", "LaunchMail", "MediaPlayPause", "MediaSelect", "MediaStop", "MediaTrackNext",
		"MediaTrackPrevious", "Power", "Sleep", "AudioVolumeDown", "AudioVolumeMute", "AudioVolumeUp", "WakeUp",
		"Copy", "Cut", "Paste",
	}
	for i := 0; i <= 9; i++ {
		codes = append(codes, fmt.Sprintf("Numpad%d", i))
	}
	return codes
}()

// codes are Codes by their lowercase spelling.
var codes = func() map[string]string {
	m := map[string]string{}
	for _, c := range Codes {
		m[strings.ToLower(c)] = c
	}
	return m
}()

// Parse reads one key, as cmd+shift+D, and returns it in Rex's standard
// spelling, as shift+cmd+d: its modifiers lowercase in Order, then the
// key, lowercase but for one named by its place, as cmd+[KeyD].
func Parse(key string) (string, error) {
	tokens, ok := tokensOf(key)
	if !ok {
		return "", fmt.Errorf("invalid key binding %q", key)
	}
	held := map[string]bool{}
	name := ""
	for _, tok := range tokens {
		if m, ok := modifiers[strings.ToLower(tok)]; ok {
			held[m] = true
			continue
		}
		if name != "" {
			return "", fmt.Errorf("key binding %q has multiple keys", key)
		}
		n, err := keyName(tok)
		if err != nil {
			return "", err
		}
		name = n
	}
	if name == "" {
		return "", fmt.Errorf("key binding %q is missing a key", key)
	}
	var b strings.Builder
	for _, m := range Order {
		if held[m] {
			b.WriteString(m + "+")
		}
	}
	return b.String() + name, nil
}

// tokensOf splits a key at its +s, each trimmed, a + that ends it after
// another being the + key; it reports false when a token is empty.
func tokensOf(key string) ([]string, bool) {
	switch {
	case strings.TrimSpace(key) == "+":
		return []string{"+"}, true
	case strings.HasSuffix(key, "++"):
		rest, ok := tokensOf(key[:len(key)-2])
		return append(rest, "+"), ok
	}
	tokens := strings.Split(key, "+")
	for i, t := range tokens {
		tokens[i] = strings.TrimSpace(t)
		if tokens[i] == "" {
			return nil, false
		}
	}
	return tokens, true
}

// keyName is how a key spells the key a token names: a character, a
// key's name, or a key's place in brackets.
func keyName(tok string) (string, error) {
	if len(tok) > 1 && (strings.HasPrefix(tok, "[") || strings.HasSuffix(tok, "]")) {
		if len(tok) < 3 || tok[0] != '[' || tok[len(tok)-1] != ']' {
			return "", fmt.Errorf("invalid physical key %q", tok)
		}
		code, ok := codes[strings.ToLower(tok[1:len(tok)-1])]
		if !ok {
			return "", fmt.Errorf("unknown physical key %q", tok)
		}
		return "[" + code + "]", nil
	}
	lower := strings.ToLower(tok)
	if utf8.RuneCountInString(tok) == 1 {
		if c := lower[0]; 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte(chars, c) >= 0 {
			return lower, nil
		}
	}
	if n, ok := named[lower]; ok {
		return n, nil
	}
	if digits, ok := strings.CutPrefix(lower, "f"); ok && strings.Trim(digits, "0123456789") == "" {
		if n, err := strconv.Atoi(digits); err == nil && 1 <= n && n <= 25 {
			return "f" + strconv.Itoa(n), nil
		}
	}
	return "", fmt.Errorf("unknown key %q", tok)
}

// usChar is the character a US keyboard types without shift at the key
// client.key names so, as i for key_i, or 0 for none.
func usChar(name string) rune {
	if c, ok := strings.CutPrefix(name, "key_"); ok && len(c) == 1 {
		return rune(c[0])
	}
	if c, ok := strings.CutPrefix(name, "digit_"); ok && len(c) == 1 {
		return rune(c[0])
	}
	return map[string]rune{"backquote": '`', "backslash": '\\', "bracket_left": '[', "bracket_right": ']', "comma": ',',
		"equal": '=', "minus": '-', "period": '.', "quote": '\'', "semicolon": ';', "slash": '/'}[name]
}

// modeName is what a mode's name may be.
var modeName = regexp.MustCompile(`^[a-z0-9_-]+$`)

// CheckMode reports what is wrong with a mode's name, if anything.
func CheckMode(name string) error {
	switch {
	case name == "root":
		return fmt.Errorf("mode name %q is reserved for bindings outside every mode", name)
	case !modeName.MatchString(name):
		return fmt.Errorf("mode name %q may contain only lowercase letters, digits, underscores and hyphens", name)
	}
	return nil
}

// ParseBinding reads a binding's keys as the configuration file writes
// them: a mode and a slash, when it has one, then one or more keys joined
// with >, as resize/ctrl+b>c. It returns the mode, empty for none, and
// each key in its standard spelling.
func ParseBinding(binding string) (mode string, keys []string, err error) {
	rest := binding
	if i := strings.IndexByte(binding, '/'); i > 0 && !strings.ContainsAny(binding[:i], "+>") {
		mode, rest = binding[:i], binding[i+1:]
		if err := CheckMode(mode); err != nil {
			return "", nil, err
		}
		if rest == "" {
			return "", nil, fmt.Errorf("%q names mode %q but no key after the slash", binding, mode)
		}
	}
	parts := strings.Split(rest, ">")
	// A > that ends the keys after another, or after a +, is the > key.
	if n := len(parts); n > 1 && parts[n-1] == "" && (parts[n-2] == "" || strings.HasSuffix(strings.TrimSpace(parts[n-2]), "+")) {
		parts[n-2] += ">"
		parts = parts[:n-1]
	}
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			return "", nil, fmt.Errorf("key sequence %q has an empty key", rest)
		}
		k, err := Parse(p)
		if err != nil {
			return "", nil, err
		}
		keys = append(keys, k)
	}
	return mode, keys, nil
}

// Pressed spells a key pressed as a binding writes it, with mods, the
// modifiers held as Order names them: as the keyboard's layout types it,
// from unshifted, the code point it types without shift, and by its
// place, from name, the key as client.key names it, as key_a; and, for a
// key that types no character, as numpad_up, by its name. Each is empty
// when no binding can name the key so.
func Pressed(mods []string, name string, unshifted rune) (layout, place, byName string) {
	var b strings.Builder
	for _, m := range Order {
		for _, held := range mods {
			if held == m {
				b.WriteString(m + "+")
				break
			}
		}
	}
	byName, _ = keyName(name)
	none := unshifted == 0
	if none {
		// Rex reads a key that names no code point as a US keyboard types it.
		unshifted = usChar(name)
	}
	if unshifted == ' ' {
		layout = "space"
	} else if unshifted != 0 && unicode.IsControl(unshifted) {
		// Rex spells a control character as itself, as "\t" for tab.
		layout = string(unshifted)
	} else if s, err := keyName(string(unshifted)); unshifted > ' ' && err == nil {
		layout = s
	} else {
		layout = byName
	}
	var code strings.Builder
	for _, part := range strings.Split(name, "_") {
		if part != "" {
			code.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	if c, ok := codes[strings.ToLower(code.String())]; ok {
		place = b.String() + "[" + c + "]"
	}
	if none && layout == "" && place != "" {
		// A place that types no character on a US keyboard, as IntlYen,
		// Rex spells by client.key's name, which no binding can write.
		layout = name
	}
	if layout != "" {
		layout = b.String() + layout
	}
	if byName != "" {
		byName = b.String() + byName
	}
	return layout, place, byName
}
