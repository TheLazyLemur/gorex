package keys

import (
	"strings"
	"testing"
)

// spelt is what ParseBinding makes of a binding's keys: its mode and a
// slash, when it has one, and its keys, or its error.
func spelt(binding string) string {
	mode, keys, err := ParseBinding(binding)
	if err != nil {
		return err.Error()
	}
	if mode != "" {
		return mode + "/ " + strings.Join(keys, " ")
	}
	return strings.Join(keys, " ")
}

// TestParseBinding checks keys as a throwaway Rex 1.0.2-preview.1 spelt
// them, or the mistake it reported, for each written so;
// TestCLIDifferential compares many more with an installed Rex.
func TestParseBinding(t *testing.T) {
	// given
	// ... bindings' keys as a configuration file writes them, and what Rex made of each
	cases := []struct{ in, want string }{
		{"Cmd+Shift+D", "shift+cmd+d"},
		{"opt+option+i", "alt+i"},
		{"shift+alt+ctrl+cmd+a", "ctrl+alt+shift+cmd+a"},
		{"win+h", "cmd+h"},
		{"a+shift", "shift+a"},
		{"cmd++", "cmd++"},
		{"+", "+"},
		{">", ">"},
		{"ctrl+>", "ctrl+>"},
		{"ctrl+b>>", "ctrl+b >"},
		{"ctrl+b > z", "ctrl+b z"},
		{"cmd + a", "cmd+a"},
		{"cmd+escape", "cmd+esc"},
		{"cmd+Page_Up", "cmd+pageup"},
		{"cmd+f01", "cmd+f1"},
		{"cmd+bracketright", "cmd+]"},
		{"cmd+plus", "cmd++"},
		{"cmd+[digit1]", "cmd+[Digit1]"},
		{"[KeyA]+cmd", "cmd+[KeyA]"},
		{"resize//", "resize/ /"},
		{"resize/ctrl+b>c", "resize/ ctrl+b c"},
		{"x/y", "x/ y"},
		{"cmd+/", "cmd+/"},
		{"foo", `unknown key "foo"`},
		{"cmd+Return", `unknown key "Return"`},
		{"cmd+arrow_left", "cmd+left"},
		{"Numpad_Up", "numpad_up"},
		{"shift+launch_app_1", "shift+launch_app_1"},
		{"cmd+[browserback]", "cmd+[BrowserBack]"},
		{"[NumpadMemorySubtract]", "[NumpadMemorySubtract]"},
		{"cmd+numpad0", `unknown key "numpad0"`},
		{"cmd+key_a", `unknown key "key_a"`},
		{"cmd+alt_left", `unknown key "alt_left"`},
		{"cmd+[Lang1]", `unknown physical key "[Lang1]"`},
		{"cmd+!", `unknown key "!"`},
		{"cmd+f26", `unknown key "f26"`},
		{"fn+a", `key binding "fn+a" has multiple keys`},
		{"a+fn", `key binding "a+fn" has multiple keys`},
		{"cmd+shift", `key binding "cmd+shift" is missing a key`},
		{"cmd+ ", `invalid key binding "cmd+ "`},
		{"cmd+[Nope]", `unknown physical key "[Nope]"`},
		{"cmd+[AltLeft]", `unknown physical key "[AltLeft]"`},
		{"cmd+KeyA]", `invalid physical key "KeyA]"`},
		{"", `key sequence "" has an empty key`},
		{"ctrl+b>>c", `key sequence "ctrl+b>>c" has an empty key`},
		{"cmd+a>", `key sequence "cmd+a>" has an empty key`},
		{"\t", `key sequence "\t" has an empty key`},
		{"a/", `"a/" names mode "a" but no key after the slash`},
		{"/left", `unknown key "/left"`},
		{"Resize/left", `mode name "Resize" may contain only lowercase letters, digits, underscores and hyphens`},
		{"root/left", `mode name "root" is reserved for bindings outside every mode`},
	}

	for _, c := range cases {
		// when
		// ... each is read
		got := spelt(c.in)

		// then
		// ... it is what Rex made of it
		if got != c.want {
			t.Errorf("%q: got %s, want %s", c.in, got, c.want)
		}
	}
}
