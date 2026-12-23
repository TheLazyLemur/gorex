package main

import (
	"slices"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestTypedKeys types ordinary keys, a key held, shortcuts, both kinds of
// Option key and a paste, and checks what the program reads in each way it
// may ask for its keys, which no input method's text changes.
func TestTypedKeys(t *testing.T) {
	// Option-s and Option-l, typing ß and @: GoRex's server still tells the
	// Option that made them, Rex's does not (measured on 1.1.0-preview.2).
	option := map[bool]map[string][2]string{
		false: {"report all": {"^[[115;3u", "^[[108;3u"}, "every flag": {"^[[115;3u^[[115;3:3u", "^[[108;3u^[[108;3:3u"}},
		true:  {"report all": {"^[[115u", "^[[108u"}, "every flag": {"^[[115;;223u^[[115;3:3u", "^[[108;;64u^[[108;3:3u"}},
	}[onRex]
	want := map[string][]string{
		"legacy":       {"a", "A", "A", "2", "@", "\"", " ", "'", "jjj", "^M", "^?", "      ", "^[", "^[[A", "^[[A", "^C", "", "^[[27;2;13~", "M-CM-^_", "@", "pasted M-CM-(", "", "^[x", "^[X", "^[^?"},
		"disambiguate": {"a", "A", "A", "2", "@", "\"", " ", "'", "jjj", "^M", "^?", "      ", "^[[27u", "^[[A", "^[[A", "^[[99;5u", "^[[103;6u", "^[[13;2u", "M-CM-^_", "@", "pasted M-CM-(", "", "^[[120;3u", "^[[120;4u", "^[[127;3u"},
		"report all":   {"^[[97u", "^[[97;2u", "^[[97u", "^[[50u", "^[[50;2u", "^[[50;2u", "^[[32u", "^[[39u", "^[[106u^[[106u^[[106u", "^[[13u", "^[[127u", "^[[9u", "^[[27u", "^[[A", "^[[A", "^[[99;5u", "^[[103;6u", "^[[13;2u", option["report all"][0], option["report all"][1], "pasted M-CM-(", "", "^[[120;3u", "^[[120;4u", "^[[127;3u"},
		"every flag":   {"^[[97;;97u^[[97;1:3u", "^[[97:65;2;65u^[[97;2:3u", "^[[97;;65u^[[97;1:3u", "^[[50;;50u^[[50;1:3u", "^[[50:64;2;64u^[[50;2:3u", "^[[50:34;2;34u^[[50;2:3u", "^[[32;;32u^[[32;1:3u", "^[[39;;39u^[[39;1:3u", "^[[106;;106u^[[106;1:3u^[[106;1:2;106u^[[106;1:2;106u", "^[[13u^[[13;1:3u", "^[[127u^[[127;1:3u", "^[[9u^[[9;1:3u", "^[[27u^[[27;1:3u", "^[[1;1:1A^[[1;1:3A", "^[[1;1:2A", "^[[99;5u^[[99;5:3u", "^[[103;6u^[[103;6:3u", "^[[13;2u^[[13;2:3u", option["every flag"][0], option["every flag"][1], "pasted M-CM-(", "", "^[[120;3u^[[120;3:3u", "^[[120:88;4u^[[120;4:3u", "^[[127;3u^[[127;3:3u"},
	}
	for name, mode := range kittyModes {
		t.Run(name, func(t *testing.T) {
			// given
			// ... Option typing characters, but for the last keys
			keepPrefs(t)
			prefs.OptionKey = "composes_characters"
			a, tt := newTestApp(t)
			typeKey := func(mods ui.Modifiers, key ui.Key, text string) func() { return func() { tt.TypeKey(mods, key, text) } }
			key := func(mods ui.Modifiers, key ui.Key) func() { return func() { tt.Key(mods, key) } }
			steps := []func(){
				typeKey(0, ui.KeyA, "a"), typeKey(ui.Shift, ui.KeyA, "A"), typeKey(0, ui.KeyA, "A"), // Caps Lock
				typeKey(0, ui.Key2, "2"), typeKey(ui.Shift, ui.Key2, "@"), typeKey(ui.Shift, ui.Key2, "\""), // a German keyboard's
				typeKey(0, ui.KeySpace, " "), typeKey(0, ui.KeyQuote, "'"),
				func() {
					tt.TypeKey(0, ui.KeyJ, "j")
					tt.HoldKey(0, ui.KeyJ)
					tt.Type("j")
					tt.HoldKey(0, ui.KeyJ)
					tt.Type("j")
				},
				key(0, ui.KeyEnter), key(0, ui.KeyBackspace), key(0, ui.KeyTab), key(0, ui.KeyEscape), key(0, ui.KeyUp),
				func() { tt.HoldKey(0, ui.KeyUp) },
				key(ui.Ctrl, ui.KeyC), key(ui.Ctrl|ui.Shift, ui.KeyG), key(ui.Shift, ui.KeyEnter),
				typeKey(ui.Alt, ui.KeyS, "ß"), typeKey(ui.Alt, ui.KeyL, "@"),
				func() { a.tab().Focus.term.Paste("pasted è") },
				func() {
					run(a, "client.setting.terminal.keyboard.option", map[string]any{"value": "sends_alt"})
					tt.Frame()
				},
				typeKey(ui.Alt, ui.KeyX, "≈"), typeKey(ui.Alt|ui.Shift, ui.KeyX, "˛"), key(ui.Alt, ui.KeyBackspace),
			}

			// when
			// ... each is typed
			read := readBy(t, a, tt, mode, steps)

			// then
			// ... the program read what it did before input methods' text went without a key
			if !slices.Equal(read, want[name]) {
				t.Errorf("read %#v", read)
			}
		})
	}
}
