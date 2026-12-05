package main

import "testing"

// TestFindPreviousKey checks that ⇧⌘G, which Rex's table gives both Find
// Previous and Go to Directory, is Find Previous's while the find bar is
// open and Go to Directory's once it is closed.
func TestFindPreviousKey(t *testing.T) {
	// given
	// ... a pane with 200 lines of output, the keymap loaded, and its find bar open on 17's 12 matches, the newest chosen
	a, tt := newTestApp(t)
	printed(t, a, tt, "seq 1 200", "\n200\n")
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })
	run(a, "client.find.open", nil)
	tt.Frame()
	tt.Frame()
	tt.Type("17")
	tt.Frame()
	mods, key, _ := uiKeyOf("shift+cmd+g")
	newest := a.find.cur

	// when
	// ... ⇧⌘G is pressed with the bar open, then again once it is closed
	a.press(combo{mods, key})
	chosen := a.find.cur
	a.closeFind()
	a.press(combo{mods, key})

	// then
	// ... the first went round to the oldest match, and the second opened Go to Directory
	if newest != 11 || chosen != 0 || !a.paletteOpen || a.paletteFor != paletteDirectory {
		t.Errorf("chosen match %d then %d, palette open %v for %v", newest, chosen, a.paletteOpen, a.paletteFor)
	}
}

// TestFindNextKeyClosed checks that ⌘G with the find bar closed does
// nothing, as Rex's Find Next, though the menus then show only ⇧⌘G, Go to
// Directory's.
func TestFindNextKeyClosed(t *testing.T) {
	// given
	// ... the keymap loaded and the find bar closed
	a, tt := newTestApp(t)
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })

	// when
	// ... ⌘G is pressed, the menu bar offered it first
	pressAsMac(a, tt, "cmd+g")
	tt.Frame()

	// then
	// ... neither the find bar nor a palette opened
	if a.findOpen() || a.paletteOpen {
		t.Errorf("find open %v, palette open %v for %v", a.findOpen(), a.paletteOpen, a.paletteFor)
	}
}
