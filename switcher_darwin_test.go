package main

import (
	"testing"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// pressAsMac presses a Command key as macOS delivers it: AppKit offers
// it to the focus's own shortcuts first, then to the menu bar's key
// equivalents, and the window has it only when neither takes it.
func pressAsMac(a *App, tt *ui.Tester, key string) {
	mods, k, _ := uiKeyOf(key)
	if it := menuItemOn(a.menu().Items(), accelerator(key)); it != nil && !tt.FocusKey(mods, k) {
		it.Click(it, nil)
		return
	}
	tt.Key(mods, k)
}

// menuItemOn is the item of items, or of their submenus, that takes key:
// the one showing it, else one showing it with Shift added, as AppKit
// takes ⇧⌘↩'s item for ⌘↩ when no item shows ⌘↩.
func menuItemOn(items []*mygo.MenuItem, key string) *mygo.MenuItem {
	for _, want := range []string{key, "shift+" + key} {
		if it := menuItemShowing(items, want); it != nil {
			return it
		}
	}
	return nil
}

// menuItemShowing is the item of items, or of their submenus, showing key.
func menuItemShowing(items []*mygo.MenuItem, key string) *mygo.MenuItem {
	for _, it := range items {
		if it.Accelerator == key {
			return it
		}
		if found := menuItemShowing(it.Submenu, key); found != nil {
			return found
		}
	}
	return nil
}

// TestChangeKeybindingMenuKey checks that ⌘↩ in the command palette
// records a shortcut for the selected action in the app, where ⌘↩ is
// also Split Pane Best Fit's menu key, and ⇧⌘↩ Zoom Pane's.
func TestChangeKeybindingMenuKey(t *testing.T) {
	// given
	// ... the keymap loaded, and the command palette open, finding New Tab
	a, tt := newTestApp(t)
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })
	a.togglePalette(paletteActions)
	a.paletteQuery = "new tab"
	tt.Frame()
	tt.Frame() // the palette's field takes the focus

	// when
	// ... ⌘↩ is pressed, the menu bar offered it first
	pressAsMac(a, tt, "cmd+enter")
	tt.Frame()

	// then
	// ... the palette closed recording New Tab's shortcut
	if a.paletteOpen || a.recording == nil || *a.recording != (recording{"client.tab.new", "New Tab"}) {
		t.Errorf("open %v, recording %+v", a.paletteOpen, a.recording)
	}
}
