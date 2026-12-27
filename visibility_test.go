package main

import (
	"os"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestGlobalShortcut checks that Change Shortcut… records Toggle
// Visibility's key as a global shortcut, kept in settings.json, and
// leaves the keymap without it.
func TestGlobalShortcut(t *testing.T) {
	// given
	// ... Change Shortcut… with Toggle Visibility chosen
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.GlobalShortcuts = nil })
	run(a, "client.shortcuts.edit", nil)
	a.paletteQuery = "toggle visibility"
	choose(t, a, "Toggle Visibility")
	tt.Frame()
	tt.Frame()

	// when
	// ... ⌃⌥⌘V is pressed
	tt.Key(ui.Ctrl|ui.Alt|ui.Super, ui.KeyV)
	tt.Frame()

	// then
	// ... it is Toggle Visibility's global shortcut, in settings.json, and no binding of the keymap's
	saved, err := os.ReadFile(settingsPath())
	if prefs.GlobalShortcuts["client.visibility.toggle"] != "ctrl+alt+cmd+v" || err != nil || !strings.Contains(string(saved), `"client.visibility.toggle": "ctrl+alt+cmd+v"`) || len(prefs.Shortcuts.Bindings) != 0 {
		t.Errorf("global %v, settings %s %v, bindings %+v", prefs.GlobalShortcuts, saved, err, prefs.Shortcuts.Bindings)
	}
}

// TestGlobalShortcutBesideHiddenQuickTerminal checks that Toggle
// Visibility's global shortcut does not bring the hidden quick terminal
// forward when no other window is open, which Toggle Quick Terminal's does.
func TestGlobalShortcutBesideHiddenQuickTerminal(t *testing.T) {
	// given
	// ... the quick terminal, hidden, as the app's only window
	q := &App{quick: true}
	s := &shared{windows: []*App{q}, quickWin: q}
	q.shared = s

	// when
	// ... each global shortcut looks for its window
	visibility := s.globalWindow(actionNamed("client.visibility.toggle"))
	quick := s.globalWindow(actionNamed("client.quick_terminal.toggle"))

	// then
	// ... Toggle Visibility has none, so opens one, and Toggle Quick Terminal has the quick terminal
	if visibility != nil || quick != q {
		t.Errorf("Toggle Visibility acts in %p, Toggle Quick Terminal in %p, want none and %p", visibility, quick, q)
	}
}

// TestQuickTerminal checks that Toggle Quick Terminal opens a window of
// its own on a session of its own, kept in settings.json, without the
// sidebar, and that actions go on running in the other window.
func TestQuickTerminal(t *testing.T) {
	// given
	// ... the app's window on its session
	a, _ := newTestApp(t)
	t.Cleanup(func() { prefs.QuickSession = "" })
	main := a.session

	// when
	// ... Toggle Quick Terminal runs
	run(a, "client.quick_terminal.toggle", nil)

	// then
	// ... the quick terminal shows the session it keeps, a new one, with a tab and no sidebar, and the front window is the other
	q := a.quickWin
	if q == nil || q.session == main || q.session != prefs.QuickSession || len(q.tabs) != 1 || !q.noSidebar || a.front() != a {
		t.Fatalf("quick %+v, main %s, kept %s", q, main, prefs.QuickSession)
	}
}
