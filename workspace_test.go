package main

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// TestWorkspaceRestore checks that the windows open when the app quits
// come back at the next launch, each on its session, with its key for
// its place, and its sidebar's width, fold and collapsed sessions.
func TestWorkspaceRestore(t *testing.T) {
	// given
	// ... two windows on their own sessions, the first's sidebar dragged wider and its first session folded, the second's sidebar hidden
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.Windows = nil })
	b := a.shared.newWindow(a.createSession())
	waitFor(t, tt, "the sidebar", func() bool { _, ok := tt.Find("Sidebar Edge"); return ok })
	edge, _ := tt.Find("Sidebar Edge")
	x, y := edge.X+edge.W/2, edge.Y+edge.H/2
	tt.Press(x, y)
	tt.Frame()
	tt.Move(x+30, y)
	tt.Frame()
	tt.Move(x+60, y)
	tt.Frame()
	tt.Release(x+60, y)
	a.setCollapsed(a.session, true)
	b.toggleSidebar()
	tt.Frame()
	want := []savedWindow{
		{Key: "main", Session: a.session, SidebarWidth: sidebarW + 60, Collapsed: []string{a.session}},
		{Key: "window-2", Session: b.session, SidebarHidden: true},
	}

	// when
	// ... the app quits, closing both windows, and launches again, reading the windows from settings.json
	a.appQuitting = true
	a.closed()
	b.closed()
	var file settings
	data, err := os.ReadFile(settingsPath())
	if err != nil || json.Unmarshal(data, &file) != nil {
		t.Fatalf("settings.json: %v", err)
	}
	prefs.Windows = file.Windows
	next := newShared(dial(t))
	t.Cleanup(func() { next.local().client.Shutdown() })
	next.restoreWindows()

	// then
	// ... both windows are back as they were
	var got []savedWindow
	for _, w := range next.windows {
		got = append(got, w.saved())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("restored %+v, want %+v", got, want)
	}
}
