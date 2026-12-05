package main

import (
	"strings"
	"testing"

	"github.com/egoist/mygo"
)

// TestTabPlacement checks that Toolbar Layout puts the sidebar right of
// the panes, and the tabs below them, as story 116 has it.
func TestTabPlacement(t *testing.T) {
	// given
	// ... the app with its sidebar on the right
	keepPrefs(t)
	prefs.SidebarPosition = "right"
	a, tt := newTestApp(t)
	tt.Frame()
	sidebar, _ := tt.Find("Sidebar")
	panes := a.area

	// when
	// ... the tabs go on top, below the panes
	a.change(settingNamed("interface.toolbar.layout"), "below")
	tt.Frame()
	tt.Frame() // the panes' bounds are those of the frame before
	bar, _ := tt.Find("Tabs")

	// then
	// ... the sidebar was right of the panes, then the tab bar is below them
	if sidebar.X < panes.X+panes.W || bar.Y < a.area.Y+a.area.H {
		t.Errorf("sidebar at %v, panes at %v; then tabs at %v, panes at %v", sidebar, panes, bar, a.area)
	}
}

// TestRevealPaneHeader checks that with Pane Header Behavior hidden a
// pane shows no header until Reveal Pane Header.
func TestRevealPaneHeader(t *testing.T) {
	// given
	// ... headers hidden, and the pane's shell ready
	keepPrefs(t)
	prefs.PaneHeaders = "hidden"
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	_, hidden := tt.Find("Split Right")

	// when
	// ... Reveal Pane Header runs
	run(a, "client.pane_header.reveal", nil)
	tt.Frame()

	// then
	// ... the header, with its buttons, shows only then
	if _, revealed := tt.Find("Split Right"); hidden || !revealed {
		t.Errorf("header shown while hidden %v; texts after %q", hidden, tt.Texts())
	}
}

// TestFocusFollowsMouse checks that with Focus Follows Mouse on, the
// pane the pointer moves onto takes the focus.
func TestFocusFollowsMouse(t *testing.T) {
	// given
	// ... two panes, the right one focused
	keepPrefs(t)
	prefs.FocusFollowsMouse = true
	a, tt := newTestApp(t)
	left := a.tab().Focus
	a.split(false)
	tt.Frame()

	// when
	// ... the pointer moves onto the left one
	b := left.bounds
	tt.Move(b.X+b.W/2, b.Y+b.H/2)
	tt.Frame()

	// then
	// ... it has the focus
	if a.tab().Focus != left {
		t.Errorf("focus on %v, not the left pane %v", a.tab().Focus.Block, left.Block)
	}
}

// TestStartupCommand checks that a new tab runs Startup Command, its
// quotes taken as a shell takes them.
func TestStartupCommand(t *testing.T) {
	// given
	// ... a Startup Command whose argument is quoted
	keepPrefs(t)
	prefs.StartupCommand = `/bin/sh -c 'echo "started by" the\ setting; exec /bin/sh'`
	a, tt := newTestApp(t)

	// when
	// ... a tab opens
	run(a, "client.tab.new", nil)
	p := a.tab().Focus

	// then
	// ... it runs the command
	waitFor(t, tt, "the command's output", func() bool { return p.term != nil && strings.Contains(p.term.Text(), "started by the setting") })
}

// TestClosingLastTab checks that closing a session's last tab closes the
// session, the window showing another, as Closing Last Tab has it by
// default.
func TestClosingLastTab(t *testing.T) {
	// given
	// ... the app's session with one tab, and another session
	keepPrefs(t)
	a, tt := newTestApp(t)
	first := a.session
	if err := a.client.Call("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": shell("", 0, 0)}}}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... its tab closes
	a.closeTab(a.tabs[0])

	// then
	// ... the first session is gone, and the window shows the other
	waitFor(t, tt, "the other session", func() bool {
		tt.Frame()
		return a.session != first && a.session != "" && len(a.tabs) == 1
	})
	if list := a.sessions(); len(list) != 1 {
		t.Errorf("sessions %+v", list)
	}
}

// TestQuickTerminalPlacement checks that the quick terminal opens against
// the edge it is pinned to, its share of the display's width and height.
func TestQuickTerminalPlacement(t *testing.T) {
	// given
	// ... the quick terminal pinned right, 30% wide and 50% high
	keepPrefs(t)
	prefs.QuickPin = "right"
	w, h := 30.0, 50.0
	prefs.QuickWidth, prefs.QuickHeight = &w, &h

	// when
	// ... placed on a display's work area
	r := quickRect(mygo.Rectangle{X: 100, Y: 25, Width: 1000, Height: 800})

	// then
	// ... it is against the right edge, centred down it
	if want := (mygo.Rectangle{X: 800, Y: 225, Width: 300, Height: 400}); r != want {
		t.Errorf("placed at %+v, want %+v", r, want)
	}
}
