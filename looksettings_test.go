package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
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

// TestCopyOnSelection checks that with Copy on Selection on, text dragged
// over in a pane is copied as the pointer lets go.
func TestCopyOnSelection(t *testing.T) {
	// given
	// ... a pane whose shell printed a word, Copy on Selection turned on
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type("clear; echo selectme")
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the word", func() bool {
		return strings.Count(p.term.Text(), "selectme") == 1 && !strings.Contains(p.term.Text(), "echo")
	})
	run(a, "client.setting.terminal.selection.copy_on_select", nil)
	tt.SetClipboard("")
	tt.Frame()
	r, _ := tt.Find("Terminal")

	// when
	// ... the pointer drags across the first row
	tt.Press(r.X+2, r.Y+12)
	tt.Move(r.X+r.W-4, r.Y+12)
	tt.Release(r.X+r.W-4, r.Y+12)

	// then
	// ... the word is on the clipboard
	if got := tt.Clipboard(); !strings.Contains(got, "selectme") {
		t.Errorf("clipboard %q", got)
	}
}

// TestSelectionCellColours checks that with Selection Background Cell
// Foreground, a selection is filled with its cells' text colour.
func TestSelectionCellColours(t *testing.T) {
	// given
	// ... a pane with all of it selected, and Selection Background Cell Foreground
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	r, _ := tt.Find("Terminal")
	p.term.Select(&terminal.Span{Row: 0, Col: 0, EndRow: 0, EndCol: 10}, false)

	// when
	// ... the selection takes the cells' colours
	run(a, "client.setting.terminal.selection.background", map[string]any{"value": "cell_foreground"})
	tt.Frame()

	// then
	// ... the top of the selection's first row is the text's colour
	got := tt.Image().RGBAAt(int(r.X+20), int(r.Y+5)) // the Tester draws at scale 1
	want := ui.Hex(themeOf(a.dark).Foreground)
	if got.R != want.R || got.G != want.G || got.B != want.B {
		t.Errorf("selection drawn %v, want %v", got, want)
	}
}

// TestLinksThatOpenApps checks that a link to another app asks first,
// and that Always Open trusts its scheme, its links opening without
// asking after.
func TestLinksThatOpenApps(t *testing.T) {
	// given
	// ... a pane showing an ssh:// link at its top, and a stand-in for the system's handler
	keepPrefs(t)
	a, tt := newTestApp(t)
	browser := opened(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type("clear; echo ssh://host.invalid")
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the link", func() bool {
		return strings.Count(p.term.Text(), "ssh://") == 1 && !strings.Contains(p.term.Text(), "echo")
	})
	tt.Frame()
	r, _ := tt.Find("Terminal")

	// when
	// ... it is Command-clicked, Always Open chosen, then Command-clicked again
	tt.ClickAtWith(ui.Cmd, r.X+20, r.Y+10)
	tt.Frame()
	asked := tt.HasText("Always Open")
	tt.Click("Always Open")
	tt.Frame()
	first := next(t, tt, browser)
	tt.ClickAtWith(ui.Cmd, r.X+20, r.Y+10)
	tt.Frame()
	second := next(t, tt, browser)

	// then
	// ... it asked once, then opened the link both times, ssh trusted
	if !asked || tt.HasText("Always Open") || first != "ssh://host.invalid" || second != first || !slices.Equal(prefs.TrustedLinks, []string{"ssh"}) {
		t.Errorf("asked %v, opened %q and %q, trusted %q", asked, first, second, prefs.TrustedLinks)
	}
}

// TestCharacterSpacing checks that Character Spacing in percent widens a
// pane's cells, the pane then holding fewer columns.
func TestCharacterSpacing(t *testing.T) {
	// given
	// ... a pane shown
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	before, _ := p.term.Size()

	// when
	// ... characters are spaced half as wide again
	run(a, "client.setting.terminal.advanced_fonts.character_spacing", map[string]any{"value": "50%"})
	tt.Frame()
	tt.Frame()

	// then
	// ... the pane holds about two thirds of its columns, cells being whole pixels
	if after, _ := p.term.Size(); after > before*3/4 || after < before/2 {
		t.Errorf("%d columns, then %d", before, after)
	}
}

// TestTerminalAnchoring checks that with Terminal Anchoring Bottom a
// pane's rows sit lower, the room left over above them.
func TestTerminalAnchoring(t *testing.T) {
	// given
	// ... a pane's shell ready, its cursor on the first row
	keepPrefs(t)
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Frame()
	top, _ := tt.TextCaret()

	// when
	// ... Terminal Anchoring is Bottom
	run(a, "client.setting.developer.experimental.terminal_anchor", map[string]any{"value": "bottom"})
	tt.Frame()
	tt.Frame()

	// then
	// ... the cursor's row is lower
	if bottom, _ := tt.TextCaret(); bottom.Y <= top.Y {
		t.Errorf("cursor at %v, then %v", top, bottom)
	}
}

// TestKeptSessionNewTab checks that with Closing Last Tab Keep Session,
// the last tab's program exiting keeps the session, which shows a New
// Tab button that opens a tab in it.
func TestKeptSessionNewTab(t *testing.T) {
	// given
	// ... Keep Session, and a session of one tab whose shell is ready
	keepPrefs(t)
	prefs.LastTab = "keep_session"
	a, tt := newTestApp(t)
	session := a.session
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	time.Sleep(300 * time.Millisecond) // a login shell that ends sooner counts as failing, and stays

	// when
	// ... the shell exits, and New Tab is clicked
	p.term.Send([]byte("exit\r"))
	waitFor(t, tt, "the tab gone", func() bool { tt.Frame(); return len(a.tabs) == 0 })
	empty := tt.HasText("This session has no tabs.")
	if err := tt.Click("New Tab in This Session"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "a new tab", func() bool { tt.Frame(); return len(a.tabs) == 1 })

	// then
	// ... the window showed the session empty, and still shows it
	if !empty || a.session != session {
		t.Errorf("empty shown %v; session %s, was %s", empty, a.session, session)
	}
}
