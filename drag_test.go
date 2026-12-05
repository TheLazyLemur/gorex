package main

import (
	"os"
	"slices"
	"testing"

	"github.com/egoist/mygo/ui"
)

// drag presses (x, y), moves the pointer to (tx, ty) in steps, a frame
// after each, and lets go there.
func drag(tt *ui.Tester, x, y, tx, ty float32) {
	tt.Press(x, y)
	tt.Frame()
	for i := float32(1); i <= 4; i++ {
		tt.Move(x+(tx-x)*i/4, y+(ty-y)*i/4)
		tt.Frame()
	}
	tt.Release(tx, ty)
	tt.Frame()
	tt.Frame()
}

// centre is the middle of the element labelled s.
func centre(t *testing.T, tt *ui.Tester, s string) (float32, float32) {
	t.Helper()
	r, ok := tt.Find(s)
	if !ok {
		t.Fatalf("no %q in %q", s, tt.Texts())
	}
	return r.X + r.W/2, r.Y + r.H/2
}

// namedTabs opens tabs after the first and names them all, in order.
func namedTabs(t *testing.T, a *App, tt *ui.Tester, names ...string) {
	t.Helper()
	for range names[1:] {
		a.newTab(os.TempDir())
	}
	for i, name := range names {
		a.setTabName(a.tabs[i], name)
	}
	tt.Frame()
	tt.Frame()
}

// TestDragPane checks that a pane dragged by its header goes beside
// another pane on the side it is dropped nearest, and into a tab dropped
// on in the sidebar.
func TestDragPane(t *testing.T) {
	// given
	// ... a tab "one" of two panes side by side, and a tab "two", "one" selected
	a, tt := newTestApp(t)
	namedTabs(t, a, tt, "one", "two")
	a.selectTab(0)
	a.split(false)
	tt.Frame()
	tt.Frame()
	left, right := a.tab().panes()[0], a.tab().panes()[1]

	// when
	// ... the right pane's header is dropped near the top of the left pane, then the left pane's on "two" in the sidebar
	drag(tt, right.bounds.X+right.bounds.W/2, right.bounds.Y+headerH/2, left.bounds.X+left.bounds.W/2, left.bounds.Y+headerH+10)
	a.sync()
	stacked := a.tab().Root
	tt.Frame()
	x, y := centre(t, tt, "two ")
	drag(tt, left.bounds.X+left.bounds.W/2, left.bounds.Y+headerH/2, x, y)
	a.sync()

	// then
	// ... the right pane went above the left one, then the left one into "two", which shows
	if !stacked.Vertical || stacked.A.Pane != right || stacked.B.Pane != left {
		t.Errorf("after the first drop: vertical %v, panes %v %v; want %v above %v", stacked.Vertical, stacked.A.Pane, stacked.B.Pane, right.Block, left.Block)
	}
	if got := blocksOf(a.tabs[0]); !slices.Equal(got, []string{right.Block}) {
		t.Errorf("one has %v, want %v", got, []string{right.Block})
	}
	if got := blocksOf(a.tabs[1]); !slices.Contains(got, left.Block) || len(got) != 2 || a.active != 1 {
		t.Errorf("two has %v, selected %d; want 2 panes with %s, selected", got, a.active, left.Block)
	}
}

// TestTearOffTab checks that a tab dragged out of the window shows alone
// in a window of its own, the window keeping its place, that Restore Tab
// puts it back, and that a tab's only pane dragged out by its header
// tears nothing off while the sidebar shows the tabs (Rex's build 650).
func TestTearOffTab(t *testing.T) {
	// given
	// ... the tabs on top, named "one" and "two"
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.TabStyle = "" })
	prefs.TabStyle = "horizontal"
	namedTabs(t, a, tt, "one", "two")
	two := a.tabs[1].WID

	// when
	// ... "two" is dragged out of the window, past its left edge
	x, y := centre(t, tt, "two ")
	drag(tt, x, y, -40, y)
	tt.Frame()
	torn := a.torn[two]

	// then
	// ... a window shows "two" alone, and this one still lists it, torn off, selecting "one"
	if torn == nil || len(torn.tabs) != 1 || torn.tabs[0].WID != two {
		t.Fatalf("torn-off window %v", torn)
	}
	if !slices.Equal(wids(a), []string{a.tabs[0].WID, two}) || a.active != 0 || a.tabs[1].Root != nil {
		t.Errorf("window lists %v, selected %d", wids(a), a.active)
	}

	// when
	// ... Restore Tab runs from its place's menu
	tt.RightClickAt(centre(t, tt, "two "))
	if err := tt.ChooseMenuItem("Restore Tab"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	tt.Frame()

	// then
	// ... its window closed and the tab is back, selected, with its pane
	if len(a.windows) != 1 || a.torn[two] != nil || a.active != 1 || len(a.tabs[1].panes()) != 1 {
		t.Errorf("%d windows, torn %v, selected %d, panes %d", len(a.windows), a.torn, a.active, len(a.tabs[1].panes()))
	}

	// when
	// ... the tabs go to the sidebar, and the pane of "two" is dragged out by its header
	prefs.TabStyle = "sidebar"
	tt.Frame()
	tt.Frame()
	p := a.tab().Focus
	drag(tt, p.bounds.X+p.bounds.W/2, p.bounds.Y+headerH/2, p.bounds.X+p.bounds.W/2, -40)

	// then
	// ... nothing tore off
	if len(a.windows) != 1 || len(a.torn) != 0 {
		t.Errorf("%d windows, torn %v", len(a.windows), a.torn)
	}
}

// TestDragTabsAndSessions checks that tabs shift-click picked drag
// together onto another session in the sidebar, and that a session
// dragged onto another takes its place.
func TestDragTabsAndSessions(t *testing.T) {
	// given
	// ... tabs "one", "two" and "three", "two" selected and "three" shift-clicked, and a second session of no tabs
	a, tt := newTestApp(t)
	namedTabs(t, a, tt, "one", "two", "three")
	other := a.createSession()
	a.client.Call("session.set_label", map[string]any{"session_id": other, "label": "elsewhere"}, nil)
	waitFor(t, tt, "the second session", func() bool { _, ok := tt.Find("elsewhere"); return ok })
	a.selectTab(1)
	tt.Frame()
	x, y := centre(t, tt, "three ")
	tt.ClickAtWith(ui.Shift, x, y)
	tt.Frame()
	moved := []string{a.tabs[1].WID, a.tabs[2].WID}
	before := a.worldSessions()

	// when
	// ... "three" is dragged onto the second session's row, then that session onto the first's
	tx, ty := centre(t, tt, "elsewhere")
	drag(tt, x, y, tx, ty)
	got := windowsOf(t, a, other)
	tx, ty = centre(t, tt, "elsewhere")
	sx, sy := centre(t, tt, before[0].Label)
	drag(tt, tx, ty, sx, sy)
	waitFor(t, tt, "the sessions' new order", func() bool { s := a.worldSessions(); return len(s) == 2 && s[0].ID == other })

	// then
	// ... the second session, of no tabs, has "two" and "three", this window "one", and the second session comes first
	if len(got) != 2 || string(got[0].WindowID) != moved[0] || string(got[1].WindowID) != moved[1] {
		t.Errorf("second session has %v, want %v", got, moved)
	}
	if len(a.tabs) != 1 {
		t.Errorf("window has %d tabs, want 1", len(a.tabs))
	}
}
