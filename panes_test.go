package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// run runs the action of that name in the app, with args.
func run(a *App, name string, args map[string]any) { actionNamed(name).run(a, args) }

// wids are the server's windows of the app's tabs, in order.
func wids(a *App) []string {
	var out []string
	for _, t := range a.tabs {
		out = append(out, t.WID)
	}
	return out
}

// blocksOf are the blocks of a tab's panes, in order.
func blocksOf(t *Tab) []string {
	var out []string
	for _, p := range t.panes() {
		out = append(out, p.Block)
	}
	return out
}

// windowsOf are the windows of a session the app does not show, in order,
// the app's client attached to it.
func windowsOf(t *testing.T, a *App, session string) []rex.WindowView {
	t.Helper()
	var v rex.SessionView
	if err := a.client.Call("session.attach", map[string]any{"session_id": session}, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.client.Call("session.view", map[string]any{"session_id": session}, &v); err != nil {
		t.Fatal(err)
	}
	return v.Windows
}

// TestMoveTab checks that Move Tab moves the selected tab one place either
// way, stopping at the ends, and that Go to Tab's -1 is the last tab.
func TestMoveTab(t *testing.T) {
	// given
	// ... three tabs, the last selected
	a, _ := newTestApp(t)
	a.newTab(os.TempDir())
	a.newTab(os.TempDir())
	first, second, third := a.tabs[0].WID, a.tabs[1].WID, a.tabs[2].WID

	// when
	// ... it moves forward, backward by its arguments, backward again, then Go to Tab -1 runs
	run(a, "client.tab.move.forward", nil)
	run(a, "client.tab.move", map[string]any{"direction": "backward"})
	run(a, "client.tab.move.backward", nil)
	moved := a.tab().WID
	run(a, "client.tab.goto", map[string]any{"index": -1})

	// then
	// ... the third tab leads, and the last tab, the second, is shown
	if got := wids(a); !slices.Equal(got, []string{third, first, second}) || moved != third || a.tab().WID != second {
		t.Errorf("tabs %v, moved %s, shown %s; want %v, %s, %s", got, moved, a.tab().WID, []string{third, first, second}, third, second)
	}
}

// TestCloseOtherTabs checks that Close Other Tabs leaves the selected tab
// alone.
func TestCloseOtherTabs(t *testing.T) {
	// given
	// ... three tabs, the second selected
	a, _ := newTestApp(t)
	a.newTab(os.TempDir())
	a.newTab(os.TempDir())
	a.selectTab(1)
	kept := a.tab().WID

	// when
	// ... Close Other Tabs runs
	run(a, "client.tab.close_others", nil)

	// then
	// ... only the second is left
	if got := wids(a); !slices.Equal(got, []string{kept}) {
		t.Errorf("tabs %v, want %s", got, kept)
	}
}

// TestMoveTabToSession checks that Move Tab to Next Session moves the
// selected tab, its pane running on, to the end of the next session, as
// its active tab.
func TestMoveTabToSession(t *testing.T) {
	// given
	// ... two tabs, the second selected, and a second session of one tab
	a, _ := newTestApp(t)
	a.newTab(os.TempDir())
	other := a.createSession()
	windowsOf(t, a, other)
	if err := a.client.Call("session.new_window", map[string]any{"session_id": other, "layout": shell(os.TempDir(), 0, 0)}, nil); err != nil {
		t.Fatal(err)
	}
	moving, block := a.tab().WID, a.tab().Focus.Block

	// when
	// ... Move Tab to Next Session runs
	run(a, "client.tab.move_to_next_session", nil)

	// then
	// ... the window has one tab left, and the other session has the tab last, active, with its block
	ws := windowsOf(t, a, other)
	if len(a.tabs) != 1 || len(ws) != 2 || string(ws[1].WindowID) != moving || string(ws[1].FocusedBlockID) != block {
		t.Errorf("%d tabs left; the other session's windows %+v", len(a.tabs), ws)
	}
}

// TestMoveLastTabToSession checks that a window whose last tab moves to
// another session shows that session.
func TestMoveLastTabToSession(t *testing.T) {
	// given
	// ... one tab, and an empty second session
	a, _ := newTestApp(t)
	first, other := a.session, a.createSession()
	moving := a.tab().WID

	// when
	// ... Move Tab to Previous Session runs, which comes round to the second
	run(a, "client.tab.move_to_previous_session", nil)

	// then
	// ... the window shows the second session, whose one tab is the one moved
	if a.session != other || first == other || !slices.Equal(wids(a), []string{moving}) {
		t.Errorf("shows %s with tabs %v; want %s with %s", a.session, wids(a), other, moving)
	}
}

// TestMoveTabToNewWindow checks that Move Tab to New Window opens a window
// of its own, on a new session, with the tab.
func TestMoveTabToNewWindow(t *testing.T) {
	// given
	// ... two tabs, the second selected
	a, _ := newTestApp(t)
	a.newTab(os.TempDir())
	moving := a.tab().WID

	// when
	// ... Move Tab to New Window runs
	run(a, "client.tab.move_to_new_window", nil)

	// then
	// ... the window keeps one tab, and a new window shows another session with the tab
	w := a.windows[len(a.windows)-1]
	if len(a.windows) != 2 || len(a.tabs) != 1 || w.session == a.session || !slices.Equal(wids(w), []string{moving}) {
		t.Errorf("%d windows, %d tabs left, the new one's session %s with tabs %v", len(a.windows), len(a.tabs), w.session, wids(w))
	}
}

// TestSplitSides checks that Split Pane Left and Up put the new pane
// before the focused one, and Best Fit splits a pane wider than it is
// tall side by side.
func TestSplitSides(t *testing.T) {
	// given
	// ... one pane, drawn
	a, tt := newTestApp(t)
	tt.Frame()

	// when
	// ... it splits left, the new pane up, then that one by best fit, each drawn
	run(a, "pane.split.left", nil)
	left := a.tab().Focus
	tt.Frame()
	run(a, "pane.split.up", nil)
	top := a.tab().Focus
	tt.Frame()
	tt.Frame()
	run(a, "pane.split.auto", nil)

	// then
	// ... the left pane's half is split above it, and that top quarter side by side, the new pane after
	r := a.tab().Root
	if r.Vertical || r.A.Vertical == false || r.A.B.Pane != left || r.A.A.Pane != nil || r.A.A.Vertical || r.A.A.A.Pane != top || r.A.A.B.Pane != a.tab().Focus {
		t.Errorf("layout %s", drawTree(r))
	}
}

// drawTree draws a tree of panes: a pane by its ID, a split as (A h|v B).
func drawTree(n *Node) string {
	if n.Pane != nil {
		return n.Pane.Block[len(n.Pane.Block)-4:]
	}
	d := "h"
	if n.Vertical {
		d = "v"
	}
	return "(" + drawTree(n.A) + " " + d + " " + drawTree(n.B) + ")"
}

// TestMovePane checks that Move Pane swaps the focused pane with the one
// next to it, the focus going with it.
func TestMovePane(t *testing.T) {
	// given
	// ... two panes side by side, the left one focused, drawn
	a, tt := newTestApp(t)
	left := a.tab().Focus
	run(a, "pane.split.right", nil)
	a.focus(left)
	a.focusReq = left
	tt.Frame()
	tt.Frame()

	// when
	// ... Move Pane Right runs
	run(a, "pane.move.right", nil)

	// then
	// ... the pane is on the right, focused
	if r := a.tab().Root; r.B.Pane != left || a.tab().Focus != left {
		t.Errorf("layout %s, focus %s", drawTree(r), a.tab().Focus.Block)
	}
}

// TestCloseOtherPanes checks that Close Other Panes leaves the focused
// pane alone.
func TestCloseOtherPanes(t *testing.T) {
	// given
	// ... three panes, the middle one focused
	a, _ := newTestApp(t)
	run(a, "pane.split.right", nil)
	kept := a.tab().Focus
	run(a, "pane.split.right", nil)
	a.focus(kept)

	// when
	// ... Close Other Panes runs
	run(a, "pane.close_others", nil)

	// then
	// ... only the middle one is left
	if got := blocksOf(a.tab()); !slices.Equal(got, []string{kept.Block}) {
		t.Errorf("panes %v, want %s", got, kept.Block)
	}
}

// TestMovePaneToNewTab checks that Move Pane to New Tab puts the focused
// pane, its program running on, in a tab of its own after the selected
// one, which it shows.
func TestMovePaneToNewTab(t *testing.T) {
	// given
	// ... two tabs, the first with two panes, the second focused
	a, _ := newTestApp(t)
	run(a, "pane.split.right", nil)
	moving := a.tab().Focus
	a.newTab(os.TempDir())
	last := a.tab().WID
	a.selectTab(0)

	// when
	// ... Move Pane to New Tab runs
	run(a, "pane.move_to_new_tab", nil)

	// then
	// ... three tabs, the new one in the middle, shown, with the pane alone, and no other block made
	if len(a.tabs) != 3 || a.active != 1 || a.tabs[2].WID != last || !slices.Equal(blocksOf(a.tab()), []string{moving.Block}) || len(a.panes) != 3 {
		t.Errorf("tabs %v, shown %d, its panes %v, %d panes in all", wids(a), a.active, blocksOf(a.tab()), len(a.panes))
	}
}

// TestMovePaneToTab checks that Move Pane to Tab… lists the other tabs
// and moves the focused pane beside the focused pane of the one chosen.
func TestMovePaneToTab(t *testing.T) {
	// given
	// ... two tabs, the first with two panes, the second focused
	a, tt := newTestApp(t)
	run(a, "pane.split.right", nil)
	moving := a.tab().Focus
	a.newTab(os.TempDir())
	there := a.tab().Focus
	a.selectTab(0)

	// when
	// ... Move Pane to Tab… opens, and the second tab, the one listed, is chosen
	run(a, "pane.move_to_tab", nil)
	tt.Frame()
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the second tab is shown with the two panes, the moved one focused, and the first keeps one
	if a.active != 1 || !slices.Equal(blocksOf(a.tab()), []string{there.Block, moving.Block}) || a.tab().Focus != moving || len(a.tabs[0].panes()) != 1 {
		t.Errorf("shown %d, its panes %v, focus %v", a.active, blocksOf(a.tab()), a.tab().Focus.Block)
	}
}

// TestRenamePane checks that Rename Pane takes a name in the palette,
// which the pane and its tab then show.
func TestRenamePane(t *testing.T) {
	// given
	// ... one pane
	a, tt := newTestApp(t)

	// when
	// ... Rename Pane runs and build is typed
	run(a, "pane.rename", nil)
	tt.Frame()
	tt.Type("build")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the pane and the tab are named build
	pane, _ := a.tab().Focus.label()
	tab, _ := a.tab().label()
	if pane != "build" || tab != "build" {
		t.Errorf("pane %q, tab %q", pane, tab)
	}
}

// TestCopyPaneID checks that Copy Block ID puts the focused pane's block
// ID on the clipboard.
func TestCopyPaneID(t *testing.T) {
	// given
	// ... one pane
	a, tt := newTestApp(t)

	// when
	// ... Copy Block ID runs
	run(a, "pane.copy_id", nil)

	// then
	// ... the clipboard holds its block's ID
	if got := tt.Clipboard(); got != a.tab().Focus.Block {
		t.Errorf("clipboard %q, want %q", got, a.tab().Focus.Block)
	}
}

// TestPasteIntoPane checks that Paste into Pane types the clipboard into
// the focused pane's terminal.
func TestPasteIntoPane(t *testing.T) {
	// given
	// ... a shell ready, and pasted-words on the clipboard
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.SetClipboard("pasted-words")

	// when
	// ... Paste into Pane runs
	run(a, "pane.paste", nil)

	// then
	// ... the shell echoes them
	waitFor(t, tt, "the paste", func() bool { return strings.Contains(p.term.Text(), "pasted-words") })
}

// TestSelectAllAndCopyPane checks that Select All in Pane then Copy from
// Pane put what the focused pane's terminal shows on the clipboard, on
// every platform, not through macOS's Edit menu alone.
func TestSelectAllAndCopyPane(t *testing.T) {
	// given
	// ... a pane whose shell printed a word, and an empty clipboard
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	tt.Type(standinLine(hexStep(clearScreen + "selectme\n")))
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the word", func() bool {
		return strings.Count(p.term.Text(), "selectme") == 1 && !strings.Contains(p.term.Text(), "echo")
	})
	tt.SetClipboard("")

	// when
	// ... Select All in Pane, then Copy from Pane, run
	run(a, "pane.select_all", nil)
	tt.Frame()
	tt.Frame()
	run(a, "pane.copy", nil)

	// then
	// ... the word is on the clipboard
	waitFor(t, tt, "the copy", func() bool { return strings.Contains(tt.Clipboard(), "selectme") })
}

// TestSendKey checks that Send Key presses the key it names in the
// focused pane's terminal.
func TestSendKey(t *testing.T) {
	// given
	// ... a shell ready
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... Send Key presses q, then shift+w
	run(a, "pane.send_key", map[string]any{"key": "q"})
	run(a, "pane.send_key", map[string]any{"key": "shift+w"})

	// then
	// ... the shell echoes qW
	waitFor(t, tt, "the keys", func() bool { return strings.Contains(p.term.Text(), "qW") })
}

// TestResizeAmount checks that Resize Pane moves the divider by its
// amount, a percentage of the split, 5 when left out.
func TestResizeAmount(t *testing.T) {
	// given
	// ... two panes side by side, the left one focused
	a, _ := newTestApp(t)
	left := a.tab().Focus
	run(a, "pane.split.right", nil)
	a.focus(left)

	// when
	// ... it grows right by 20, then shrinks left by the default
	run(a, "pane.resize", map[string]any{"direction": "right", "amount": 20.0})
	run(a, "pane.resize", map[string]any{"direction": "left"})

	// then
	// ... the split gives the left pane 65%
	if r := a.tab().Root.Ratio; r < 0.649 || r > 0.651 {
		t.Errorf("ratio %v, want 0.65", r)
	}
}

// TestFocusPaneWraps checks that Focus Pane goes on from the tab's other
// edge when no pane is that way, unless its wrap is false.
func TestFocusPaneWraps(t *testing.T) {
	// given
	// ... a tab of two panes side by side, the right one focused
	a, _ := newTestApp(t)
	left := a.tab().Focus
	a.split(false)
	right := a.tab().Focus

	// when
	// ... the focus moves right without wrapping, then right
	run(a, "pane.focus", map[string]any{"direction": "right", "wrap": false})
	stayed := a.tab().Focus
	run(a, "pane.focus", map[string]any{"direction": "right"})

	// then
	// ... it stays on the right pane, then comes round to the left one
	if stayed != right || a.tab().Focus != left {
		t.Errorf("focus %d then %d; want %d then %d", stayed.ID, a.tab().Focus.ID, right.ID, left.ID)
	}
}

// TestNavigate checks that Navigate Back goes to the panes focused
// before, across tabs, and Navigate Forward to those it left.
func TestNavigate(t *testing.T) {
	// given
	// ... a pane split right, then a new tab, each drawn
	a, tt := newTestApp(t)
	first := a.tab().Focus.Block
	tt.Frame()
	run(a, "pane.split.right", nil)
	second := a.tab().Focus.Block
	tt.Frame()
	a.newTab(os.TempDir())
	tt.Frame()

	// when
	// ... it navigates back twice, drawn each time, then forward
	run(a, "client.navigate.back", nil)
	tt.Frame()
	back1 := a.tab().Focus.Block
	run(a, "client.navigate.back", nil)
	tt.Frame()
	back2 := a.tab().Focus.Block
	run(a, "client.navigate.forward", nil)
	tt.Frame()
	forward := a.tab().Focus.Block

	// then
	// ... the focus went to the right pane, the first, then the right pane again
	if back1 != second || back2 != first || forward != second {
		t.Errorf("focused %s, %s, %s; want %s, %s, %s", back1, back2, forward, second, first, second)
	}
}
