package main

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"gorex/internal/rex"

	"github.com/egoist/mygo/ui"
)

// TestSidebarKeys checks that the sidebar is a keyboard list as Rex's
// (its SidebarListView is a ListView with a ListKeymap): Focus Tab
// Filter gives it the keyboard with the shown tab highlighted, End and
// ↑ move the highlight, and Return opens the tab highlighted.
func TestSidebarKeys(t *testing.T) {
	// given
	// ... a session with tabs logs, build and test, the window showing logs, the tab filter focused
	a, tt := newTestApp(t)
	a.setTabName(a.tabs[0], "logs")
	a.setTabName(a.newTab(testShell.dir), "build")
	a.setTabName(a.newTab(testShell.dir), "test")
	a.selectTab(0)
	waitFor(t, tt, "the three tabs in the sidebar", func() bool { return shows(tt, "logs") && shows(tt, "build") && shows(tt, "test") })
	actionNamed("client.sidebar.filter.focus").run(a, nil)
	tt.Frame()
	tt.Frame()

	// when
	// ... End, ↑ and Return are pressed
	for _, key := range []ui.Key{ui.KeyEnd, ui.KeyUp, ui.KeyEnter} {
		tt.Key(0, key)
		tt.Frame()
	}

	// then
	// ... the window shows build
	if a.active != 1 {
		t.Errorf("the window shows tab %d, want 1 (build)", a.active)
	}
}

// TestSidebarExtends checks that ⇧↓ in the sidebar extends the selection
// of tabs from the highlighted one, as Rex's ListMotion.extendDown does,
// picking them to drag together as ⇧-click does, and that a plain arrow
// leaves only the highlight.
func TestSidebarExtends(t *testing.T) {
	// given
	// ... a session with tabs logs, build and test, the window showing logs, the tab filter focused
	a, tt := newTestApp(t)
	a.setTabName(a.tabs[0], "logs")
	a.setTabName(a.newTab(testShell.dir), "build")
	a.setTabName(a.newTab(testShell.dir), "test")
	a.selectTab(0)
	waitFor(t, tt, "the three tabs in the sidebar", func() bool { return shows(tt, "test") })
	actionNamed("client.sidebar.filter.focus").run(a, nil)
	tt.Frame()
	tt.Frame()

	// when
	// ... ⇧↓ is pressed twice, then ⇧↑ once, then ↓
	for _, mods := range []ui.Modifiers{ui.Shift, ui.Shift} {
		tt.Key(mods, ui.KeyDown)
		tt.Frame()
	}
	tt.Key(ui.Shift, ui.KeyUp)
	tt.Frame()
	extended := slices.Sorted(maps.Keys(a.picked))
	tt.Key(0, ui.KeyDown)
	tt.Frame()

	// then
	// ... the selection held logs and build, and the plain arrow let it go
	want := []string{a.tabs[0].WID, a.tabs[1].WID}
	slices.Sort(want)
	if !slices.Equal(extended, want) || len(a.picked) != 0 {
		t.Errorf("picked %v after ⇧↓⇧↓⇧↑, want %v; %v after ↓", extended, want, a.picked)
	}
}

// TestPaletteListKeys checks that the palette's search field takes the
// keys Rex's lists share (its ListKey pageUp, pageDown, home, end): End
// highlights the last row, Page Up a page before it, Home the first.
func TestPaletteListKeys(t *testing.T) {
	// given
	// ... Go to Anything open on a tab of 20 panes
	registerFonts()
	a := &App{shared: &shared{world: newWorld()}, hostConn: &hostConn{}, session: "s"}
	a.world.sessions = []sessionInfo{{ID: "s", Label: "work"}}
	tab := &Tab{ID: 1}
	leaf := func(i int) *Node {
		p := &Pane{ID: i, Tab: tab, Creator: rex.TerminalCreator, info: rex.BlockInfo{Shell: fmt.Sprintf("shell%02d", i)}}
		p.Node = &Node{Pane: p}
		return p.Node
	}
	tab.Root = leaf(0)
	for i := 1; i < 20; i++ {
		tab.Root = &Node{A: tab.Root, B: leaf(i), Ratio: 0.5}
	}
	a.tabs = []*Tab{tab}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	a.togglePalette(paletteGoTo)
	tt.Frame()
	last := len(a.paletteItems()) - 1

	// when
	// ... End, Page Up and Home are pressed
	var got []int
	for _, key := range []ui.Key{ui.KeyEnd, ui.KeyPageUp, ui.KeyHome} {
		tt.Key(0, key)
		tt.Frame()
		got = append(got, a.paletteSel)
	}

	// then
	// ... the highlight went to the last row, a page of 16 rows back, then the first
	if want := []int{last, last - 16, 0}; !slices.Equal(got, want) {
		t.Errorf("highlight at %v, want %v", got, want)
	}
}

// TestPaletteChoosesByNumber checks that Go to Tab's keys choose the
// palette's row of that number while it is open, as Rex's
// ListMotion.choose(ordinal) does, instead of showing a tab.
func TestPaletteChoosesByNumber(t *testing.T) {
	// given
	// ... the palette asking to pick from red, green and blue
	a, tt := newConfiguredApp(t, func(string) string { return promptConfig })
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })
	got := askFromCLI(t, "pick", map[string]any{"title": "Colour", "items": []string{"red", "green", "blue"}})
	waitFor(t, tt, "the question", func() bool { return a.paletteOpen && a.paletteFor == palettePrompt })

	// when
	// ... Go to Tab 2 runs, as ⌘2 runs it
	actionNamed("client.tab.goto").run(a, map[string]any{"index": 2})

	// then
	// ... the palette closed and answered green
	if r := <-got; a.paletteOpen || r != "green" {
		t.Errorf("open %v, answered %q", a.paletteOpen, r)
	}
}
