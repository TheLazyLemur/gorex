package main

import (
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
)

// rowTitled is the palette's row titled title.
func rowTitled(t *testing.T, a *App, title string) paletteItem {
	t.Helper()
	items := a.paletteItems()
	i := slices.IndexFunc(items, func(it paletteItem) bool { return it.title == title })
	if i < 0 {
		t.Fatalf("no row %q in %q", title, titles(a))
	}
	return items[i]
}

// worldLabels are the labels of the sessions the app knows of.
func worldLabels(a *App) []string {
	var out []string
	for _, s := range a.worldSessions() {
		out = append(out, s.Label)
	}
	return out
}

// nameSecond labels the server's second session, once the app knows of
// it.
func nameSecond(t *testing.T, tt *ui.Tester, a *App, label string) {
	t.Helper()
	waitFor(t, tt, "a second session", func() bool { return len(a.worldSessions()) == 2 })
	if err := a.client.Call("session.set_label", map[string]any{"session_id": a.worldSessions()[1].ID, "label": label}, nil); err != nil {
		t.Fatal(err)
	}
}

// groupsOf are the groups of rows, each once, in order.
func groupsOf(items []paletteItem) []string {
	var out []string
	for _, it := range items {
		if len(out) == 0 || out[len(out)-1] != it.group {
			out = append(out, it.group)
		}
	}
	return out
}

// TestPaletteSearchesTabs checks that the command palette lists the tabs
// of every session matching what is typed first, under Tabs with their
// host and session, then the commands under Commands, and that choosing a
// tab shows it.
func TestPaletteSearchesTabs(t *testing.T) {
	// given
	// ... a session named work whose tab is named news, and the window showing a second session named play
	a, tt := newTestApp(t)
	first := a.session
	a.renameSession("work")
	a.setTabName(a.tabs[0], "news")
	news := a.tabs[0].WID
	run(a, "session.new", nil)
	nameSecond(t, tt, a, "play")
	waitFor(t, tt, "both sessions in the world", func() bool {
		tabs, _ := a.sessionTabs(first)
		return len(a.worldSessions()) == 2 && len(tabs) == 1 && tabs[0].Name == "news" && slices.Equal(worldLabels(a), []string{"work", "play"})
	})

	// when
	// ... the command palette takes "new", then the tab is chosen
	run(a, "client.palette.toggle", nil)
	a.paletteQuery = "new"
	items := a.paletteItems()
	choose(t, a, "news")

	// then
	// ... the tab came first with its host and session, the tabs before the commands, and the window shows the tab
	if items[0].title != "news" || items[0].detail != a.hostName()+" · work" || !slices.Equal(groupsOf(items), []string{"Tabs", "Commands"}) || a.session != first || a.tab().WID != news {
		t.Errorf("first row %+v, groups %q; shows %s tab %s", items[0], groupsOf(items), a.session, a.tab().WID)
	}
}

// TestPaletteSettings checks that the command palette lists first the
// commands whose titles hold what is typed, shows a choice setting's
// value and opens its values, sets the one chosen, and names a toggle by
// what choosing it does.
func TestPaletteSettings(t *testing.T) {
	// given
	// ... an app with Animation Style at Rex's default and the New Quick Switcher off
	a, _ := newTestApp(t)
	t.Cleanup(func() { prefs.AnimationStyle, prefs.NewQuickSwitcher = "", false })

	// when
	// ... the palette takes "animation", Animation Style's row is chosen, then Off; then the New Quick Switcher's row is chosen and the palette searched again
	run(a, "client.palette.toggle", nil)
	a.paletteQuery = "animation"
	style := a.paletteItems()[0]
	choose(t, a, "Change Animation Style")
	values := titles(a)
	opened := a.paletteOpen && a.paletteFor == paletteValues
	choose(t, a, "Off")
	run(a, "client.palette.toggle", nil)
	a.paletteQuery = "quick switcher"
	choose(t, a, "Enable New Quick Switcher")
	run(a, "client.palette.toggle", nil)
	a.paletteQuery = "quick switcher"
	again := rowTitled(t, a, "Disable New Quick Switcher")

	// then
	// ... Animation Style came first, showing Snappy and ›, the values listed Rex's three, Off is set, and the switcher is on
	if style.title != "Change Animation Style" || style.detail != "Snappy" || !style.more || !opened || !slices.Equal(values, []string{"Snappy", "Natural", "Off"}) || prefs.AnimationStyle != "off" || !prefs.NewQuickSwitcher || again.more {
		t.Errorf("row %+v, values %q (opened %v), style %q, switcher %v", style, values, opened, prefs.AnimationStyle, prefs.NewQuickSwitcher)
	}
}

// TestChangeKeybinding checks that ⌘↩ in the command palette records a
// shortcut for the selected action, the footer offering it.
func TestChangeKeybinding(t *testing.T) {
	// given
	// ... the command palette open, finding New Tab
	registerFonts()
	a := &App{shared: &shared{world: newWorld()}, hostConn: &hostConn{}}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	a.togglePalette(paletteActions)
	a.paletteQuery = "new tab"
	tt.Frame()
	footer := slices.Contains(tt.Texts(), "Change Keybinding")

	// when
	// ... ⌘↩ is pressed
	tt.Key(ui.Cmd, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the footer offered it, and the palette closed recording New Tab's shortcut
	if !footer || a.paletteOpen || a.recording == nil || *a.recording != (recording{"client.tab.new", "New Tab"}) {
		t.Errorf("footer %v, open %v, recording %+v; texts %q", footer, a.paletteOpen, a.recording, tt.Texts())
	}
}

// TestQuickSwitcher checks that with the New Quick Switcher on, Go to
// Anything, Go to Session and View Activity open one list at their
// views, grouped by host and session, with each row's state and age, and
// that choosing a block focuses it.
func TestQuickSwitcher(t *testing.T) {
	// given
	// ... the switcher on, a session named work with two panes, the first's program working, and a second session named play
	prefs.NewQuickSwitcher = true
	t.Cleanup(func() { prefs.NewQuickSwitcher = false })
	a, tt := newTestApp(t)
	work := a.session
	a.renameSession("work")
	first := a.tab().Focus
	a.split(false)
	waitFor(t, tt, "the shell", func() bool { return first.term != nil && strings.Contains(first.term.Text(), testShell.prompt) })
	report(first, "state=working:app=Builder")
	run(a, "session.new", nil)
	nameSecond(t, tt, a, "play")
	waitFor(t, tt, "the report and both sessions in the world", func() bool {
		_, ok := a.world.blockStatus(first.Block)
		tabs, _ := a.sessionTabs(work)
		return ok && len(tabs) == 1 && len(tabs[0].panes()) == 2 && slices.Equal(worldLabels(a), []string{"work", "play"})
	})

	// when
	// ... Go to Anything opens, then Go to Session, then View Activity, then Builder is chosen
	run(a, "pane.go_to", nil)
	blocks := a.paletteItems()
	run(a, "session.switch", nil)
	sessions := a.paletteItems()
	run(a, "pane.view_activity", nil)
	activity := titles(a)
	choose(t, a, "Builder")

	// then
	// ... the blocks were under the host by session, Builder working, the sessions listed with work working, the activity Builder alone, and the focus is on Builder
	host := a.hostName()
	if !slices.Equal(groupsOf(blocks), []string{"work", "play"}) || len(blocks) != 3 || blocks[0].host != host || blocks[0].title != "Builder" || !strings.HasPrefix(blocks[0].state, "Working ") ||
		len(sessions) != 2 || sessions[0].title != "work" || !strings.HasPrefix(sessions[0].state, "Working ") || sessions[1].title != "play" ||
		!slices.Equal(activity, []string{"Builder"}) || a.session != work || a.tab().Focus.Block != first.Block {
		t.Errorf("blocks %+v; sessions %+v; activity %q; shows %s focus %s", blocks, sessions, activity, a.session, a.tab().Focus.Block)
	}
}

// TestSessionSwitcherLook checks Change Session…'s list as Rex's session
// switcher draws it: "Filter or create..." in its field, the sessions
// under a heading per host with the host's symbol and a button to create
// a session on it, New Session and Add Remote Host pinned below the
// sessions, and New Session named by what is typed.
func TestSessionSwitcherLook(t *testing.T) {
	// given
	// ... the app also connected to devbox, which has a session made on it
	a, tt := newTestApp(t)
	putHost(t, "devbox", remoteServer(t))
	a.connectSaved()
	waitFor(t, tt, "devbox", func() bool { return len(a.conns) == 2 && a.conns[1].client != nil })
	// a label of its own: two servers' picked labels can match
	if err := a.conns[1].client.Call("session.create", map[string]any{"label": "on-devbox"}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "both hosts' sessions", func() bool { return len(a.worldSessions()) == 2 })
	here, devbox := a.worldSessions()[0], a.worldSessions()[1]
	a.noSidebar = true // its hosts and sessions are not the list's
	find := func(s string) ui.Rect {
		r, ok := tt.Find(s)
		if !ok {
			t.Fatalf("no %q in %q", s, tt.Texts())
		}
		return r
	}

	// when
	// ... Change Session… opens, then takes "fresh", then its New Session is chosen
	run(a, "session.switch", nil)
	tt.Frame()
	hostHere, hostDevbox := find("Host "+thisMachine()), find("Host devbox")
	rowHere, rowDevbox := find(here.Label), find(devbox.Label)
	create := find("Create a session on devbox")
	newRow, addRow := find("New Session"), find("Add Remote Host")
	listed := a.paletteItems()
	tt.Type("fresh")
	tt.Frame()
	typed := rowTitled(t, a, "New Session")
	choose(t, a, "New Session")
	waitFor(t, tt, "the session named fresh", func() bool { return slices.Contains(worldLabels(a), "fresh") })

	// then
	// ... the field asks to filter or create, each host heads its session, devbox's with its create button
	if p := a.palettePlaceholder(); p != "Filter or create..." {
		t.Errorf("placeholder %q", p)
	}
	if !(hostHere.Y < rowHere.Y && rowHere.Y < hostDevbox.Y && hostDevbox.Y < rowDevbox.Y) || create.X < hostDevbox.X+hostDevbox.W/2 || create.Y > hostDevbox.Y+hostDevbox.H {
		t.Errorf("host %v, its session %v, devbox %v, its session %v, create %v", hostHere, rowHere, hostDevbox, rowDevbox, create)
	}
	// ... New Session and Add Remote Host below the sessions, outside the host groups
	if newRow.Y <= rowDevbox.Y || addRow.Y <= newRow.Y || listed[len(listed)-1].host != "" || !listed[len(listed)-1].pinned {
		t.Errorf("new %v, add %v, last session %v; last row %+v", newRow, addRow, rowDevbox, listed[len(listed)-1])
	}
	// ... typed, New Session names the session to make, and makes it
	if typed.detail != "fresh" {
		t.Errorf("New Session's row %+v", typed)
	}
}

// TestPaletteTabRows checks that a tab's row in the command palette shows
// the tab's icon, as the sidebar's, and its working dots at its end, as
// Rex's rows show a tab's block icons and working dots (TabIcons).
func TestPaletteTabRows(t *testing.T) {
	// given
	// ... a tab named news whose program is working, the sidebar hidden
	a, tt := newTestApp(t)
	a.setTabName(a.tabs[0], "news")
	p := a.tabs[0].Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	report(p, "state=working")
	waitFor(t, tt, "the working program", func() bool { r, ok := a.world.tabStatus(a.tabs[0]); return ok && r.State == "working" })
	a.noSidebar = true

	// when
	// ... the command palette takes "news"
	run(a, "client.palette.toggle", nil)
	tt.Frame()
	tt.Type("news")
	tt.Frame()
	row, rowOK := tt.Find("news")
	dots, dotsOK := tt.Find("Working")
	img := tt.Image()
	icon := img.RGBAAt(int(row.X-20), int(row.Y+row.H/2))
	bg := img.RGBAAt(int(row.X-34), int(row.Y+row.H/2))

	// then
	// ... the tab's icon before its name, unlike the row's ground, and its dots on its line
	if !rowOK || !dotsOK || icon == bg || dots.Y > row.Y+row.H || dots.Y+dots.H < row.Y || dots.X < row.X+row.W {
		t.Errorf("news %v, dots %v (%v %v); icon %v against %v", row, dots, rowOK, dotsOK, icon, bg)
	}
}

// TestPaletteEmptyAndClear checks the palette's words when nothing
// matches, as Rex's: Go to Anything's "No Matching Panes" under its
// "Search sessions, tabs, and panes", the command palette's "No Results",
// and the field's clear button, which empties the query.
func TestPaletteEmptyAndClear(t *testing.T) {
	// given
	// ... the app, the sidebar hidden
	a, tt := newTestApp(t)
	a.noSidebar = true

	// when
	// ... Go to Anything takes what matches nothing, then the command palette does, then its clear button is clicked
	run(a, "pane.go_to", nil)
	tt.Frame()
	_, clearEmpty := tt.Find("Clear")
	goTo := a.palettePlaceholder()
	tt.Type("zzzz")
	tt.Frame()
	_, noPanes := tt.Find("No Matching Panes")
	run(a, "client.palette.toggle", nil)
	tt.Frame()
	tt.Type("zzzz")
	tt.Frame()
	_, noResults := tt.Find("No Results")
	tt.Click("Clear")
	tt.Frame()

	// then
	// ... each said so, the clear button only with a query, which it emptied
	if goTo != "Search sessions, tabs, and panes" || !noPanes || !noResults || clearEmpty || a.paletteQuery != "" {
		t.Errorf("placeholder %q, no panes %v, no results %v, clear button while empty %v, query %q", goTo, noPanes, noResults, clearEmpty, a.paletteQuery)
	}
}

// TestPaletteGeometry checks the command palette's and the quick
// switcher's panels at Rex's measures: the palette 330 wide (Rex's
// binary, 0x1001149d0) and the switcher 520 (the user's shot), both
// centred, 76 under the window's top, the palette's list capped so that
// the panel is at most 500 tall (listHeightLimit, 0x100112230), its field
// 5 in and 30 tall with its text 35 from the panel's edge, and its rows
// 28 tall from 45 below the panel's top.
func TestPaletteGeometry(t *testing.T) {
	// given
	// ... the app in its 1000 × 620 window, the New Quick Switcher on
	prefs.NewQuickSwitcher = true
	t.Cleanup(func() { prefs.NewQuickSwitcher = false })
	a, tt := newTestApp(t)
	a.noSidebar = true
	near := func(got, want float32) bool { return math.Abs(float64(got-want)) <= 1 }

	// when
	// ... the command palette opens, then the switcher at its sessions
	run(a, "client.palette.toggle", nil)
	tt.Frame()
	palette, _ := tt.Find("Palette")
	items := a.paletteItems()
	first, _ := tt.Find(items[0].title)
	second, _ := tt.Find(items[1].title)
	caret, _ := tt.TextCaret()
	run(a, "client.palette.toggle", nil)
	run(a, "session.switch", nil)
	tt.Frame()
	switcher, _ := tt.Find("Palette")
	placeholder := a.palettePlaceholder()

	// then
	// ... the palette 330 × 500, centred, 76 under the top
	if palette != (ui.Rect{X: 335, Y: 76, W: 330, H: 500}) {
		t.Errorf("palette %v", palette)
	}
	// ... its list 45 under its top, its rows 28 apart, the field's text 35 in and its middle 20 down
	if !near(first.Y+first.H/2, 76+45+14) || !near(second.Y-first.Y, 28) || !near(caret.X, 335+35) || !near(caret.Y+caret.H/2, 76+20) {
		t.Errorf("rows %v %v, caret %v", first, second, caret)
	}
	// ... the switcher 520 wide, centred, 76 under the top, asking to filter or create
	if switcher.X != 240 || switcher.Y != 76 || switcher.W != 520 || placeholder != "Filter or create..." {
		t.Errorf("switcher %v, placeholder %q", switcher, placeholder)
	}
}

// charcoalDark draws the app dark in Use Theme with a custom theme of
// Charcoal Atelier's colours, the theme of the user's shots 04-*.
func charcoalDark(t *testing.T) {
	t.Helper()
	keepPrefs(t)
	t.Cleanup(applyThemes)
	th := theme{ID: "charcoal", Name: "Charcoal", Background: "#161616", Foreground: "#d6d2cc", Cursor: "#e05d3a", ANSI: [16]string{
		"#222222", "#d96a4d", "#9aab84", "#cfae7a", "#8aa0b4", "#b193a8", "#8fafa8", "#b5b1ab",
		"#5f5c58", "#e8886e", "#b3c39d", "#e0c493", "#a4b9cc", "#c8adc0", "#a8c7c0", "#efece7"}}
	prefs.CustomThemes, prefs.DarkThemeID, prefs.InterfaceStyle = []theme{th}, th.ID, "useTheme"
}

// rgbAt is the colour of the image's pixel at x, y.
func rgbAt(tt *ui.Tester, x, y float32) [3]uint8 {
	c := tt.Image().RGBAAt(int(x), int(y))
	return [3]uint8{c.R, c.G, c.B}
}

// brightest is the brightest pixel of the image in r.
func brightest(tt *ui.Tester, r ui.Rect) [3]uint8 {
	img := tt.Image()
	var best [3]uint8
	for y := int(r.Y); y < int(r.Y+r.H); y++ {
		for x := int(r.X); x < int(r.X+r.W); x++ {
			c := img.RGBAAt(x, y)
			if int(c.R)+int(c.G)+int(c.B) > int(best[0])+int(best[1])+int(best[2]) {
				best = [3]uint8{c.R, c.G, c.B}
			}
		}
	}
	return best
}

// rgbOf is a colour's red, green and blue.
func rgbOf(c ui.Color) [3]uint8 { return [3]uint8{c.R, c.G, c.B} }

// TestPaletteRowsLook checks the command palette's rows with nothing
// typed as Rex's (the user's shot 04-rex-palette.png): its commands flat,
// with no group headings and no glyph, their titles 15 in from the
// panel's edge; the selected row filled with the theme's solid accent
// darkened as Rex's (#a74a2e for Charcoal Atelier's #d65f3c) and its
// title white; key hints as plain glyphs, not chips; and a › on a row
// that opens a page.
func TestPaletteRowsLook(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Rex's default keys, whose hints it checks, are macOS's")
	}
	// given
	// ... the app dark in Charcoal Atelier's colours, the sidebar hidden
	charcoalDark(t)
	a, tt := newTestApp(t)
	tt.SetDark(true)
	a.noSidebar = true

	// when
	// ... the command palette opens with nothing typed
	run(a, "client.palette.toggle", nil)
	tt.Frame()
	tt.Frame()
	items := a.paletteItems()
	panel, _ := tt.Find("Palette")
	first, _ := tt.Find(items[0].title)
	hint, hintOK := tt.Find(items[1].keys)
	_, chevron := tt.Find("Opens a page")
	page, plain := rowTitled(t, a, "Change Session…"), rowTitled(t, a, "New Session")

	// then
	// ... no headings, the first row's title 15 in at the list's top, white on the darkened solid accent
	want := rgbOf(solidAccent(semanticOf(themeOf(true))).Mix(ui.RGB(0, 0, 0), 0.22))
	if !slices.Equal(groupsOf(items), []string{""}) || math.Abs(float64(first.X-(panel.X+15))) > 1.5 ||
		!near(rgbAt(tt, panel.X+8, first.Y+first.H/2), want) || brightest(tt, first) != [3]uint8{255, 255, 255} {
		t.Errorf("groups %q; panel %v, first %v; selected %x, want %x; title %x", groupsOf(items), panel, first, rgbAt(tt, panel.X+8, first.Y+first.H/2), want, brightest(tt, first))
	}
	// ... the next row's key hint bare on the panel, and a › on rows that open a page only
	if items[1].keys == "" || !hintOK || !near(rgbAt(tt, hint.X-3, hint.Y+hint.H/2), rgbAt(tt, panel.X+8, hint.Y+hint.H/2)) || !chevron || !page.more || plain.more {
		t.Errorf("hint %q at %v (%v): %x beside it; › shown %v, Change Session… %v, New Session %v", items[1].keys, hint, hintOK, rgbAt(tt, hint.X-3, hint.Y+hint.H/2), chevron, page.more, plain.more)
	}
}

// TestPaletteFooterLook checks the command palette's footer as Rex's
// (the user's shot): "Change Keybinding" and "Action" at 11 points in
// the theme's secondary text, each key in an outlined box 18 tall, not a
// filled chip, the last box 15 in from the panel's right edge.
// (⌘↩'s text is also a row's key further down the list.)
func TestPaletteFooterLook(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Rex's look was measured in macOS's system font; elsewhere the app's text is another font's size")
	}
	// given
	// ... the app dark in Charcoal Atelier's colours, the sidebar hidden
	charcoalDark(t)
	a, tt := newTestApp(t)
	tt.SetDark(true)
	a.noSidebar = true

	// when
	// ... the command palette opens
	run(a, "client.palette.toggle", nil)
	tt.Frame()
	tt.Frame()
	panel, _ := tt.Find("Palette")
	label, _ := tt.Find("Change Keybinding")
	enter, _ := tt.Find("↩")
	fill := rgbAt(tt, panel.X+8, panel.Y+panel.H-17)

	// then
	// ... the label 11 points in the secondary text, the boxes 18 tall and outlined, the last 15 in from the right
	if math.Abs(float64(label.H-13)) > 1.5 || !near(brightest(tt, label), rgbOf(colorsFor(true).textMuted)) {
		t.Errorf("label %v, its colour %x", label, brightest(tt, label))
	}
	if enter.H != 18 || math.Abs(float64(panel.X+panel.W-15-(enter.X+enter.W))) > 1 ||
		!near(rgbAt(tt, enter.X+2, enter.Y+enter.H/2), fill) || near(rgbAt(tt, enter.X+0.5, enter.Y+enter.H/2), fill) {
		t.Errorf("box %v in panel %v; inside %x, edge %x, panel %x", enter, panel, rgbAt(tt, enter.X+2, enter.Y+enter.H/2), rgbAt(tt, enter.X+0.5, enter.Y+enter.H/2), fill)
	}
}

// TestSwitcherSessionsLook checks the quick switcher's sessions as Rex's
// (the user's shot 04-rex-switcher.png): Sessions | Blocks | Activity as
// capsules 22 tall under the field, the chosen one filled; the host's
// heading with its new-session button; session rows without a glyph,
// their titles 15 in; a working session's dots and a blocked one's
// "Blocked" pill right-aligned before the ✓ column; the current
// session's row selected, with its ✓; and no footer.
func TestSwitcherSessionsLook(t *testing.T) {
	// given
	// ... the switcher on, dark; a session named work whose program works, and the current session play, whose program is blocked
	charcoalDark(t)
	prefs.NewQuickSwitcher = true
	a, tt := newTestApp(t)
	tt.SetDark(true)
	a.noSidebar = true
	a.renameSession("work")
	first := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return first.term != nil && strings.Contains(first.term.Text(), testShell.prompt) })
	report(first, "state=working")
	run(a, "session.new", nil)
	nameSecond(t, tt, a, "play")
	second := a.tab().Focus
	waitFor(t, tt, "the second shell", func() bool { return second.term != nil && strings.Contains(second.term.Text(), testShell.prompt) })
	report(second, "state=blocked")
	waitFor(t, tt, "both reports", func() bool {
		_, ok := a.world.blockStatus(first.Block)
		_, ok2 := a.world.blockStatus(second.Block)
		return ok && ok2 && slices.Equal(worldLabels(a), []string{"work", "play"})
	})

	// when
	// ... the switcher opens at its sessions
	run(a, "session.switch", nil)
	tt.Frame()
	tt.Frame()
	panel, _ := tt.Find("Palette")
	sessions, _ := tt.Find("Sessions")
	blocks, _ := tt.Find("Blocks")
	_, create := tt.Find("Create a session on " + thisMachine())
	work, _ := tt.Find("work")
	play, _ := tt.Find("play")
	dots, _ := tt.Find("Working")
	pill, _ := tt.Find("Blocked")
	check, _ := tt.Find("Current session")
	_, footer := tt.Find("Action")
	items := a.paletteItems()

	// then
	// ... the capsules 22 tall under the field, Sessions filled and Blocks not, the host's create button
	if sessions.H != 22 || math.Abs(float64(sessions.X-(panel.X+5))) > 1 || math.Abs(float64(sessions.Y-(panel.Y+41))) > 1 ||
		near(rgbAt(tt, sessions.X+4, sessions.Y+sessions.H/2), rgbAt(tt, panel.X+3, sessions.Y+sessions.H/2)) ||
		!near(rgbAt(tt, blocks.X+4, blocks.Y+blocks.H/2), rgbAt(tt, panel.X+3, blocks.Y+blocks.H/2)) || !create {
		t.Errorf("capsules %v %v in %v; create button %v", sessions, blocks, panel, create)
	}
	// ... the titles 15 in, work's dots and play's pill right-aligned on their lines before the ✓ on play's
	right := panel.X + panel.W - 45
	if math.Abs(float64(work.X-(panel.X+15))) > 1.5 || math.Abs(float64(play.X-(panel.X+15))) > 1.5 ||
		math.Abs(float64(dots.X+dots.W-right)) > 1.5 || math.Abs(float64(pill.X+pill.W-right)) > 1.5 || pill.H != 16 ||
		dots.Y < work.Y || dots.Y > work.Y+work.H || pill.Y < play.Y-4 || pill.Y > play.Y+play.H || check.Y < play.Y-4 || check.Y > play.Y+play.H || check.X < right {
		t.Errorf("work %v dots %v; play %v pill %v check %v; right %v", work, dots, play, pill, check, right)
	}
	// ... play's row selected, and no footer
	if a.paletteSel != slices.IndexFunc(items, func(it paletteItem) bool { return it.title == "play" }) || footer {
		t.Errorf("selected %d of %q; footer %v", a.paletteSel, titles(a), footer)
	}
}
