package main

import (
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
	a := &App{shared: &shared{world: newWorld()}}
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
	first.stream.Write([]byte(`printf '\033]7501;state=working:app=Builder\033\\'` + "\n"))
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
