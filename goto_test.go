package main

import (
	"strings"
	"testing"
)

// titles are the palette's rows' titles, in order.
func titles(a *App) []string {
	var out []string
	for _, it := range a.paletteItems() {
		out = append(out, it.title)
	}
	return out
}

// choose runs the palette's row titled title.
func choose(t *testing.T, a *App, title string) {
	t.Helper()
	for _, it := range a.paletteItems() {
		if it.title == title {
			a.paletteOpen = false
			it.run()
			return
		}
	}
	t.Fatalf("no row %q in %q", title, titles(a))
}

// TestGoToAnything checks that Go to Anything lists every session with
// its tabs, and a tab's panes when it has several, and that choosing a
// pane of another session shows that session's tab with the pane
// focused.
func TestGoToAnything(t *testing.T) {
	// given
	// ... a session with a tab named logs split in two, its panes named jade and quartz, and the window showing a second session
	a, tt := newTestApp(t)
	first := a.session
	a.setTabName(a.tabs[0], "logs")
	logs := a.tabs[0].WID
	a.renamePane("jade")
	a.split(false)
	a.renamePane("quartz")
	quartz := a.tab().Focus.Block
	a.focus(a.tab().panes()[0])
	actionNamed("session.new").run(a, nil)
	waitFor(t, tt, "both sessions in the world", func() bool {
		tabs, _ := a.sessionTabs(first)
		return len(a.worldSessions()) == 2 && len(tabs) == 1 && len(tabs[0].panes()) == 2 && tabs[0].Name == "logs"
	})

	// when
	// ... Go to Anything opens, then takes "quartz", then quartz is chosen
	run(a, "pane.go_to", nil)
	all := strings.Join(titles(a), ",")
	a.paletteQuery = "quartz"
	found := strings.Join(titles(a), ",")
	choose(t, a, "quartz")

	// then
	// ... it listed both sessions, the tab and its two panes, found the pane alone, and the window shows the pane focused in its tab
	labels := labels(a)
	want := labels[0] + ",logs,jade,quartz," + labels[1] + ","
	if !strings.HasPrefix(all, want) || found != "quartz" || a.session != first || a.tab().WID != logs || a.tab().Focus.Block != quartz {
		t.Errorf("listed %q, want it to start %q; found %q; shows %s tab %s focus %s", all, want, found, a.session, a.tab().WID, a.tab().Focus.Block)
	}
}

// TestViewActivity checks that View Activity… lists the panes whose
// programs report their status, blocked before working, and that
// choosing one focuses its pane.
func TestViewActivity(t *testing.T) {
	// given
	// ... two panes, the first's program working, the second's blocked, the focus on the first
	a, tt := newTestApp(t)
	first := a.tab().Focus
	a.split(false)
	second := a.tab().Focus
	for _, p := range []*Pane{first, second} {
		waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	}
	first.stream.Write([]byte(`printf '\033]7501;state=working:app=Builder\033\\'` + "\n"))
	second.stream.Write([]byte(`printf '\033]7501;state=blocked:app=Asker\033\\'` + "\n"))
	a.focus(first)
	waitFor(t, tt, "both reports", func() bool {
		_, w := a.world.blockStatus(first.Block)
		_, b := a.world.blockStatus(second.Block)
		return w && b
	})

	// when
	// ... View Activity… opens, then Asker is chosen
	run(a, "pane.view_activity", nil)
	listed := strings.Join(titles(a), ",")
	choose(t, a, "Asker")

	// then
	// ... it listed the blocked one first, and the focus is on the second pane
	if listed != "Asker,Builder" || a.tab().Focus != second {
		t.Errorf("listed %q, focus on %s, want %s", listed, a.tab().Focus.Block, second.Block)
	}
}
