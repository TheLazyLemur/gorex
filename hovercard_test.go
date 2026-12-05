package main

import (
	"slices"
	"strings"
	"testing"
)

// TestHoverCard checks that resting the pointer on a tab in the sidebar
// shows a card of its panes, each with its name, its program and
// directory and what its program reports, and that clicking a pane in
// the card shows the tab with that pane focused.
func TestHoverCard(t *testing.T) {
	// given
	// ... a tab named logs split in two, its panes named jade and quartz, jade's program working 40% on Installing, and the first tab selected
	a, tt := newTestApp(t)
	logs := a.newTab(testShell.dir)
	a.setTabName(logs, "logs")
	a.renamePane("jade")
	jade := logs.Focus
	a.split(false)
	a.renamePane("quartz")
	quartz := logs.Focus
	waitFor(t, tt, "jade's shell", func() bool { return jade.term != nil && strings.Contains(jade.term.Text(), testShell.prompt) })
	jade.stream.Write([]byte(`printf '\033]7501;state=working:progress=40:msg=SW5zdGFsbGluZw==\033\\'` + "\n"))
	a.selectTab(0)
	waitFor(t, tt, "the logs row, both panes' directories and jade's report", func() bool {
		_, row := tt.Find("logs ")
		r, _ := a.world.blockStatus(jade.Block)
		return row && jade.info.Dir != "" && quartz.info.Dir != "" && r.State == "working"
	})

	// when
	// ... the pointer rests on the logs row, then jade is clicked in the card
	row, _ := tt.Find("logs ")
	tt.Move(row.X+row.W/2, row.Y+row.H/2)
	waitFor(t, tt, "the card", func() bool { return shows(tt, "quartz") && shows(tt, "Installing") })
	texts := tt.Texts()
	if err := tt.Click("Go to jade"); err != nil {
		t.Fatalf("%v; texts %q", err, texts)
	}
	tt.Frame()
	tt.Frame()

	// then
	// ... the card named both panes with their program and directory, and jade's state, progress and message, and the click showed logs with jade focused
	want := []string{"jade", "quartz", "Working", "40%", "Installing",
		paneProgram(jade).Name + " · " + shortDir(jade.info.Dir), paneProgram(quartz).Name + " · " + shortDir(quartz.info.Dir)}
	missing := slices.DeleteFunc(want, func(s string) bool {
		return slices.ContainsFunc(texts, func(x string) bool { return strings.Contains(x, s) })
	})
	if len(missing) > 0 || a.tab() != logs || logs.Focus != jade {
		t.Errorf("card missed %q in %q; selected %v, focus on jade %v", missing, texts, a.tab() == logs, logs.Focus == jade)
	}
}
