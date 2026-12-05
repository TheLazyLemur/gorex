package main

import (
	"slices"
	"strings"
	"testing"
)

// TestDockMenu checks that the Dock menu offers New Window, then the
// panes whose programs report their status under their session, and
// that choosing one focuses its pane.
func TestDockMenu(t *testing.T) {
	// given
	// ... two panes, the first's program working, the second's blocked on a permission, the focus on the first
	a, tt := newTestApp(t)
	first := a.tab().Focus
	a.split(false)
	second := a.tab().Focus
	for _, p := range []*Pane{first, second} {
		waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	}
	first.stream.Write([]byte(`printf '\033]7501;state=working:app=Builder\033\\'` + "\n"))
	second.stream.Write([]byte(`printf '\033]7501;state=blocked:kind=permission:app=Asker\033\\'` + "\n"))
	a.focus(first)
	waitFor(t, tt, "both reports", func() bool {
		_, w := a.world.blockStatus(first.Block)
		_, b := a.world.blockStatus(second.Block)
		return w && b
	})

	// when
	// ... the Dock shows its menu, and Asker's item is chosen
	m := a.dockMenu()
	var labels []string
	for _, it := range m.Items() {
		labels = append(labels, it.Label)
	}
	m.Items()[slices.Index(labels, "Asker — Waiting for permission")].Click(nil, nil)
	a.runPosted()

	// then
	// ... it listed New Window, then both panes under the session, and the focus is on the second pane
	want := []string{"New Window", "", a.worldSessions()[0].Label, "Builder", "Asker — Waiting for permission"}
	if !slices.Equal(labels, want) || a.tab().Focus != second {
		t.Errorf("listed %q, want %q; focus on %s, want %s", labels, want, a.tab().Focus.Block, second.Block)
	}
}

// TestWindowTitle checks that a window's title names its selected tab
// and its session, as Rex's windows' titles do.
func TestWindowTitle(t *testing.T) {
	// given
	// ... a window whose tab is named Build
	a, tt := newTestApp(t)
	a.setTabName(a.tab(), "Build")
	waitFor(t, tt, "the session's name", func() bool { ss := a.worldSessions(); return len(ss) > 0 && ss[0].Label != "" })
	label := a.worldSessions()[0].Label

	// when
	// ... its title is made
	title := a.windowTitle()

	// then
	// ... it is the tab's name, then the session's
	if title != "Build - "+label {
		t.Errorf("title %q, want %q", title, "Build - "+label)
	}
}

// TestStatusMenu checks that the menu bar icon's menu says whether the
// server runs, with the app's and the server's versions, as Rex's does.
func TestStatusMenu(t *testing.T) {
	// given
	// ... a server of version 9.8.7 that answers, and none
	s := &shared{}
	var running serverReport
	running.Version.RexVersion = "9.8.7"

	// when
	// ... the status menu is made for each
	labels := func(r serverReport) []string {
		var out []string
		for _, it := range s.statusMenu(r).Items() {
			out = append(out, it.Label)
		}
		return out
	}
	up, down := labels(running), labels(serverReport{err: errNotAsked})

	// then
	// ... it names the server's state, then the versions, then Open and Quit
	wantUp := []string{"GoRex Server running", "GoRex 0.1.0 · Server 9.8.7", "", "Open GoRex", "", "Quit GoRex"}
	wantDown := []string{"GoRex Server stopped", "GoRex 0.1.0", "", "Open GoRex", "", "Quit GoRex"}
	if !slices.Equal(up, wantUp) || !slices.Equal(down, wantDown) {
		t.Errorf("menus %q and %q, want %q and %q", up, down, wantUp, wantDown)
	}
}
