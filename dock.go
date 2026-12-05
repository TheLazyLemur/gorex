package main

import (
	"github.com/egoist/mygo"
)

// dockMenu is the Dock icon's menu, made each time the Dock shows it, as
// Rex's is: New Window, then the panes whose programs report their
// status, under their sessions in the server's order, each going to its
// pane. macOS adds the windows, by their titles, below it.
func (s *shared) dockMenu() *mygo.Menu {
	items := []*mygo.MenuItem{{Label: "New Window", Click: func(*mygo.MenuItem, *mygo.Window) { s.newWindowFromDock() }}}
	a := s.front()
	if a == nil || a.world == nil {
		return mygo.NewMenu(items)
	}
	session := ""
	for _, r := range a.activityRows(func(sessionInfo, *Pane, statusRecord) bool { return true }) {
		if r.session.ID != session {
			session = r.session.ID
			items = append(items, mygo.Separator(), &mygo.MenuItem{Label: dockLabel(r.session.Label), Disabled: true})
		}
		name, _ := r.pane.label()
		if r.rec.App != "" && r.pane.name == "" {
			name = r.rec.App
		}
		label := name
		if say := r.rec.say(); say != "" {
			label += " — " + say
		}
		items = append(items, &mygo.MenuItem{Label: dockLabel(label), Click: func(*mygo.MenuItem, *mygo.Window) {
			a.update(func() {
				a.openTab(r.session.ID, r.tab.WID, r.pane.Block)
				if w := a.shownIn(r.session.ID); w != nil && w.win != nil {
					w.win.Focus()
				} else if a.win != nil {
					a.win.Focus()
				}
			})
		}})
	}
	return mygo.NewMenu(items)
}

// dockLabel cuts a long title, so that it does not stretch the Dock menu
// across the screen, as Rex's changelog says. The length is GoRex's own.
func dockLabel(s string) string {
	const most = 60
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}

// newWindowFromDock opens a window on a new session, connecting first
// when no window is open.
func (s *shared) newWindowFromDock() {
	mygo.App.Focus()
	if a := s.front(); a != nil {
		a.update(a.newAppWindow)
		return
	}
	s.open()
}
