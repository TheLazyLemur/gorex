package main

import (
	"slices"

	"github.com/egoist/mygo/ui"
)

// A tab torn off, dragged out of its window, shows alone in a window of
// its own, on the same session, as Rex's (its windows open on a session,
// a session's tab or a torn-off tab). Its old window keeps its place in
// the tabs, from which Go to Window brings its window to the front and
// Restore Tab puts it back; closing its window puts it back too.
//
// shortcut: a torn-off tab's window is not kept across launches (Rex's
// workspace keeps it): its tab is back in its old window at the next
// launch; upgrade with savedWindow carrying the tab.

// tearOffAll tears tabs of the window's off, each into a window of its
// own near (x, y), the point of the window the pointer let them go at.
func (a *App) tearOffAll(wids []string, x, y float32) {
	for i, wid := range wids {
		if t := a.tabOf(wid); t != nil {
			a.tearOff(t, x+float32(30*i), y+float32(30*i))
		}
	}
}

// tabOf is the window's tab of a window of the server's, nil when it has
// none.
func (a *App) tabOf(wid string) *Tab {
	if i := slices.IndexFunc(a.tabs, func(t *Tab) bool { return t.WID == wid }); i >= 0 {
		return a.tabs[i]
	}
	return nil
}

// tearOff tears a tab off into a window of its own near (x, y). A torn-off
// tab's window, which shows it alone, tears nothing off.
func (a *App) tearOff(t *Tab, x, y float32) {
	if a.only != "" || a.torn[t.WID] != nil {
		return
	}
	w := &App{shared: a.shared, hostConn: a.hostConn, only: t.WID}
	if a.torn == nil {
		a.torn = map[string]*App{}
	}
	a.torn[t.WID] = w
	a.picked = nil
	// The window lets go of the tab's panes first: the client has one
	// stream of a block.
	a.sync()
	a.shared.openWindow(w, a.session)
	if a.win != nil && w.win != nil {
		// shortcut: the window's corner goes a little above and left of
		// the pointer; Rex's grows from the tab's place (TabTearOffWindowTransition).
		b := a.win.ContentBounds()
		w.win.SetPosition(b.X+int(x)-120, b.Y+int(y)-20)
	}
}

// goToTorn brings a torn-off tab's window to the front.
func (a *App) goToTorn(wid string) {
	if w := a.torn[wid]; w != nil && w.win != nil {
		w.win.Focus()
	}
}

// restoreTorn puts a torn-off tab back in the window, closing its own.
func (a *App) restoreTorn(wid string) {
	w := a.torn[wid]
	if w == nil {
		return
	}
	w.closeSelf() // which puts it back (closed)
}

// putBack takes back a tab whose torn-off window closed, showing it.
func (a *App) putBack(wid string) {
	delete(a.torn, wid)
	a.sync()
	if i := slices.IndexFunc(a.tabs, func(t *Tab) bool { return t.WID == wid }); i >= 0 {
		a.selectTab(i)
	}
}

// tornFrom is the window a torn-off tab's window tore off from, nil for
// another window.
func (a *App) tornFrom() *App {
	a.winMu.Lock()
	defer a.winMu.Unlock()
	for _, w := range a.windows {
		if a.only != "" && w.torn[a.only] == a {
			return w
		}
	}
	return nil
}

// tornMenu is the menu of a torn-off tab's place.
func (a *App) tornMenu(m *ui.Menu, wid string) {
	if m.Item("Go to Window").Chosen() {
		a.goToTorn(wid)
	}
	if m.Item("Restore Tab").Chosen() {
		a.laterService(func() { a.restoreTorn(wid) })
	}
}

// tornPlace is what the window shows when its selected tab is torn off.
func (a *App) tornPlace(c *ui.Context, k *colors, t *Tab) {
	ui.Column(c).Grow(1).Center().Gap(10).Children(func() {
		ui.Text(c, "This tab is in its own window.").FontSize(13).TextColor(k.textMuted)
		ui.Row(c).Gap(8).Children(func() {
			if ui.Button(c, "Go to Window").Clicked() {
				a.goToTorn(t.WID)
			}
			if ui.Button(c, "Restore Tab").Clicked() {
				a.later(c, func() { a.restoreTorn(t.WID) })
			}
		})
	})
}

// closeSelf closes the window, as when its torn-off tab is gone.
func (a *App) closeSelf() {
	if a.closeWindow != nil {
		a.closeWindow()
		return
	}
	a.closed()
}
