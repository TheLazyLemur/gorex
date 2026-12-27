package main

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/egoist/mygo/ui"
)

// savedWindow is one of the app's windows as the next launch opens it
// again, as Rex's app keeps its open windows: the key mygo keeps its
// place, size and full screen under (WindowOptions.StateKey), its
// session, and its sidebar's width, fold and collapsed sessions.
type savedWindow struct {
	Key           string   `json:"key"`
	Session       string   `json:"session,omitempty"`
	SidebarWidth  float32  `json:"sidebarWidth,omitempty"`
	SidebarHidden bool     `json:"sidebarCollapsed,omitempty"`
	Collapsed     []string `json:"collapsedSessions,omitempty"`
}

// The sidebar's width the edge's drag keeps it within.
// shortcut: Rex's limits are unpublished and its app cannot be driven
// here; these are GoRex's.
const minSidebarW, maxSidebarW = 180, 420

// sidebarWidth is the window's sidebar's width: the one dragged to, else
// the default.
func (a *App) sidebarWidth() float32 {
	if a.width == 0 {
		return sidebarW
	}
	return a.width
}

// sidebarEdge draws the edge between the sidebar and the panes, whose
// drag sets the sidebar's width; a double click gives the default back.
func (a *App) sidebarEdge(c *ui.Context, right bool) {
	e := ui.Box(c.Key("sidebar edge")).Width(a.paneGap()).Shrink(0).Role(ui.RoleSplitter).Label("Sidebar Edge").Cursor(ui.CursorResizeColumn)
	if dx, _, ok := e.Dragged(); ok {
		if right {
			dx = -dx
		}
		a.width = min(max(a.sidebarWidth()+dx, minSidebarW), maxSidebarW)
	}
	if e.DoubleClicked() {
		a.width = 0
	}
}

// saved is the window as keepWorkspace keeps it.
func (a *App) saved() savedWindow {
	w := savedWindow{Key: a.stateKey, Session: a.session, SidebarWidth: a.width, SidebarHidden: a.noSidebar}
	for id, on := range a.collapsed {
		if on {
			w.Collapsed = append(w.Collapsed, id)
		}
	}
	slices.Sort(w.Collapsed)
	return w
}

// keepWorkspace writes the app's windows, but the quick terminal's, to
// settings.json when one changed, for restoreWindows. Not while the app
// quits: its windows close one by one, and are to come back. Once the last
// has closed it stays kept, for the next to open as it was.
func (s *shared) keepWorkspace() {
	if s.appQuitting {
		return
	}
	var ws []savedWindow
	s.winMu.Lock()
	for _, w := range s.windows {
		if !w.quick && w.only == "" {
			ws = append(ws, w.saved())
		}
	}
	s.winMu.Unlock()
	if len(ws) > 0 && !reflect.DeepEqual(ws, prefs.Windows) {
		prefs.Windows = ws
		saveSettings()
	}
}

// restoreWindows opens the windows open when the app last quit, or the
// last one closed since, each on its session while the server has it and
// no other window shows it, with its sidebar as it was; one window when
// none was. It returns the first.
// shortcut: a window minimised, its space, and which window had the focus
// are not kept, as Rex's are; mygo keeps no minimised state.
func (s *shared) restoreWindows() *App {
	saved := prefs.Windows
	if len(saved) == 0 {
		saved = []savedWindow{{}}
	}
	var first *App
	for _, w := range saved {
		a := &App{shared: s, hostConn: s.local(), stateKey: w.Key}
		a.noSidebar, a.width = w.SidebarHidden, w.SidebarWidth
		for _, id := range w.Collapsed {
			a.setCollapsed(id, true)
		}
		s.openWindow(a, a.freeSession([]string{w.Session}))
		if first == nil {
			first = a
		}
	}
	return first
}

// freeKey is the first of "main", "window-2", "window-3"… that no open
// window keeps its place under. Called with winMu held.
func (s *shared) freeKey() string {
	for n := 1; ; n++ {
		key := "main"
		if n > 1 {
			key = fmt.Sprintf("window-%d", n)
		}
		if !slices.ContainsFunc(s.windows, func(w *App) bool { return w.stateKey == key }) {
			return key
		}
	}
}
