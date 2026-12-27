package main

import (
	"log"
	"runtime"
	"slices"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// globalActions are the actions whose shortcuts work from any app, as
// Rex's Global Shortcuts: Change Shortcut… records theirs system wide,
// kept in settings.json, not in the keymap.
var globalActions = []string{"client.visibility.toggle", "client.quick_terminal.toggle"}

// setGlobalShortcut makes key an action's system-wide shortcut, or with
// key "" leaves it none.
func (a *App) setGlobalShortcut(name, key string) {
	if prefs.GlobalShortcuts == nil {
		prefs.GlobalShortcuts = map[string]string{}
	}
	if key == "" {
		delete(prefs.GlobalShortcuts, name)
	} else {
		prefs.GlobalShortcuts[name] = key
	}
	saveSettings()
	a.registerGlobals()
}

// registerGlobals registers the global shortcuts with the system, those
// registered before let go; once the app runs, not in tests.
func (s *shared) registerGlobals() {
	if !mygo.App.IsReady() {
		return
	}
	mygo.GlobalShortcut.UnregisterAll()
	for name, key := range prefs.GlobalShortcuts {
		act := actionNamed(name)
		if act == nil {
			continue
		}
		if err := mygo.GlobalShortcut.Register(accelerator(key), func() { s.runGlobal(act) }); err != nil {
			log.Printf("global shortcut %s for %s: %v", key, name, err)
		}
	}
}

// runGlobal runs an action a global shortcut pressed: in the front
// window, or with none, in the window it opens.
func (s *shared) runGlobal(act *action) {
	if w := s.globalWindow(act); w != nil {
		act.run(w, nil)
		return
	}
	s.activate()
	mygo.App.Focus()
}

// globalWindow is the window a global shortcut runs an action in, nil when
// none is open but the quick terminal, hidden, which only its own shortcut
// shows.
func (s *shared) globalWindow(act *action) *App {
	w := s.front()
	if w != nil && w.quick && act.name != "client.quick_terminal.toggle" && (w.win == nil || !w.win.IsVisible()) {
		return nil
	}
	return w
}

// toggleVisibility hides the app when it is in front, else brings it to
// the front, as Toggle Visibility does.
func (a *App) toggleVisibility() {
	s := a.shared
	s.winMu.Lock()
	ws := slices.Clone(s.windows)
	s.winMu.Unlock()
	front := slices.ContainsFunc(ws, func(w *App) bool { return w.win != nil && w.win.IsVisible() && w.win.IsFocused() })
	switch {
	case front && runtime.GOOS == "darwin":
		mygo.App.Hide()
	case front:
		for _, w := range ws {
			if w.win != nil && !w.quick {
				w.win.Minimize()
			}
		}
	default:
		if runtime.GOOS == "darwin" {
			mygo.App.Show()
		}
		mygo.App.Focus()
		if w := s.front(); w != nil && w.win != nil {
			w.win.Restore()
			w.win.Show()
			w.win.Focus()
		}
	}
}

// toggleQuickTerminal shows the quick terminal over any app, at the top
// of the display with the pointer, or hides it, as Toggle Quick Terminal
// does. It shows a session of its own, kept across launches.
func (a *App) toggleQuickTerminal() {
	s := a.shared
	if q := s.quickWin; q != nil && q.win != nil {
		if q.win.IsVisible() && q.win.IsFocused() {
			q.win.Hide()
			return
		}
		s.placeQuick()
		q.win.Show()
		q.win.Focus()
		mygo.App.Focus()
		return
	}
	id := prefs.QuickSession
	if !slices.ContainsFunc(a.sessions(), func(ss sessionInfo) bool { return ss.ID == id }) || a.shownIn(id) != nil && a.shownIn(id) != s.quickWin {
		id = a.createSession()
		prefs.QuickSession = id
		saveSettings()
	}
	if id == "" {
		return
	}
	q := &App{shared: s, hostConn: s.local(), quick: true, sidebarState: sidebarState{noSidebar: true}}
	s.quickWin = q
	s.openWindow(q, id)
	if q.win != nil {
		mygo.App.Focus()
	}
}

// quickBounds are where the quick terminal shows, as its Open on, Pin to,
// Width and Height settings say.
func (s *shared) quickBounds() mygo.Rectangle {
	var d mygo.Display
	switch prefs.QuickDisplay {
	case "menu_bar":
		d = mygo.Screen.PrimaryDisplay()
	case "active_window":
		if w := s.front(); w != nil && w.win != nil && !w.quick {
			d = mygo.Screen.DisplayMatching(w.win.Bounds())
			break
		}
		fallthrough
	default:
		d = mygo.Screen.DisplayNearestPoint(mygo.Screen.CursorScreenPoint())
	}
	return quickRect(d.WorkArea)
}

// quickRect is the quick terminal's place in a display's work area:
// against the edge it is pinned to, centred along it, its share of the
// display's width and height.
func quickRect(wa mygo.Rectangle) mygo.Rectangle {
	w := int(float64(wa.Width) * num(prefs.QuickWidth, 100) / 100)
	h := int(float64(wa.Height) * num(prefs.QuickHeight, 40) / 100)
	r := mygo.Rectangle{X: wa.X + (wa.Width-w)/2, Y: wa.Y + (wa.Height-h)/2, Width: w, Height: h}
	switch cmpOr(prefs.QuickPin, "top") {
	case "top":
		r.Y = wa.Y
	case "bottom":
		r.Y = wa.Y + wa.Height - h
	case "left":
		r.X = wa.X
	case "right":
		r.X = wa.X + wa.Width - w
	}
	return r
}

// placeQuick puts the quick terminal where its settings say, kept out of
// screen sharing or not.
func (s *shared) placeQuick() {
	if q := s.quickWin; q != nil && q.win != nil {
		q.win.SetBounds(s.quickBounds())
		q.win.SetContentProtection(prefs.QuickHidesInShares)
	}
}

// fade is how opaque the window's colours draw, over the blur behind
// it: the quick terminal's as its Transparency says, a workspace
// window's as Window transparency does with Advanced customization on,
// but opaque without the focus with Use system appearance when inactive.
func (a *App) fade() float32 {
	switch {
	case a.quick:
		return float32(1 - num(prefs.QuickTransparency, 0)/100)
	case !advancedLook() || prefs.InactiveSystemLook && !a.focusedWin:
		return 1
	}
	return float32(1 - num(prefs.WindowTransparency, 0)/100)
}

// makeQuickWindow gives the quick terminal its window: above other apps'
// windows, on every space, out of the Dock's and taskbar's lists, hidden
// once another window takes the focus.
func (a *App) makeQuickWindow() {
	r := a.shared.quickBounds()
	win := mygo.NewWindow(mygo.WindowOptions{
		Title: "Quick Terminal", X: r.X, Y: r.Y, Width: r.Width, Height: r.Height, MinWidth: 400, MinHeight: 160,
		TitleBarStyle: mygo.TitleBarHidden, TrafficLightPosition: &mygo.Point{X: 16, Y: 15},
		AlwaysOnTop: true, SkipTaskbar: true, DisableFullScreen: true, DisableMinimize: true,
		BackgroundColor: "light-dark(#efe1e6, #231e27)",
		Vibrancy:        quickVibrancy(),
		Content:         ui.View(a.view),
	})
	win.SetVisibleOnAllWorkspaces(true)
	win.SetContentProtection(prefs.QuickHidesInShares)
	win.OnBlur(func() {
		if win.IsVisible() && on(prefs.QuickHidesOnBlur) {
			win.Hide()
		}
	})
	// Hidden, it is no longer where actions run.
	win.OnHide(func() {
		a.winMu.Lock()
		if a.focused == a {
			a.focused = nil
		}
		a.winMu.Unlock()
	})
	a.setWindow(win)
	win.OnClosed(a.closed)
}
