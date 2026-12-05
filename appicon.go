package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"log"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/transfer"

	"gorex/internal/rex"
)

// placeAppIcon shows the app's icon where Show App Icon says: in the
// Dock, in the menu bar, or both, the Dock's while a window is open when
// it says the menu bar only. Once the app runs, not in tests.
func (s *shared) placeAppIcon() {
	if !mygo.App.IsReady() {
		return
	}
	place := cmpOr(prefs.AppIconPlace, "dock_and_menu_bar")
	s.winMu.Lock()
	open := len(s.windows) > 0
	s.winMu.Unlock()
	policy := mygo.ActivationPolicyRegular
	if place == "menu_bar_only" && !open {
		policy = mygo.ActivationPolicyAccessory
	}
	mygo.App.SetActivationPolicy(policy)
	switch {
	case place == "dock_only" && s.tray != nil:
		s.tray.Destroy()
		s.tray = nil
	case place != "dock_only" && s.tray == nil:
		t, err := mygo.NewTray(mygo.TrayOptions{Icon: trayIcon(), IconIsTemplate: true, ToolTip: "GoRex", Menu: s.statusMenu(serverReport{err: errNotAsked})})
		if err != nil {
			log.Printf("menu bar icon: %v", err)
			return
		}
		s.tray = t
		s.refreshStatusMenu()
	}
}

// errNotAsked is the status menu's server until the server is asked.
var errNotAsked = errors.New("not asked yet")

// refreshStatusMenu asks this machine's server for its version and shows
// what it says in the status menu, off the main thread. The app asks as
// the icon shows and as it connects to the server and lets it go.
func (s *shared) refreshStatusMenu() {
	t := s.tray
	if t == nil {
		return
	}
	go func() {
		var r serverReport
		r.err = ownServer(func(c *rex.Client) error { return c.Call("server.version", map[string]any{}, &r.Version) })
		t.SetMenu(s.statusMenu(r))
	}()
}

// statusMenu is the menu of the app's icon in the menu bar, as Rex's
// status menu is: whether the server runs, the app's and the server's
// versions, which a click copies as Copy Version Info does (Rex's row has
// a copy button), Open GoRex, and Quit.
func (s *shared) statusMenu(r serverReport) *mygo.Menu {
	state, versions := "GoRex Server running", "GoRex "+rex.Version+" · Server "+r.Version.RexVersion
	if r.err != nil {
		state, versions = "GoRex Server stopped", "GoRex "+rex.Version
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: state, Disabled: true},
		{Label: versions, ToolTip: "Copy Version Info", Click: func(*mygo.MenuItem, *mygo.Window) {
			mygo.Clipboard.Write(transfer.New(transfer.NewItem(transfer.Bytes(transfer.Text, []byte(r.versionInfo())))))
		}},
		mygo.Separator(),
		{Label: "Open GoRex", Click: func(*mygo.MenuItem, *mygo.Window) { s.showApp() }},
		mygo.Separator(),
		{Label: "Quit GoRex", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
	})
}

// showApp brings the app to the front, opening its windows when none is
// open.
func (s *shared) showApp() {
	mygo.App.Focus()
	if w := s.front(); w != nil && w.win != nil {
		w.win.Show()
		w.win.Focus()
		return
	}
	s.open()
}

// trayIcon is the menu bar's icon: a terminal's frame with a prompt, in
// black on clear for macOS to tint, 18 points at 2x.
func trayIcon() []byte {
	const n = 36
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	ink := color.NRGBA{A: 255}
	for i := 4; i < n-4; i++ {
		for _, w := range []int{0, 1, 2} {
			img.Set(i, 6+w, ink)     // top
			img.Set(i, n-7-w, ink)   // bottom
			img.Set(3+w, i+2, ink)   // left
			img.Set(n-4-w, i+2, ink) // right
		}
	}
	for d := 0; d < 6; d++ { // the prompt's chevron
		for w := 0; w < 3; w++ {
			img.Set(10+d+w, 13+d, ink)
			img.Set(10+d+w, 23-d, ink)
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}
