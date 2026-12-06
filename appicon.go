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
	s.winMu.Lock()
	tray := s.tray
	s.winMu.Unlock()
	switch {
	case place == "dock_only" && tray != nil:
		tray.Destroy()
		s.setTray(nil)
	case place != "dock_only" && tray == nil:
		t, err := mygo.NewTray(mygo.TrayOptions{Icon: trayIcon(""), IconIsTemplate: true, ToolTip: "GoRex", Menu: s.statusMenu(serverReport{err: errNotAsked})})
		if err != nil {
			log.Printf("menu bar icon: %v", err)
			return
		}
		s.setTray(t)
		s.refreshStatusMenu()
	}
}

// setTray keeps the menu bar's icon, which Tailscale's changes read off
// the main thread.
func (s *shared) setTray(t *mygo.Tray) {
	s.winMu.Lock()
	s.tray = t
	s.winMu.Unlock()
}

// errNotAsked is the status menu's server until the server is asked.
var errNotAsked = errors.New("not asked yet")

// refreshStatusMenu asks this machine's server for its version and shows
// what it says in the status menu, with built-in Tailscale's state, off
// the main thread. The app asks as the icon shows, as it connects to the
// server and lets it go, and as Tailscale's status changes.
func (s *shared) refreshStatusMenu() {
	s.winMu.Lock()
	t := s.tray
	s.winMu.Unlock()
	if t == nil {
		return
	}
	go func() {
		var r serverReport
		r.err = ownServer(func(c *rex.Client) error { return c.Call("server.version", map[string]any{}, &r.Version) })
		badge, tip := trayLook(s.tailnetNow())
		t.SetMenu(s.statusMenu(r))
		t.SetIcon(trayIcon(badge), true)
		t.SetToolTip(tip)
	}()
}

// trayLook is the menu bar icon's badge and tooltip for built-in
// Tailscale's status, as Rex's: an error once it failed, attention while
// it waits to be signed in or approved.
func trayLook(st tsStatus) (badge, tip string) {
	switch {
	case st.Error != "":
		return "error", "Tailscale needs attention"
	case st.State == "needs_login", st.State == "needs_machine_approval":
		return "attention", "Tailscale needs attention"
	}
	return "", "GoRex"
}

// statusMenu is the menu of the app's icon in the menu bar, as Rex's
// status menu is: whether the server runs, the app's and the server's
// versions, which a click copies as Copy Version Info does (Rex's row has
// a copy button), what built-in Tailscale needs, Open GoRex, and Quit.
func (s *shared) statusMenu(r serverReport) *mygo.Menu {
	state, versions := "GoRex Server running", "GoRex "+rex.Version+" · Server "+r.Version.RexVersion
	if r.err != nil {
		state, versions = "GoRex Server stopped", "GoRex "+rex.Version
	}
	items := []*mygo.MenuItem{
		{Label: state, Disabled: true},
		{Label: versions, ToolTip: "Copy Version Info", Click: func(*mygo.MenuItem, *mygo.Window) { copyText(r.versionInfo()) }},
	}
	if row := s.tailnetRow(s.tailnetNow()); row != nil {
		items = append(items, row)
	}
	return mygo.NewMenu(append(items,
		mygo.Separator(),
		&mygo.MenuItem{Label: "Open GoRex", Click: func(*mygo.MenuItem, *mygo.Window) { s.showApp() }},
		mygo.Separator(),
		&mygo.MenuItem{Label: "Quit GoRex", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
	))
}

// tailnetRow is the status menu's row for what built-in Tailscale needs,
// as Rex's: its failure, which a click copies as Copy Tailscale Error
// does, the sign-in, which Settings → Server does, or the device's
// approval, in Tailscale's admin console. Nil when it needs nothing.
func (s *shared) tailnetRow(st tsStatus) *mygo.MenuItem {
	switch {
	case st.Error != "":
		return &mygo.MenuItem{Label: "Tailscale Failed: " + st.Error, ToolTip: "Copy Tailscale Error", Click: func(*mygo.MenuItem, *mygo.Window) { copyText(st.Error) }}
	case st.State == "needs_login":
		return &mygo.MenuItem{Label: "Sign in to Tailscale", Click: func(*mygo.MenuItem, *mygo.Window) { s.showServerSettings() }}
	case st.State == "needs_machine_approval":
		return &mygo.MenuItem{Label: "Approve this device in Tailscale", Click: func(*mygo.MenuItem, *mygo.Window) {
			go openExternal("https://login.tailscale.com/admin/machines")
		}}
	}
	return nil
}

// copyText puts text on the clipboard.
func copyText(text string) {
	mygo.Clipboard.Write(transfer.New(transfer.NewItem(transfer.Bytes(transfer.Text, []byte(text)))))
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
// black on clear for macOS to tint, 18 points at 2x. Badged "attention",
// a dot at its corner; "error", an exclamation mark for the prompt.
func trayIcon(badge string) []byte {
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
	if badge == "error" { // an exclamation mark for the prompt
		for y := 12; y < 26; y++ {
			if y < 21 || y > 22 {
				img.Set(17, y, ink)
				img.Set(18, y, ink)
			}
		}
	} else {
		for d := 0; d < 6; d++ { // the prompt's chevron
			for w := 0; w < 3; w++ {
				img.Set(10+d+w, 13+d, ink)
				img.Set(10+d+w, 23-d, ink)
			}
		}
	}
	if badge == "attention" { // a dot over the frame's corner, in a clear ring
		cx, cy := n-7, 7
		for y := 0; y < 15; y++ {
			for x := n - 15; x < n; x++ {
				switch d := (x-cx)*(x-cx) + (y-cy)*(y-cy); {
				case d <= 25:
					img.Set(x, y, ink)
				case d <= 49:
					img.Set(x, y, color.NRGBA{})
				}
			}
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}
