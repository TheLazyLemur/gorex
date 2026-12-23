// GoRex is a terminal app for Rex sessions, written in Go on MyGo: its
// windows show the tabs and panes of sessions that live in a session
// server, which keeps them running after the app quits.
//
// Run it from the repository with `go tool mygo dev`, which rebuilds and
// restarts it as the code changes. `go run . -server` runs only the
// session server, in the foreground; `-stop` stops the running one.
package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/cli"
	"gorex/internal/rex"
)

func main() {
	// Only the first argument is read: AppKit passes arguments of its own,
	// such as -NSWindowResizeTime, which the flag package would refuse.
	if hasFlag("server") {
		log.SetPrefix("[server] ")
		if err := rex.Serve(binDir(), cli.HostRoute); err != nil {
			log.Fatal(err)
		}
		return
	}
	// GoRex and GoRex Dev keep their sessions apart: the server the app
	// starts takes its data directory from GOREX_DIR.
	if os.Getenv("GOREX_DIR") == "" {
		if dir, err := mygo.App.Path(mygo.PathUserData); err == nil {
			os.Setenv("GOREX_DIR", dir)
		}
	}
	if hasFlag("stop") {
		os.Exit(stopServer())
	}
	registerFonts()
	loadSettings()
	s := &shared{makeWindow: (*App).makeWindow}
	mygo.App.SetMenu((&App{shared: s}).menu())
	mygo.App.Dock.SetMenuFunc(s.dockMenu)
	s.handleSystem()
	mygo.App.WhenReady(func() {
		if on(prefs.ShowWindowOnLaunch) {
			s.open()
			return
		}
		// No window: the Dock, the menu bar icon or a global shortcut opens one.
		s.registerGlobals()
		s.placeAppIcon()
	})
	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows {
			s.activate()
		}
	})
	mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
		// Saved before the windows close, so the next launch reopens them.
		s.keepWorkspace()
		s.appQuitting = true
	})
	mygo.App.OnWindowAllClosed(func() {
		if runtime.GOOS != "darwin" {
			mygo.App.Quit()
		}
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

// binDir is the directory of the rex CLI the app ships, bin in its
// resources (tools/mkrex builds it there), which its terminals find first
// on their PATH; none for an app built without it.
func binDir() string {
	res, err := mygo.App.Path(mygo.PathResources)
	if err != nil {
		return ""
	}
	if st, err := os.Stat(filepath.Join(res, "bin")); err != nil || !st.IsDir() {
		return ""
	}
	return filepath.Join(res, "bin")
}

// activate opens a window for a click on the Dock icon when none but the
// quick terminal, hidden, is open, connecting anew only when the last
// window's closing let the connection go.
func (s *shared) activate() {
	switch w := s.front(); {
	case w == nil:
		s.open()
	case w.quick:
		s.restoreWindows()
	}
}

// open connects to this machine's session server, starting one when none
// runs, and opens the windows that were open when the app last quit.
func (s *shared) open() {
	client, err := rex.Connect()
	if err != nil {
		log.Print(err)
		mygo.Dialog.Error("GoRex could not start its session server", err.Error())
		mygo.App.Quit()
		return
	}
	h := &hostConn{client: client}
	s.conns = []*hostConn{h}
	statusErr := client.Call("server.status", map[string]any{}, &h.server)
	// After mygo dev rebuilt the app, the running server is the old build's.
	if statusErr == nil && mygo.IsDev() && staleServer(client) {
		fresh, err := client.Restart(h.server.PID)
		if err != nil {
			log.Print(err)
			mygo.Dialog.Error("GoRex could not restart its session server", err.Error())
			mygo.App.Quit()
			return
		}
		client, h.client = fresh, fresh
		statusErr = client.Call("server.status", map[string]any{}, &h.server)
	}
	if firstRun && statusErr == nil {
		var list struct {
			Sessions []json.RawMessage `json:"sessions"`
		}
		if client.Call("session.list", map[string]any{}, &list) == nil && len(list.Sessions) == 0 {
			if _, err := onboardingSession(client); err != nil {
				log.Printf("Opening a terminal instead of onboarding: %v", err)
			}
		}
		saveSettings()
	}
	a := s.restoreWindows()
	if statusErr != nil {
		a.err = statusErr.Error()
	}
	go func() {
		host := rex.Host()
		a.update(func() { s.host = host })
	}()
	go s.watchConnection(h, client)
	go a.connectSaved()
	if prefs.ClientLabel != "" {
		go labelClient(client, prefs.ClientLabel)
	}
	go s.watchSettings()
	go s.followTailnet()
	s.registerGlobals()
	s.refreshStatusMenu()
	a.debugHook()
}

// makeWindow gives an App its window on the screen.
func (a *App) makeWindow() {
	if a.quick {
		a.makeQuickWindow()
		return
	}
	opts := mygo.WindowOptions{
		Title:                "GoRex",
		Width:                1000,
		Height:               620,
		MinWidth:             560,
		MinHeight:            340,
		TitleBarStyle:        mygo.TitleBarHidden,
		TrafficLightPosition: &mygo.Point{X: 16, Y: 15},
		BackgroundColor:      "light-dark(#efe1e6, #231e27)",
		Vibrancy:             windowVibrancy(),
		Content:              ui.View(a.view),
		StateKey:             a.stateKey,
	}
	if ownControls {
		opts.TitleBarStyle, opts.Frameless = mygo.TitleBarDefault, true
	}
	win := mygo.NewWindow(opts)
	a.setWindow(win)
	win.OnClosed(a.closed)
}

// staleServer reports whether the running server is another build of the
// app than this one.
func staleServer(c *rex.Client) bool {
	var v struct {
		BuiltAt *time.Time `json:"built_at"`
	}
	if c.Call("server.version", map[string]any{}, &v) != nil || v.BuiltAt == nil {
		return true
	}
	_, built := rex.Executable()
	return !v.BuiltAt.Equal(built)
}

// stopServer stops the server and waits for it to go, returning the exit
// status: 4, as Rex's, when no server runs.
func stopServer() int {
	c, err := rex.Dial()
	if err != nil {
		log.Print("rex: no server runs")
		return 4
	}
	if err := c.Shutdown(); err != nil {
		log.Print(err)
		return 1
	}
	c.Close()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
		c, err := rex.Dial()
		if err != nil {
			return 0
		}
		c.Close()
	}
	log.Print("rex: the server did not stop")
	return 1
}

// hasFlag reports whether the first argument is -name or --name. The
// flag package isn't used, as it would reject AppKit's arguments.
func hasFlag(name string) bool {
	return len(os.Args) > 1 && (os.Args[1] == "-"+name || os.Args[1] == "--"+name)
}
