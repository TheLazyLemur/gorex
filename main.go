// GoRex is a terminal of tabs and split panes, after Superlogical's Rex,
// in MyGo's native UI. Its shells run in a session server of their own,
// so that they outlive the app: quit it, open it again, and every tab and
// pane is back as it was, its programs still running.
//
//	go tool mygo dev    the app, rebuilt as the code changes
//	go run . -server    the session server alone, in the foreground
package main

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

func main() {
	// -server runs the session server; other arguments are AppKit's, as
	// -NSWindowResizeTime, which it reads itself.
	if hasFlag("server") {
		log.SetPrefix("[server] ")
		if err := rex.Serve(binDir()); err != nil {
			log.Fatal(err)
		}
		return
	}
	// The state of the sessions lives in the app's data directory, which
	// the server it starts takes from GOREX_DIR: "GoRex", or "GoRex Dev"
	// under mygo dev, which keeps the installed app's sessions apart.
	if os.Getenv("GOREX_DIR") == "" {
		if dir, err := mygo.App.Path(mygo.PathUserData); err == nil {
			os.Setenv("GOREX_DIR", dir)
		}
	}
	// -stop stops the server that runs, ending every program in its
	// sessions, as Rex's "rex server stop" does.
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
		// With Show a Window When Rex Opens off, the app waits for the Dock,
		// the menu bar's icon or a global shortcut to open its windows.
		if on(prefs.ShowWindowOnLaunch) {
			s.open()
			return
		}
		s.registerGlobals()
		s.placeAppIcon()
	})
	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows && s.front() == nil {
			s.open()
		}
	})
	// The windows are kept as the quit finds them, before they close: a
	// change no frame drew yet is kept too.
	mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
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

// open connects to the server, starting it when none runs, and opens
// the windows open when the app last quit, on their sessions, with the
// tabs the server kept.
func (s *shared) open() {
	client, err := rex.Connect()
	if err != nil {
		log.Print(err)
		mygo.Dialog.Error("GoRex could not start its session server", err.Error())
		mygo.App.Quit()
		return
	}
	s.client = client
	err = client.Call("server.status", map[string]any{}, &s.server)
	if err == nil && mygo.IsDev() && staleServer(client) {
		// A server a build before this one started runs that build's
		// code: start one of this build's, ending its sessions.
		if client, err = client.Restart(s.server.PID); err == nil {
			s.client = client
			err = client.Call("server.status", map[string]any{}, &s.server)
		} else {
			log.Print(err)
			mygo.Dialog.Error("GoRex could not restart its session server", err.Error())
			mygo.App.Quit()
			return
		}
	}
	// The first launch, with no sessions yet, opens on the onboarding
	// walkthrough, as Rex's does; the settings file then marks it done.
	if firstRun && err == nil {
		var list struct {
			Sessions []struct{} `json:"sessions"`
		}
		if client.Call("session.list", map[string]any{}, &list) == nil && len(list.Sessions) == 0 {
			if _, err := onboardingSession(client); err != nil {
				log.Printf("Opening a terminal instead of onboarding: %v", err)
			}
		}
		saveSettings()
	}
	a := s.restoreWindows()
	if err != nil {
		a.err = err.Error()
	}
	go func() {
		h := rex.Host()
		a.update(func() { s.host = h })
	}()
	go s.watchConnection(client)
	if prefs.ClientLabel != "" {
		go labelClient(client, prefs.ClientLabel)
	}
	go s.watchSettings()
	s.registerGlobals()
	s.refreshStatusMenu()
	a.debugHook()
}

// makeWindow gives the app's window its window on the screen, where the
// window of its key was last (workspace.go).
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
		Content:              ui.View(a.view),
	}
	opts.StateKey = a.stateKey
	if ownControls {
		// The title bar draws the window's controls (windowControls).
		opts.TitleBarStyle, opts.Frameless = mygo.TitleBarDefault, true
	}
	win := mygo.NewWindow(opts)
	a.win, a.closeWindow = win, win.Close
	win.OnClosed(a.closed)
}

// staleServer reports whether the server runs another build of the app
// than this one, as after mygo dev rebuilt it: its server.version says
// when its executable was built.
func staleServer(c *rex.Client) bool {
	var v struct {
		BuiltAt *time.Time `json:"built_at"`
	}
	_, at := rex.Executable()
	return c.Call("server.version", map[string]any{}, &v) != nil || v.BuiltAt == nil || !v.BuiltAt.Equal(at)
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
