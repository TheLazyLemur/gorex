package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// testShell is the shell of the tests: its prompt ends with prompt, and
// typing run runs program for a while in dir.
var testShell = func() (s struct{ path, prompt, run, program, dir string }) {
	if runtime.GOOS == "windows" {
		s.path, s.prompt, s.program, s.dir = "cmd.exe", ">", "PING", os.Getenv("SystemRoot")
		s.run = `cd /d ` + s.dir + ` && ping -n 4 127.0.0.1 >nul`
		return
	}
	s.path, s.prompt, s.run, s.program, s.dir = "/bin/sh", "$", "cd /usr/bin && sleep 3", "sleep", "/usr/bin"
	return
}()

// testDir is a directory of the tests' own: in /tmp, whose path is short
// enough for the socket, on macOS.
func testDir(t *testing.T) string {
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "gorex")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// newTestApp starts a session server of its own and an app on it, whose
// view runs without a window.
func newTestApp(t *testing.T) (*App, *ui.Tester) {
	t.Helper()
	dir := serverDir(t)
	go serve()
	return openApp(t, dir, dial(t))
}

// newConfiguredApp is newTestApp with a configuration file, the Lua that
// lua gives for the server's directory.
func newConfiguredApp(t *testing.T, lua func(dir string) string) (*App, *ui.Tester) {
	t.Helper()
	dir := serverDir(t)
	if err := os.WriteFile(os.Getenv("REX_CONFIG"), []byte(lua(dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	go serve()
	return openApp(t, dir, dial(t))
}

// serve runs the test's server in GOREX_DIR, as the app's runs, its
// terminals starting the tests' shell.
func serve() error {
	o := rex.DefaultOptions(rex.Dir())
	o.Shell = testShell.path
	return rex.ServeWith(o)
}

// newRexTestApp starts a throwaway Rex and an app on it, as newTestApp
// does, the session made first with a window whose block runs the test's
// shell itself: Rex starts the account's own shell, not SHELL's, in a block
// that names none, and the test must not run the user's. Not a login
// program either: Rex starts one through /usr/bin/login, which gives it
// the account's home, whose startup files it reads.
func newRexTestApp(t *testing.T) (*App, *ui.Tester) {
	t.Helper()
	dir := serverDir(t)
	startRex(t, dir)
	c := dial(t)
	block := map[string]any{"flavor": rex.ShellFlavor, "options": map[string]any{"shell": "none", "command": []string{testShell.path}, "cwd": dir, "login": false}}
	if err := c.Call("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{"block": block}}}}, nil); err != nil {
		t.Fatal(err)
	}
	return openApp(t, dir, c)
}

// serverDir makes a directory for a test's server, and points GoRex's
// client and the server's home at it.
func serverDir(t *testing.T) string {
	t.Helper()
	dir := testDir(t)
	t.Setenv("GOREX_DIR", dir)
	if runtime.GOOS != "windows" {
		// The test's server and shells, which start as login programs,
		// get a home of the test's, whose caches, as mygo's libghostty,
		// are the user's, and no other startup files.
		cache, _ := os.UserCacheDir()
		if runtime.GOOS == "darwin" {
			if err := os.MkdirAll(filepath.Join(dir, "Library"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(cache, filepath.Join(dir, "Library", "Caches")); err != nil {
				t.Fatal(err)
			}
		} else {
			t.Setenv("XDG_CACHE_HOME", cache)
		}
		t.Setenv("HOME", dir)
		for _, name := range []string{"ZDOTDIR", "ENV", "BASH_ENV", "XDG_CONFIG_HOME"} {
			t.Setenv(name, "")
		}
	}
	// The server reads a configuration file of the test's, never the user's.
	t.Setenv("REX_CONFIG", filepath.Join(dir, "init.lua"))
	return dir
}

// dial connects to the test's server once it answers.
func dial(t *testing.T) *rex.Client {
	t.Helper()
	c, err := rex.Dial()
	for i := 0; i < 250 && err != nil; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = rex.Dial()
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// openApp starts an app on the client, and stops the server and removes
// dir as the test ends.
func openApp(t *testing.T, dir string, client *rex.Client) (*App, *ui.Tester) {
	t.Helper()
	t.Cleanup(func() {
		client.Shutdown()
		time.Sleep(100 * time.Millisecond)
		os.RemoveAll(dir)
	})
	registerFonts()
	a := (&shared{client: client}).newWindow("")
	// The app's going ends the ssh helper of a host it shows, and so
	// its forward.
	t.Cleanup(func() {
		if tn := a.tunnel; tn != nil {
			tn.stop()
			select {
			case <-tn.ended:
			case <-time.After(10 * time.Second):
				t.Error("the ssh helper did not end")
			}
		}
	})
	tt := ui.NewTester(a.view, 1000, 620)
	return a, tt
}

// startRex runs a throwaway Rex server listening where GoRex's would in
// dir, with its state there, no configuration file, none of this
// terminal's Rex variables and the test's home, and stops it as the test
// ends. The test is skipped when no rex is installed.
func startRex(t *testing.T, dir string) {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	cmd := exec.Command(bin, "server", "run", "--listen", "unix://"+rex.SocketPath(), "--state-dir", filepath.Join(dir, "state"),
		"--restore=false", "--config", filepath.Join(dir, "none.lua"), "--no-fs")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	log, err := os.Create(filepath.Join(dir, "rex.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		log.Close()
		close(done)
	}()
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
}

// waitFor runs frames until cond holds, or fails after a few seconds.
func waitFor(t *testing.T, tt *ui.Tester, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; texts %q", what, tt.Texts())
		}
		time.Sleep(20 * time.Millisecond)
		tt.Frame()
	}
}

func TestPanesAndTabs(t *testing.T) {
	a, tt := newTestApp(t)
	tab := a.tab()
	p := tab.Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// The command palette splits the pane.
	a.togglePalette(paletteActions)
	tt.Frame()
	tt.Type("split right")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
	if n := len(tab.panes()); n != 2 {
		t.Fatalf("%d panes after Split Right", n)
	}
	if a.paletteOpen {
		t.Error("the palette stays open")
	}
	right := tab.Focus
	if right == p {
		t.Fatal("the new pane does not have the focus")
	}

	// The header's buttons split down and zoom.
	if err := tt.Click("Split Down"); err != nil {
		t.Fatal(err)
	}
	if n := len(tab.panes()); n != 3 || !tab.Root.B.Vertical {
		t.Fatalf("%d panes after Split Down", n)
	}
	if err := tt.Click("Zoom"); err != nil {
		t.Fatal(err)
	}
	if tab.Zoom == nil {
		t.Fatal("not zoomed")
	}
	a.toggleZoom()

	// Focus moves between panes by where they are: the frame after the one
	// that lays them out anew knows where.
	tt.Frame()
	tt.Frame()
	a.focusPane(map[string]any{"direction": "left"})
	if tab.Focus != p {
		t.Errorf("focus left went to pane %d, not %d", tab.Focus.ID, p.ID)
	}
	a.focusPane(map[string]any{"direction": "right"})
	if tab.Focus == p {
		t.Error("focus right stayed")
	}

	// Typing reaches the shell, and the header follows its directory.
	a.focusReq = p
	a.focus(p)
	tt.Frame()
	tt.Type(testShell.run)
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, testShell.program+" in the header", func() bool {
		name, detail := p.label()
		return strings.EqualFold(name, testShell.program) && samePath(detail, shortDir(testShell.dir))
	})

	// A second tab, renamed, then closed with its pane.
	a.newTab(os.TempDir())
	if len(a.tabs) != 2 || a.active != 1 {
		t.Fatalf("%d tabs, active %d", len(a.tabs), a.active)
	}
	a.startRename()
	tt.Frame()
	tt.Type("logs")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
	if a.tabs[1].Name != "logs" {
		t.Errorf("tab named %q", a.tabs[1].Name)
	}
	a.closeFocused()
	if len(a.tabs) != 1 || a.active != 0 {
		t.Fatalf("%d tabs, active %d, after closing the last pane of a tab", len(a.tabs), a.active)
	}

	// A shell that exits closes its pane.
	a.selectTab(0)
	a.focus(right)
	right.term.Send([]byte("exit\r"))
	waitFor(t, tt, "the pane to close", func() bool { return len(tab.panes()) == 2 })
}

func TestRestore(t *testing.T) {
	a, tt := newTestApp(t)
	a.split(false)
	a.setRatio(a.tab().Root, 0.3)
	a.newTab(testShell.dir)
	a.setTabName(a.tabs[1], "second")
	tt.Frame()
	blocks := map[string]bool{}
	for _, tab := range a.tabs {
		for _, p := range tab.panes() {
			blocks[p.Block] = true
			p.term.Close() // detach, as when the app quits
		}
	}
	// Another app, as the next launch, finds them all.
	b := (&shared{client: a.client}).newWindow("")
	if len(b.tabs) != 2 || b.tabs[1].Name != "second" || b.active != 1 {
		t.Fatalf("restored %d tabs, active %d", len(b.tabs), b.active)
	}
	if r := b.tabs[0].Root; r.Pane != nil || r.Ratio != 0.3 {
		t.Errorf("first tab's root %+v", r)
	}
	for _, tab := range b.tabs {
		for _, p := range tab.panes() {
			if !blocks[p.Block] {
				t.Errorf("pane of block %q not attached again", p.Block)
			}
		}
	}
}

// TestEmptySession checks that an app launched on a session with no
// windows opens a tab in its window instead of closing the window, which
// is for the last tab closing.
func TestEmptySession(t *testing.T) {
	// given
	// ... a session whose last tab an earlier app closed, keeping it
	keepPrefs(t)
	prefs.LastTab = "keep_session"
	a, tt := newTestApp(t)
	a.closeTab(a.tabs[0])
	tt.Frame()

	// when
	// ... another app, as the next launch, starts on it
	closed := false
	b := (&shared{client: a.client, makeWindow: func(w *App) { w.closeWindow = func() { closed = true } }}).newWindow("")

	// then
	// ... its window stays open with a new tab
	if closed || len(b.tabs) != 1 {
		t.Errorf("window closed %v, %d tabs", closed, len(b.tabs))
	}
}

// TestZoomFromElsewhere checks that keys still reach the focused pane after
// another client, as the rex command line, zooms it.
func TestZoomFromElsewhere(t *testing.T) {
	// given
	// ... the app with two panes, the focused one's shell ready, and another client attached
	a, tt := newTestApp(t)
	a.split(false)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	other := dial(t)
	defer other.Close()
	attachErr := other.Call("session.attach", map[string]any{"session_id": a.session}, nil)

	// when
	// ... the other client zooms the focused pane and the app types a command
	zoomErr := other.Call("session.zoom_block", map[string]any{"session_id": a.session, "block_id": p.Block, "zoom": true}, nil)
	waitFor(t, tt, "the zoom", func() bool { return a.tab().Zoom == p })
	tt.Type("echo zoom-typed")
	tt.Key(0, ui.KeyEnter)

	// then
	// ... the command reached the zoomed pane's shell, echoed and run
	if attachErr != nil || zoomErr != nil {
		t.Fatalf("attach %v, zoom %v", attachErr, zoomErr)
	}
	waitFor(t, tt, "the typed command in the zoomed pane", func() bool { return strings.Count(p.term.Text(), "zoom-typed") >= 2 })
}

func TestLabels(t *testing.T) {
	home, _ := os.UserHomeDir()
	site, short := filepath.Join(home, "Sites", "rex-snake"), filepath.Join("~", "Sites", "rex-snake")
	p := &Pane{Creator: rex.TerminalCreator, info: rex.BlockInfo{Shell: "zsh", Program: "zsh", Idle: true, Dir: site}}
	if n, d := p.label(); n != "zsh" || d != short {
		t.Errorf("shell label %q %q", n, d)
	}
	p.info = rex.BlockInfo{Shell: "fish", Program: "lazygit", Dir: site}
	p.title = "lazygit ~/Sites/rex-snake"
	if n, d := p.label(); n != "Git Changes" || d != short {
		t.Errorf("lazygit label %q %q", n, d)
	}
	p.info.Program = "codex"
	p.title = "Stress-test Snake demo | rex-snake"
	if n, d := p.label(); n != p.title || d != "" {
		t.Errorf("codex label %q %q", n, d)
	}
	p.info, p.title = rex.BlockInfo{Shell: "zsh", Program: "ssh", Args: []string{"ssh", "-p", "22", "box.local"}}, ""
	if n, d := p.label(); n != "SSH" || d != "box.local" {
		t.Errorf("ssh label %q %q", n, d)
	}
	// Windows's consoles name the shell in their title as a program runs.
	p.info, p.title = rex.BlockInfo{Shell: "cmd", Program: "node", Dir: site}, `C:\WINDOWS\system32\cmd.exe - node app.js`
	if n, d := p.label(); n != "Node" || d != short {
		t.Errorf("node label %q %q", n, d)
	}
	if d := shortDir(filepath.FromSlash("/private/tmp/a/b/c/d/e")); d != filepath.FromSlash("…/d/e") {
		t.Errorf("short dir %q", d)
	}
}

// TestCloseButtons presses and releases the close buttons that show while
// the pointer is over a tab or a pane, with a frame between: pressing one
// must not hide it.
func TestCloseButtons(t *testing.T) {
	a, tt := newTestApp(t)
	prefs.TabStyle = "horizontal"
	t.Cleanup(func() { prefs.TabStyle = "" })
	first := a.tabs[0]
	second := a.newTab(os.TempDir())
	// The tabs' labels, and so where the close button is, change as their
	// shells start: they must have started before it is found.
	waitFor(t, tt, "both shells", func() bool {
		return first.Focus.info.Shell != "" && second.Focus != nil && second.Focus.info.Shell != "" &&
			second.Focus.term != nil && strings.Contains(second.Focus.term.Text(), testShell.prompt)
	})
	track, ok := tt.Find("Tabs")
	if !ok {
		t.Fatal("no tab bar")
	}
	// The second tab slides right, for 160 ms, as the first's label widens
	// with its shell: until it is past the first, it lies over the first's
	// close button, and takes the press.
	find := func(tab *Tab) ui.Rect {
		name, detail := tab.label()
		r, ok := tt.Find(name + " " + detail)
		if !ok {
			t.Fatalf("no tab %q; texts %q", name+" "+detail, tt.Texts())
		}
		return r
	}
	waitFor(t, tt, "the second tab to slide past the first", func() bool {
		r1, r2 := find(first), find(second)
		return r2.X >= r1.X+r1.W
	})
	// The pointer over the first tab shows its close button.
	tt.Move(track.X+40, track.Y+track.H/2)
	tt.Frame()
	x, ok := tt.Find("Close Tab")
	if !ok {
		t.Fatalf("no close button over the tab; texts %q", tt.Texts())
	}
	tt.Press(x.X+x.W/2, x.Y+x.H/2)
	tt.Frame()
	tt.Release(x.X+x.W/2, x.Y+x.H/2)
	tt.Frame()
	if len(a.tabs) != 1 || slices.Contains(a.tabs, first) {
		t.Fatalf("%d tabs after clicking the first one's close button", len(a.tabs))
	}

	// A pane without the focus shows its buttons under the pointer.
	a.split(false)
	tt.Frame()
	tab := a.tab()
	left := tab.panes()[0]
	if tab.Focus == left {
		t.Fatal("the left pane has the focus")
	}
	b := left.bounds
	tt.Move(b.X+60, b.Y+headerH/2)
	tt.Frame()
	cx, cy := b.X+b.W-8-13, b.Y+headerH/2 // the last button of the header
	tt.Press(cx, cy)
	tt.Frame()
	tt.Release(cx, cy)
	tt.Frame()
	if ps := tab.panes(); len(ps) != 1 || ps[0] == left {
		t.Fatalf("%d panes after clicking the left pane's close button", len(ps))
	}
}

// TestPaletteScrolls checks that the wheel scrolls a palette longer than
// it shows, and that the keys bring the selection back into view.
func TestPaletteScrolls(t *testing.T) {
	registerFonts()
	a := &App{shared: &shared{world: newWorld()}, session: "s"}
	a.world.sessions = []sessionInfo{{ID: "s", Label: "work"}}
	tab := &Tab{ID: 1}
	for i := range 20 {
		n := &Node{Pane: &Pane{ID: i, Tab: tab, Creator: rex.TerminalCreator, info: rex.BlockInfo{Shell: fmt.Sprintf("shell%02d", i)}}}
		n.Pane.Node = n
		if tab.Root == nil {
			tab.Root = n
		} else {
			tab.Root = &Node{A: tab.Root, B: n, Ratio: 0.5}
		}
	}
	a.tabs = []*Tab{tab}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	a.togglePalette(paletteGoTo)
	tt.Frame()
	// A row out of sight finds an empty box.
	top, _ := tt.Find("shell00")
	row10, _ := tt.Find("shell10")
	tt.Move(top.X, top.Y+100)
	tt.Scroll(top.X, top.Y+100, 0, 300)
	tt.Frame()
	if r, _ := tt.Find("shell10"); r.Y != row10.Y-300 {
		t.Errorf("scrolled 300: a row moved from %v to %v", row10.Y, r.Y)
	}
	if r, _ := tt.Find("shell00"); r.H != 0 {
		t.Errorf("scrolled 300: the first row still shows, at %v", r.Y)
	}
	tt.Key(0, ui.KeyDown)
	tt.Frame()
	if r, _ := tt.Find("shell01"); r.H == 0 {
		t.Error("the keys chose a row out of sight")
	}
}

// TestUnknownCreator shows a view with a block of a creator the app does
// not know: its pane is a placeholder naming the creator, not a terminal.
func TestUnknownCreator(t *testing.T) {
	// given
	// ... the app's session view with a window more, of a block a fake creator made
	a, tt := newTestApp(t)
	var v rex.SessionView
	if err := a.call("session.view", map[string]any{}, &v); err != nil {
		t.Fatal(err)
	}
	fake := rex.WindowView{WindowID: "window:fake", FocusedBlockID: "block:fake", Layers: []rex.LayerView{{
		Kind: "tiled", Layout: &rex.ViewNode{Rect: [4]float64{0, 0, 1, 1}, BlockID: "block:fake"},
		Blocks: []rex.ViewBlock{{BlockID: "block:fake", CreatorName: "com.example.fake", Flavor: "com.example.fake.thing"}},
	}}}
	v.Windows, v.ActiveWindowID, v.Revision = append(v.Windows, fake), fake.WindowID, v.Revision+1000

	// when
	// ... the app shows it
	a.show(v)
	tt.Frame()

	// then
	// ... the fake block's pane names its creator and has no terminal
	p := a.panes["block:fake"]
	if p == nil || p.term != nil || p.stream != nil || !tt.HasText("GoRex cannot show com.example.fake blocks.") {
		t.Fatalf("fake block's pane %+v, texts %q", p, tt.Texts())
	}
}

// TestPerform checks that the app declares the actions it has under
// Rex's names, performs those another client asks for with their
// arguments, and that the server refuses one it lacks and one without the
// arguments the app declared it needs.
func TestPerform(t *testing.T) {
	// given
	// ... the app with a second tab, and another client asking it to split
	// its pane right, then to go to the first tab, then for Grant System Permissions…,
	// then to go to a tab it does not name
	a, tt := newTestApp(t)
	a.newTab(os.TempDir())
	other, err := rex.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var inspected struct {
		Actions []struct {
			Name string `json:"name"`
		} `json:"actions"`
	}
	if err := other.Call("client.inspect", map[string]any{"client_id": a.client.ID}, &inspected); err != nil {
		t.Fatal(err)
	}
	performed := make(chan [2]error, 1)
	go func() {
		splitErr := other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "pane.split.right"}, nil)
		gotoErr := other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "client.tab.goto", "args": map[string]any{"index": 1}}, nil)
		performed <- [2]error{splitErr, gotoErr}
	}()

	// when
	// ... the app runs frames until it has answered both
	var errs [2]error
	waitFor(t, tt, "the answers", func() bool {
		select {
		case errs = <-performed:
			return true
		default:
			return false
		}
	})
	lacks := other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "client.permissions"}, nil)
	noIndex := other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "client.tab.goto"}, nil)

	// then
	// ... it listed its actions, split the second tab's pane, showed the
	// first tab, and the server refused what it lacks with not_supported and
	// the tab without an index with bad_request
	var lacksErr, noIndexErr *rex.APIError
	if len(inspected.Actions) != len(actions) || errs != [2]error{} || len(a.tabs[1].panes()) != 2 || a.active != 0 {
		t.Errorf("actions %+v, split and go to tab %v, %d panes in the second tab, tab %d shown", inspected.Actions, errs, len(a.tabs[1].panes()), a.active)
	}
	if !errors.As(lacks, &lacksErr) || lacksErr.Code != rex.CodeNotSupported || !errors.As(noIndex, &noIndexErr) || noIndexErr.Code != rex.CodeBadRequest {
		t.Errorf("permissions %v, go to tab without an index %v", lacks, noIndex)
	}
}

// TestReloadConfig checks that Reload Config has the server load its
// configuration file again.
func TestReloadConfig(t *testing.T) {
	// given
	// ... the app, then a configuration file that stops with an error, and
	// another client asking the app to reload it
	a, tt := newTestApp(t)
	if err := os.WriteFile(os.Getenv("REX_CONFIG"), []byte("error(\"broken\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	other, err := rex.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	performed := make(chan error, 1)
	go func() {
		performed <- other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "client.config.reload"}, nil)
	}()

	// when
	// ... the app runs frames until it has answered
	var perr error
	waitFor(t, tt, "the answer", func() bool {
		select {
		case perr = <-performed:
			return true
		default:
			return false
		}
	})
	var km struct {
		Diagnostics []struct{ Source, Message string } `json:"diagnostics"`
		Config      struct{ Generation int }           `json:"config"`
	}
	kerr := other.Call("client.keymap", map[string]any{}, &km)

	// then
	// ... the server loaded the file a second time and found the error
	if perr != nil || kerr != nil || km.Config.Generation != 2 || len(km.Diagnostics) != 1 || km.Diagnostics[0].Message != "broken" {
		t.Errorf("perform %v, keymap %v: %+v", perr, kerr, km)
	}
}

// TestRexKeys presses Rex's default keys on macOS, among them those that
// changed from GoRex's, and checks that each runs its action.
func TestRexKeys(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Rex's default keys are macOS's")
	}
	// given
	// ... the app showing its shell, its window's closing seen
	a, tt := newTestApp(t)
	closed := false
	a.closeWindow = func() { closed = true }
	first := a.tab()
	waitFor(t, tt, "the shell", func() bool {
		return first.Focus.term != nil && strings.Contains(first.Focus.term.Text(), testShell.prompt)
	})
	size := termFont.Size
	press := func(mods ui.Modifiers, key ui.Key) {
		tt.Key(mods, key)
		tt.Frame()
	}

	// when
	// ... ⌘D splits the pane right, ⌘[ focuses the previous pane, ⌘T opens a
	// tab, ⌃Tab shows the next tab, ⌘2 the second, ⌥⌘W closes it, ⇧⌘=
	// enlarges the focused pane's text and ⇧⌘W closes the window
	press(ui.Super, ui.KeyD)
	right := first.Focus
	press(ui.Super, ui.KeyBracketLeft)
	left := first.Focus
	press(ui.Super, ui.KeyT)
	tabs := len(a.tabs)
	press(ui.Ctrl, ui.KeyTab)
	afterCtrlTab := a.active
	press(ui.Super, ui.Key2)
	afterCmd2 := a.active
	press(ui.Alt|ui.Super, ui.KeyW)
	press(ui.Shift|ui.Super, ui.KeyEqual)
	press(ui.Shift|ui.Super, ui.KeyW)

	// then
	// ... each did
	if len(first.panes()) != 2 || right == left || left != first.panes()[0] || tabs != 2 || afterCtrlTab != 0 || afterCmd2 != 1 || len(a.tabs) != 1 || left.font().Size != size+1 || !closed {
		t.Errorf("%d panes, focus %v then %v, %d tabs then %d, tab %d after ⌃Tab and %d after ⌘2, text size %v from %v, window closed %v",
			len(first.panes()), right, left, tabs, len(a.tabs), afterCtrlTab, afterCmd2, left.font().Size, size, closed)
	}
}

// TestConfigKeys presses keys the configuration file binds: a mode that
// takes every key until Escape leaves it, a key bound to a function, which
// the server runs, a sequence, and a default key the file takes off.
func TestConfigKeys(t *testing.T) {
	// given
	// ... an app whose configuration file binds keys, its shell ready in the
	// second of two panes, and the server's keymap taken
	forwarded := ""
	a, tt := newConfiguredApp(t, func(dir string) string {
		forwarded = filepath.Join(dir, "forwarded")
		return `rex.mode("panes", { exclusive = true })
rex.bind("ctrl+g", "client.mode.enter", { name = "panes" })
rex.bind("panes/z", "pane.zoom")
rex.bind("ctrl+o", "client.mode.enter", { name = "loose", once = true })
rex.bind("loose/z", "pane.zoom")
rex.bind("ctrl+y", function(ctx, ev)
  local f = io.open(` + strconv.Quote(forwarded) + `, "w")
  f:write(ev.keybinding)
  f:close()
  return true
end)
rex.bind("ctrl+b>c", "client.tab.new")
rex.unbind("cmd+t")
rex.unbind("ctrl+shift+t")
`
	})
	a.split(false)
	p := a.tab().Focus
	waitFor(t, tt, "the shell and the keymap", func() bool {
		return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) && a.bound != nil
	})
	press := func(mods ui.Modifiers, key ui.Key, text string) {
		tt.TypeKey(mods, key, text)
		tt.Frame()
	}

	// when
	// ... ⌃G enters the exclusive mode, where X does nothing and Z zooms,
	// then Escape leaves it, and Q and Z type; ⌃O enters the other mode once,
	// where W types and Z zooms back out and leaves it, then E types; ⌃Y
	// runs the function, ⌃B then C opens a tab and ⌘T and ⌃⇧T do nothing
	press(ui.Ctrl, ui.KeyG, "")
	press(0, ui.KeyX, "x")
	press(0, ui.KeyZ, "z")
	waitFor(t, tt, "the zoom", func() bool { return a.tab().Zoom == p })
	press(0, ui.KeyEscape, "")
	press(0, ui.KeyQ, "q")
	press(0, ui.KeyZ, "z")
	waitFor(t, tt, "the typed keys", func() bool { return strings.Contains(p.term.Text(), "qz") })
	press(ui.Ctrl, ui.KeyO, "")
	press(0, ui.KeyW, "w")
	waitFor(t, tt, "the key typed in the mode", func() bool { return strings.Contains(p.term.Text(), "qzw") })
	press(0, ui.KeyZ, "z")
	waitFor(t, tt, "the zoom out", func() bool { return a.tab().Zoom == nil })
	press(0, ui.KeyE, "e")
	waitFor(t, tt, "the key typed after the mode", func() bool { return strings.Contains(p.term.Text(), "qzwe") })
	press(ui.Ctrl, ui.KeyY, "")
	waitFor(t, tt, "the function", func() bool { b, _ := os.ReadFile(forwarded); return string(b) == "ctrl+y" })
	press(ui.Ctrl, ui.KeyB, "")
	press(0, ui.KeyC, "c")
	tabs := len(a.tabs)
	press(ui.Super, ui.KeyT, "")
	press(ui.Ctrl|ui.Shift, ui.KeyT, "")

	// then
	// ... the exclusive mode took X, and each key did what the file says
	if strings.Contains(p.term.Text(), "x") || tabs != 2 || len(a.tabs) != 2 {
		t.Errorf("screen %q, %d tabs after the sequence, %d at the end", p.term.Text(), tabs, len(a.tabs))
	}
}

// TestCustomActions checks that an action the configuration file defines
// runs from the key it binds and from the palette, which lists it under
// its category, and that the client actions it queues run after it.
func TestCustomActions(t *testing.T) {
	// given
	// ... an app whose configuration file defines an action that writes
	// where it was run from and queues a new tab, bound to ⌃E
	ran := ""
	a, tt := newConfiguredApp(t, func(dir string) string {
		ran = filepath.Join(dir, "ran")
		return `rex.action{
  name = "say_hi", title = "Say Hi", category = "Greetings",
  run = function(ctx, args)
    local f = io.open(` + strconv.Quote(ran) + `, "a")
    f:write(ctx.origin .. " " .. tostring(ctx.session_id ~= nil) .. "\n")
    f:close()
    rex.client.queue("client.tab.new")
  end,
}
rex.bind("ctrl+e", "say_hi")
`
	})
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })

	// when
	// ... ⌃E is pressed, then the palette finds the action and runs it
	tt.TypeKey(ui.Ctrl, ui.KeyE, "")
	tt.Frame()
	waitFor(t, tt, "the tab the key's action queued", func() bool { return len(a.tabs) == 2 })
	a.togglePalette(paletteActions)
	listed := rowTitled(t, a, "Say Hi")
	a.paletteQuery = "say hi"
	items := a.paletteItems()
	for _, it := range items {
		if it.title == "Say Hi" {
			it.run()
		}
	}
	waitFor(t, tt, "the tab the palette's action queued", func() bool { return len(a.tabs) == 3 })

	// then
	// ... the palette listed it under its category, found it alone, and it ran from the key, then the palette, in the session
	got, _ := os.ReadFile(ran)
	if listed.group != "Greetings" || len(items) != 1 || items[0].keys != keyLabel("ctrl+e") || string(got) != "key true\npalette true\n" {
		t.Errorf("palette %+v, ran %q", items, got)
	}
}

// TestDirectedPaneActions presses, with a terminal focused, keys a
// configuration file migrated from zellij binds: a mode whose key runs an
// action that queues pane.split with a direction, and a key bound to
// pane.focus with one, which must not reach the terminal.
func TestDirectedPaneActions(t *testing.T) {
	// given
	// ... an app whose configuration file binds ⌃S to an exclusive mode in
	// which V splits right and leaves it, as the file's own action, and
	// ⌃⇧H to focus the pane on the left; its shell ready and focused
	a, tt := newConfiguredApp(t, func(string) string {
		return `rex.action{
  name = "then_normal", title = "Then Normal", args = { action = "string", args = "object?" },
  run = function(ctx, args)
    rex.client.queue(args.action, args.args or {})
    rex.client.queue("client.mode.exit_all")
  end,
}
rex.mode("pane", { exclusive = true })
rex.bind("ctrl+s", "client.mode.enter", { name = "pane" })
rex.bind("pane/v", "then_normal", { action = "pane.split", args = { direction = "right" } })
rex.bind("ctrl+shift+h", "pane.focus", { direction = "left" })
`
	})
	first := a.tab().Focus
	waitFor(t, tt, "the shell and the keymap", func() bool {
		return first.term != nil && strings.Contains(first.term.Text(), testShell.prompt) && a.bound != nil
	})
	first.term.Send([]byte("clear\r"))
	waitFor(t, tt, "the terminal focused", func() bool { return a.focusReq == nil && !strings.Contains(first.term.Text(), "clear") })

	// when
	// ... ⌃S then V split the pane, and ⌃⇧H focuses the first one again
	tt.TypeKey(ui.Ctrl, ui.KeyS, "")
	tt.Frame()
	tt.TypeKey(0, ui.KeyV, "v")
	tt.Frame()
	waitFor(t, tt, "the split", func() bool { return len(a.tab().panes()) == 2 && a.tab().Focus != first })
	tt.TypeKey(ui.Ctrl|ui.Shift, ui.KeyH, "")
	tt.Frame()

	// then
	// ... the mode is left, the first pane has the focus, and no key reached a terminal
	if len(a.entered) != 0 || a.tab().Focus != first || strings.Contains(first.term.Text(), "v") {
		t.Errorf("modes %v, first pane focused %v, screen %q", a.entered, a.tab().Focus == first, first.term.Text())
	}
}

// TestFontSizePerBlock checks GoRex's deliberate difference from Rex: the
// font actions size the focused pane's block alone, a pane split from it
// starts at its size, and reset returns it to the Terminal Font Size
// setting.
func TestFontSizePerBlock(t *testing.T) {
	// given
	// ... an app with two panes, the second focused
	a, tt := newTestApp(t)
	first := a.tab().Focus
	a.split(false)
	second := a.tab().Focus
	run := func(name string) {
		actionNamed(name).run(a, nil)
		tt.Frame()
	}
	setting := termFont.Size

	// when
	// ... the font is increased twice and decreased once, the pane split,
	// and the first of the two reset
	run("client.font.increase")
	run("client.font.increase")
	run("client.font.decrease")
	a.split(true)
	third := a.tab().Focus
	sized := third.font().Size
	a.focus(second)
	run("client.font.reset")

	// then
	// ... the new pane started at the second's size, the first pane kept
	// the setting, and the second is back at it
	if sized != setting+1 || third.font().Size != setting+1 || first.font().Size != setting || second.font().Size != setting || second == third {
		t.Errorf("setting %v: the split started at %v; first %v, second %v, third %v", setting, sized, first.font().Size, second.font().Size, third.font().Size)
	}
}

// TestChangeShortcut records a shortcut with Change Shortcut…: the palette
// chooses the action, the next key pressed becomes its only key, above the
// defaults, kept in the settings, and the key runs it; recorded for
// another action, the key leaves the first.
func TestChangeShortcut(t *testing.T) {
	// given
	// ... an app with two panes and its keymap
	a, tt := newTestApp(t)
	t.Cleanup(func() { prefs.Shortcuts = keyLayer{} })
	a.split(false)
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })

	record := func(query string, mods ui.Modifiers, key ui.Key) {
		actionNamed("client.shortcuts.edit").run(a, nil)
		tt.Frame()
		tt.Type(query)
		tt.Frame()
		tt.Key(0, ui.KeyEnter)
		tt.Frame()
		tt.Key(mods, key)
		tt.Frame()
	}

	// when
	// ... Change Shortcut… chooses Zoom Pane and ⌃Z is pressed, then pressed
	// again; then ⌃Z is recorded for Balance Splits
	actionNamed("client.shortcuts.edit").run(a, nil)
	tt.Frame()
	tt.Type("zoom pane")
	tt.Frame()
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
	prompt := slices.Contains(tt.Texts(), "Press the new shortcut for Zoom Pane")
	tt.Key(ui.Ctrl, ui.KeyZ)
	tt.Frame()
	waitFor(t, tt, "the new keymap", func() bool { return slices.Equal(a.keysOf("pane.zoom", nil), []string{"ctrl+z"}) })
	tt.Key(ui.Ctrl, ui.KeyZ)
	tt.Frame()
	zoomed := a.tab().Zoom != nil
	saved, _ := os.ReadFile(settingsPath())
	record("balance splits", ui.Ctrl, ui.KeyZ)
	waitFor(t, tt, "the key moved", func() bool { return slices.Equal(a.keysOf("pane.balance", nil), []string{"ctrl+z"}) })
	moved, _ := os.ReadFile(settingsPath())

	// then
	// ... the prompt asked for the key, which zoomed the pane and was kept
	// in the settings, and then was kept for Balance Splits alone
	if !prompt || !zoomed || !strings.Contains(string(saved), `"ctrl+z"`) || strings.Count(string(moved), `"ctrl+z"`) != 1 {
		t.Errorf("prompt %v, zoomed %v, settings %s, then %s", prompt, zoomed, saved, moved)
	}
}

// TestPaletteGroups checks that the command palette lists GoRex's actions
// under Rex's groups, in Rex's order, but those that need arguments.
func TestPaletteGroups(t *testing.T) {
	// given
	// ... an app without tabs, the palette's view, and the palette's groups and titles
	registerFonts()
	a := &App{shared: &shared{}}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	want := []string{
		"Window", "New Window", "Close Window", "Toggle Full Screen", "Close",
		"App", "Command Palette…", "Change Shortcut…",
		"Session", "New Session", "Change Session…", "Next Session", "Previous Session", "Rename Session", "Close Session", "Undo Close",
		"Tab", "New Tab", "Close Tab", "Rename Tab", "Show Next Tab", "Show Previous Tab",
		"Pane", "Split Pane Right", "Split Pane Down", "Focus Pane Left", "Focus Pane Right", "Focus Pane Up", "Focus Pane Down",
		"Focus Next Pane", "Focus Previous Pane", "Zoom Pane", "Close Pane", "Balance Splits", "Go to Anything…",
		"View", "Increase Font Size", "Decrease Font Size", "Reset Font Size",
	}

	// when
	// ... the palette opens
	a.togglePalette(paletteActions)
	tt.Frame()

	// then
	// ... it shows the groups and the titles, in order, with nothing else but keys, before the settings, whose values may share titles
	texts := tt.Texts()
	got := slices.DeleteFunc(texts[:slices.Index(texts, "Settings")], func(s string) bool { return !slices.Contains(want, s) })
	if !slices.Equal(got, want) {
		t.Errorf("the palette shows %q", tt.Texts())
	}
}

// TestAppOnRex runs the app on a throwaway Rex: it attaches to the session
// and draws its view, streams a terminal and types into it, follows the
// program in its foreground, declares its actions and performs one another
// client asks for, and follows the view as another client changes it and a
// block closes as its shell exits.
func TestAppOnRex(t *testing.T) {
	// given
	// ... the app on a throwaway Rex showing its shell, and another client attached to the session
	a, tt := newRexTestApp(t)
	other := dial(t)
	defer other.Close()
	if err := other.Call("session.attach", map[string]any{"session_id": a.session}, nil); err != nil {
		t.Fatal(err)
	}
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... the app types a command; the other client labels the window, splits
	// the pane with a second shell, asks the app to zoom, and has the second shell exit
	tt.Type(testShell.run)
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, testShell.program+" in the header", func() bool {
		name, detail := p.label()
		return strings.EqualFold(name, testShell.program) && samePath(detail, shortDir(testShell.dir))
	})
	labelErr := other.Call("session.set_window_label", map[string]any{"session_id": a.session, "window_id": a.tab().WID, "label": "rexed"}, nil)
	waitFor(t, tt, "the tab's new name", func() bool { return a.tab().Name == "rexed" })
	// Not a login program: Rex keeps a login program's block open after any
	// exit within its first 250 ms, as it cannot see its exit status.
	shell := map[string]any{"flavor": rex.ShellFlavor, "options": map[string]any{"shell": "none", "command": []string{testShell.path}, "login": false}}
	splitErr := other.Call("session.new_split", map[string]any{"session_id": a.session, "anchor_id": p.Block, "direction": "horizontal", "side": "after", "layout": map[string]any{"block": shell}}, nil)
	waitFor(t, tt, "the second pane's shell", func() bool {
		ps := a.tab().panes()
		return len(ps) == 2 && ps[1].term != nil && strings.Contains(ps[1].term.Text(), testShell.prompt)
	})
	second := a.tab().panes()[1]
	var inspected struct {
		Actions []struct {
			Name string `json:"name"`
		} `json:"actions"`
	}
	inspectErr := other.Call("client.inspect", map[string]any{"client_id": a.client.ID}, &inspected)
	zoom := make(chan error, 1)
	go func() {
		zoom <- other.Call("client.perform", map[string]any{"client_id": a.client.ID, "action": "pane.zoom"}, nil)
	}()
	var zoomErr error
	waitFor(t, tt, "the zoom", func() bool {
		select {
		case zoomErr = <-zoom:
			return true
		default:
			return false
		}
	})
	zoomed := a.tab().Zoom != nil
	exitErr := other.Call(rex.TerminalCreator+".write", map[string]any{"session_id": a.session, "block_id": second.Block, "args": map[string]any{"data": "exit\r"}}, nil)
	waitFor(t, tt, "the second pane to close", func() bool { return len(a.tab().panes()) == 1 })

	// then
	// ... every call succeeded, the app listed its actions and zoomed, and the first pane is left
	if labelErr != nil || splitErr != nil || inspectErr != nil || zoomErr != nil || exitErr != nil {
		t.Errorf("label %v, split %v, inspect %v, zoom %v, exit %v", labelErr, splitErr, inspectErr, zoomErr, exitErr)
	}
	if len(inspected.Actions) != len(actions) || !zoomed || a.tab().panes()[0] != p {
		t.Errorf("actions %+v, zoomed %v, panes left %v", inspected.Actions, zoomed, a.tab().panes())
	}
}
