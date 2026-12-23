package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// testShell is the shell the tests' terminals run: path is its program,
// prompt what its prompt ends with, and run a command line that changes to
// dir and keeps program running for a few seconds. cd is what changes its
// directory to the path typed after it, on any drive. say is a command line
// with which the shell itself writes text, of printable characters and
// escapes, so that the shell, not a program it starts, is what wrote it:
// cmd.exe's echo takes the escape from escVar, which TestMain sets.
var testShell = func() struct {
	path, prompt, run, program, dir, cd string
	say                                 func(text string) string
} {
	type shell = struct {
		path, prompt, run, program, dir, cd string
		say                                 func(text string) string
	}
	if runtime.GOOS == "windows" {
		dir := os.Getenv("SystemRoot")
		say := func(text string) string { return "echo " + strings.ReplaceAll(text, "\033", "%"+escVar+"%") }
		return shell{path: "cmd.exe", prompt: ">", run: "cd /d " + dir + " && ping -n 4 127.0.0.1 >nul", program: "PING", dir: dir, cd: "cd /d ", say: say}
	}
	say := func(text string) string {
		return "printf '" + strings.NewReplacer(`\`, `\\`, "\033", `\033`, "'", `'\''`, "%", "%%").Replace(text) + "'"
	}
	prompt := "$"
	if os.Geteuid() == 0 {
		prompt = "#" // sh's prompt for root, as in a container
	}
	return shell{path: "/bin/sh", prompt: prompt, run: "cd /usr/bin && sleep 3", program: "sleep", dir: "/usr/bin", cd: "cd ", say: say}
}()

// escVar names the variable whose value is the escape character, which
// cannot be typed into cmd.exe.
const escVar = "TEST_ESCAPE"

// standinBin is internal/rex's testdata/standin, which TestMain builds: a
// program that does the steps it is given, the same on every system, for
// the commands the tests type into a shell.
var standinBin string

// standinLine is a command line that runs standin with steps, which the
// test's shell, sh or cmd.exe, takes alike: each step a word neither
// quotes.
func standinLine(steps ...string) string {
	return `"` + standinBin + `" ` + strings.Join(steps, " ")
}

// clearScreen is what clear writes: the cursor home, the screen and the
// scrollback erased.
const clearScreen = "\033[H\033[2J\033[3J"

// hexStep is the standin step that writes text exactly, control
// characters and all.
func hexStep(text string) string { return "hex " + hex.EncodeToString([]byte(text)) }

// testDir makes a new directory for a test, which the test removes. It is
// in /tmp but on Windows: macOS's own temporary directory is too deep for a
// Unix socket's path inside it.
func testDir(t testing.TB) string {
	t.Helper()
	parent := "/tmp"
	if runtime.GOOS == "windows" {
		parent = ""
	}
	dir, err := os.MkdirTemp(parent, "gorex")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// newTestApp starts a session server of the test's own and opens an app on
// it, with no window on the screen, and a tester on its view.
func newTestApp(t testing.TB) (*App, *ui.Tester) {
	t.Helper()
	if onRex {
		return newRexTestApp(t)
	}
	dir := serverDir(t)
	go serve()
	return openApp(t, dir, dial(t))
}

// onRex runs the app tests that start a server on a throwaway Rex instead
// of GoRex's, when GOREX_TEST_ON_REX is set: lane B's audit of the app on
// Rex's server.
var onRex = os.Getenv("GOREX_TEST_ON_REX") != ""

// remoteRex makes remoteServer's hosts throwaway Rex servers, when
// GOREX_TEST_REMOTE_REX is set: the app on GoRex's server with Rex's as a
// remote host, as the user runs it.
var remoteRex = os.Getenv("GOREX_TEST_REMOTE_REX") != ""

// rexShells makes the app's own shell blocks run the test's shell, not
// the account's login shell, which Rex starts for a block naming none.
func rexShells(t testing.TB) {
	login := false
	blockDefaults = rex.BlockOptions{Shell: "none", Command: []string{testShell.path}, Login: &login}
	t.Cleanup(func() { blockDefaults = rex.BlockOptions{} })
}

// newConfiguredApp is newTestApp with a configuration file, the Lua that
// lua gives for the server's directory.
func newConfiguredApp(t *testing.T, lua func(dir string) string) (*App, *ui.Tester) {
	t.Helper()
	dir := serverDir(t)
	if err := os.WriteFile(os.Getenv("REX_CONFIG"), []byte(lua(dir)), 0o644); err != nil {
		t.Fatal(err)
	}
	if onRex {
		return rexTestApp(t, dir, os.Getenv("REX_CONFIG"))
	}
	go serve()
	return openApp(t, dir, dial(t))
}

// serve runs the test's server in GOREX_DIR, as the app's runs, its
// terminals starting the tests' shell.
func serve() error {
	o := rex.DefaultOptions(rex.Dir())
	o.Shell = testShell.path
	return serveWith(o)
}

// servers counts the servers of this process still running or stopping.
// TestMain waits for them: a server ends its terminals as it stops, and
// one the process's exit cuts short can leave a Windows console host, and
// the shell in it, running.
var servers sync.WaitGroup

// serveWith runs a server in this process until it has stopped.
func serveWith(o rex.ServeOptions) error {
	servers.Add(1)
	defer servers.Done()
	return rex.ServeWith(o)
}

// newRexTestApp starts a throwaway Rex and an app on it, as newTestApp
// does, the session made first with a window whose block runs the test's
// shell itself: Rex starts the account's own shell, not SHELL's, in a block
// that names none, and the test must not run the user's. Not a login
// program either: Rex starts one through /usr/bin/login, which gives it
// the account's home, whose startup files it reads.
func newRexTestApp(t testing.TB) (*App, *ui.Tester) {
	t.Helper()
	dir := serverDir(t)
	return rexTestApp(t, dir, os.Getenv("REX_CONFIG"))
}

// rexTestApp is newRexTestApp in dir with the configuration file config.
// The app's own shell blocks run the test's shell too.
func rexTestApp(t testing.TB, dir, config string) (*App, *ui.Tester) {
	t.Helper()
	rexShells(t)
	startRex(t, rex.SocketPath(), dir, config)
	c := dial(t)
	block := map[string]any{"flavor": rex.ShellFlavor, "options": map[string]any{"shell": "none", "command": []string{testShell.path}, "cwd": dir, "login": false}}
	if err := c.Call("session.create", map[string]any{"initial_windows": []any{map[string]any{"layout": map[string]any{"block": block}}}}, nil); err != nil {
		t.Fatal(err)
	}
	return openApp(t, dir, c)
}

// serverDir makes the directory of the test's server and points the
// test's environment at it: the server's data, its configuration file, and
// the home of the server and its shells, with no startup files yet, but
// for Windows, which keeps them under LOCALAPPDATA, the user's caches,
// where MyGo keeps libghostty.
func serverDir(t testing.TB) string {
	t.Helper()
	dir := testDir(t)
	t.Setenv("GOREX_DIR", dir)
	// Read before HOME moves, which it follows but on Windows.
	cache, _ := os.UserCacheDir()
	t.Setenv("HOME", dir)
	// Windows' home is USERPROFILE.
	t.Setenv("USERPROFILE", dir)
	if runtime.GOOS != "windows" {
		if runtime.GOOS == "darwin" {
			if err := os.Mkdir(filepath.Join(dir, "Library"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(cache, filepath.Join(dir, "Library", "Caches")); err != nil {
				t.Fatal(err)
			}
		} else {
			t.Setenv("XDG_CACHE_HOME", cache)
		}
		for _, v := range []string{"ZDOTDIR", "ENV", "BASH_ENV", "XDG_CONFIG_HOME"} {
			t.Setenv(v, "")
		}
	}
	t.Setenv("REX_CONFIG", filepath.Join(dir, "init.lua"))
	return dir
}

// dial connects to the test's server, waiting a few seconds for it to
// listen.
func dial(t testing.TB) *rex.Client {
	t.Helper()
	c, err := rex.Dial()
	for i := 0; err != nil && i < 250; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = rex.Dial()
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// openApp opens the app's window, with no window on the screen, on the
// server in dir, and a tester on its view. As the test ends, the ssh
// helpers end, and so their port forwards, before the server stops and dir
// goes.
func openApp(t testing.TB, dir string, client *rex.Client) (*App, *ui.Tester) {
	t.Helper()
	s := newShared(client)
	t.Cleanup(func() {
		// A test that dropped or closed the app's connection leaves the
		// server to another.
		if client.Shutdown() != nil {
			if c, err := rex.Dial(); err == nil {
				c.Shutdown()
			}
		}
		// The app's Tailscale follower hears the stopping server's last
		// status on its own goroutine, reading prefs: it ends before the
		// test puts prefs back.
		s.tailnet.mu.Lock()
		own := s.tailnet.own
		s.tailnet.mu.Unlock()
		if own != nil {
			select {
			case <-own.Closed():
			case <-time.After(10 * time.Second):
				t.Errorf("the app's Tailscale follower did not end")
			}
		}
		time.Sleep(100 * time.Millisecond)
		os.RemoveAll(dir)
	})
	registerFonts()
	a := s.newWindow("")
	t.Cleanup(func() {
		for _, h := range a.conns {
			tunnel, ok := h.tunnel.(*sshTunnel)
			if !ok {
				continue
			}
			tunnel.stop()
			select {
			case <-tunnel.ended:
			case <-time.After(10 * time.Second):
				t.Errorf("the ssh helper of %s did not end", h.hostName())
			}
		}
	})
	return a, ui.NewTester(a.view, 1000, 620)
}

// newShared is the app's shared state on a connection to this machine's
// server.
func newShared(c *rex.Client) *shared { return &shared{conns: []*hostConn{{client: c}}} }

// startRex runs a throwaway Rex server listening where GoRex's would in
// dir, with its state there, no configuration file, none of this
// terminal's Rex variables and the test's home, and stops it as the test
// ends. The test is skipped when no rex is installed.
func startRex(t testing.TB, sock, dir, config string) {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	cmd := exec.Command(bin, "server", "run", "--listen", rex.Endpoint(sock), "--state-dir", filepath.Join(dir, "state"),
		"--restore=false", "--config", config)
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
		// Windows has no SIGTERM to send.
		if cmd.Process.Signal(syscall.SIGTERM) != nil {
			cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
}

// waitFor runs frames until cond holds, failing the test after five
// seconds.
func waitFor(t testing.TB, tt *ui.Tester, what string, cond func() bool) {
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

// TestPanesAndTabs goes through splitting, zooming, moving the focus,
// naming a running program, and opening, renaming and closing tabs.
func TestPanesAndTabs(t *testing.T) {
	// given
	// ... the app with its shell ready
	a, tt := newTestApp(t)
	tab := a.tab()
	p := tab.Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })

	// when
	// ... the palette splits the pane right
	a.togglePalette(paletteActions)
	tt.Frame()
	tt.Type("split right")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the tab has a second pane, focused, and the palette closed
	if n := len(tab.panes()); n != 2 {
		t.Fatalf("%d panes after split right", n)
	}
	if a.paletteOpen {
		t.Error("the palette is still open")
	}
	right := tab.Focus
	if right == p {
		t.Fatal("the focus stayed on the first pane")
	}
	rightAt := time.Now()

	// when
	// ... the header splits it down and zooms
	splitErr := tt.Click("Split Down")

	// then
	// ... the tab has three panes, its second side a vertical split
	if splitErr != nil {
		t.Fatal(splitErr)
	}
	if n := len(tab.panes()); n != 3 || tab.Root.B == nil || !tab.Root.B.Vertical {
		t.Fatalf("%d panes after Split Down, root %+v", n, tab.Root)
	}

	// when
	// ... the header zooms the focused pane
	zoomErr := tt.Click("Zoom")

	// then
	// ... the tab zooms it
	if zoomErr != nil || tab.Zoom == nil {
		t.Fatalf("zoom %v, zoomed %v", zoomErr, tab.Zoom)
	}

	// when
	// ... unzoomed, the focus moves left, the panes laid out
	a.toggleZoom()
	tt.Frame()
	tt.Frame()
	a.focusPane(map[string]any{"direction": "left"})
	left := a.tab().Focus

	// then
	// ... the first pane has it
	if left != p {
		t.Errorf("focus left gave pane %d, want %d", left.ID, p.ID)
	}

	// when
	// ... the focus moves right
	a.focusPane(map[string]any{"direction": "right"})

	// then
	// ... it leaves the first pane
	if a.tab().Focus == p {
		t.Error("focus right stayed on the first pane")
	}

	// when
	// ... the first pane runs a program in another directory
	a.focusReq = p
	a.focus(p)
	tt.Frame()
	tt.Type(testShell.run)
	tt.Key(0, ui.KeyEnter)

	// then
	// ... its label names the program and the directory
	waitFor(t, tt, "the program's label", func() bool {
		name, detail := p.label()
		return strings.EqualFold(name, testShell.program) && samePath(detail, shortDir(testShell.dir))
	})

	// when
	// ... a new tab opens
	a.newTab(os.TempDir())

	// then
	// ... it is the second, and active
	if len(a.tabs) != 2 || a.active != 1 {
		t.Fatalf("%d tabs, active %d after newTab", len(a.tabs), a.active)
	}

	// when
	// ... it is renamed
	a.startRename()
	tt.Frame()
	tt.Type("logs")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... it has the name
	if name := a.tabs[1].Name; name != "logs" {
		t.Errorf("tab name %q, want logs", name)
	}

	// when
	// ... its pane closes
	a.closeFocused()

	// then
	// ... the tab goes, the first active again
	if len(a.tabs) != 1 || a.active != 0 {
		t.Fatalf("%d tabs, active %d after closing the tab's pane", len(a.tabs), a.active)
	}

	// when
	// ... the right pane's shell exits, late enough not to count as a
	// quick failure, which the server keeps the pane of
	a.selectTab(0)
	a.focus(right)
	time.Sleep(time.Until(rightAt.Add(300 * time.Millisecond)))
	right.term.Send([]byte("exit\r"))

	// then
	// ... its pane goes
	waitFor(t, tt, "the exited pane to close", func() bool { return len(a.tabs[0].panes()) == 2 })
}

// TestFrameAsTheWindowIsMade checks that a window can draw its first frame
// while it is being made, as one on Windows does: ShowWindow paints before
// it returns, so the view runs inside makeWindow.
func TestFrameAsTheWindowIsMade(t *testing.T) {
	// given
	// ... a server, and windows that draw a frame as they are made
	a, _ := newTestApp(t)
	s := newShared(a.client)
	var tt *ui.Tester
	s.makeWindow = func(b *App) { tt = ui.NewTester(b.view, 1000, 620) }

	// when
	// ... the next launch opens its window
	b := s.newWindow("")

	// then
	// ... the frame was drawn, and the window shows its session
	if tt == nil {
		t.Fatal("no frame was drawn as the window was made")
	}
	tt.Frame()
	if b.session == "" || len(b.tabs) == 0 {
		t.Errorf("session %q with %d tabs", b.session, len(b.tabs))
	}
}

// TestRestore checks that the next launch's window shows the session as
// the last one left it: its tabs, names, active tab, ratios and blocks.
func TestRestore(t *testing.T) {
	// given
	// ... a window with a split at 0.3 and a second tab named second, its
	// terminals detached as a quitting app's are
	a, tt := newTestApp(t)
	a.split(false)
	a.setRatio(a.tab().Root, 0.3)
	a.newTab(testShell.dir)
	a.setTabName(a.tabs[1], "second")
	tt.Frame()
	var blocks []string
	for _, tab := range a.tabs {
		for _, p := range tab.panes() {
			blocks = append(blocks, p.Block)
			p.term.Close()
		}
	}

	// when
	// ... the next launch opens its window
	b := newShared(a.client).newWindow("")

	// then
	// ... it shows the same tabs, split and blocks
	if len(b.tabs) != 2 || b.tabs[1].Name != "second" || b.active != 1 {
		t.Fatalf("%d tabs, active %d", len(b.tabs), b.active)
	}
	if root := b.tabs[0].Root; root.Pane != nil || root.Ratio != float32(0.3) {
		t.Errorf("first tab's root %+v", root)
	}
	for _, tab := range b.tabs {
		for _, p := range tab.panes() {
			if !slices.Contains(blocks, p.Block) {
				t.Errorf("pane on block %s, not one of %v", p.Block, blocks)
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
	s := newShared(a.client)
	s.makeWindow = func(w *App) { w.closeWindow = func() { closed = true } }
	b := s.newWindow("")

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

// TestLabels checks how panes name themselves by what runs in them and the
// titles their programs set.
func TestLabels(t *testing.T) {
	// given
	// ... a pane's block in a directory under home, running each of these
	home, _ := os.UserHomeDir()
	site := filepath.Join(home, "Sites", "rex-snake")
	short := filepath.Join("~", "Sites", "rex-snake")
	lazygit := rex.BlockInfo{Shell: "fish", Program: "lazygit", Dir: site}
	codex := lazygit
	codex.Program = "codex"
	cases := []struct {
		info                rex.BlockInfo
		title, name, detail string
	}{
		{rex.BlockInfo{Shell: "zsh", Program: "zsh", Idle: true, Dir: site}, "", "zsh", short},
		{lazygit, "lazygit ~/Sites/rex-snake", "Git Changes", short},
		{codex, "Stress-test Snake demo | rex-snake", "Stress-test Snake demo | rex-snake", ""},
		{rex.BlockInfo{Shell: "zsh", Program: "ssh", Args: []string{"ssh", "-p", "22", "box.local"}}, "", "SSH", "box.local"},
		{rex.BlockInfo{Shell: "cmd", Program: "node", Dir: site}, `C:\WINDOWS\system32\cmd.exe - node app.js`, "Node", short},
	}
	p := &Pane{Creator: rex.TerminalCreator}

	for _, c := range cases {
		// when
		// ... the pane labels itself
		p.info, p.title = c.info, c.title
		name, detail := p.label()

		// then
		// ... with the program's name or its title, and the directory
		if name != c.name || detail != c.detail {
			t.Errorf("%+v titled %q: %q, %q; want %q, %q", c.info, c.title, name, detail, c.name, c.detail)
		}
	}

	// when
	// ... a deep directory shortens
	got := shortDir(filepath.FromSlash("/private/tmp/a/b/c/d/e"))

	// then
	// ... to its last two parts
	if want := filepath.FromSlash("…/d/e"); got != want {
		t.Errorf("shortDir %q, want %q", got, want)
	}
}

// TestCloseButtons checks that the close buttons that show under the
// pointer close their tab and pane when pressed and released with a frame
// between: pressing must not hide them.
func TestCloseButtons(t *testing.T) {
	// given
	// ... two tabs on top, their shells started, which changes their labels
	// and so where the buttons are
	a, tt := newTestApp(t)
	prefs.TabStyle = "horizontal"
	t.Cleanup(func() { prefs.TabStyle = "" })
	first := a.tabs[0]
	second := a.newTab(os.TempDir())
	waitFor(t, tt, "both shells", func() bool {
		return first.Focus.info.Shell != "" && second.Focus.info.Shell != "" &&
			second.Focus.term != nil && strings.Contains(second.Focus.term.Text(), testShell.prompt)
	})
	track, ok := tt.Find("Tabs")
	if !ok {
		t.Fatalf("no tab bar; texts %q", tt.Texts())
	}

	// when
	// ... the pointer rests on the first tab, which is named short, then
	// long, which widens it, and at once its Close Tab is pressed and
	// released
	tt.Move(track.X+40, track.Y+track.H/2)
	for _, name := range []string{"A", "A much longer name for the first tab"} {
		a.setTabName(first, name)
		waitFor(t, tt, "the name "+name, func() bool { _, ok := tt.Find(name + " "); return ok })
	}
	closeTab, ok := tt.Find("Close Tab")
	if !ok {
		t.Fatalf("no Close Tab; texts %q", tt.Texts())
	}
	tt.Press(closeTab.X+closeTab.W/2, closeTab.Y+closeTab.H/2)
	tt.Frame()
	tt.Release(closeTab.X+closeTab.W/2, closeTab.Y+closeTab.H/2)
	tt.Frame()

	// then
	// ... the first tab closed
	if len(a.tabs) != 1 || a.tabs[0] == first {
		t.Fatalf("%d tabs after Close Tab, the first left %v", len(a.tabs), a.tabs[0] == first)
	}

	// when
	// ... the pointer rests on an unfocused pane's header and its last
	// button is pressed and released
	a.split(false)
	tt.Frame()
	left := a.tab().panes()[0]
	if a.tab().Focus == left {
		t.Fatal("the first pane has the focus after the split")
	}
	b := left.bounds
	tt.Move(b.X+60, b.Y+headerH/2)
	tt.Frame()
	tt.Press(b.X+b.W-8-13, b.Y+headerH/2)
	tt.Frame()
	tt.Release(b.X+b.W-8-13, b.Y+headerH/2)
	tt.Frame()

	// then
	// ... that pane closed
	if panes := a.tab().panes(); len(panes) != 1 || panes[0] == left {
		t.Fatalf("%d panes after closing the first, it left %v", len(panes), panes[0] == left)
	}
}

// TestPaletteScrolls checks that the palette's list scrolls, its rows out
// of sight taking no room, and that the keys bring the selected row back
// into view.
func TestPaletteScrolls(t *testing.T) {
	// given
	// ... Go to Anything on a tab of 20 panes, scrolled by 120
	registerFonts()
	a := &App{shared: &shared{world: newWorld()}, hostConn: &hostConn{}, session: "s"}
	a.world.sessions = []sessionInfo{{ID: "s", Label: "work"}}
	tab := &Tab{ID: 1}
	leaf := func(i int) *Node {
		p := &Pane{ID: i, Tab: tab, Creator: rex.TerminalCreator, info: rex.BlockInfo{Shell: fmt.Sprintf("shell%02d", i)}}
		p.Node = &Node{Pane: p}
		return p.Node
	}
	tab.Root = leaf(0)
	for i := 1; i < 20; i++ {
		tab.Root = &Node{A: tab.Root, B: leaf(i), Ratio: 0.5}
	}
	a.tabs = []*Tab{tab}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	a.togglePalette(paletteGoTo)
	tt.Frame()
	top, _ := tt.Find("shell00")
	row10, _ := tt.Find("shell10")

	// when
	// ... the list scrolls
	tt.Move(top.X, top.Y+100)
	tt.Scroll(top.X, top.Y+100, 0, 120)
	tt.Frame()

	// then
	// ... its rows move up by as much, the first out of sight
	if got, _ := tt.Find("shell10"); got.Y != row10.Y-120 {
		t.Errorf("shell10 at %v after scrolling, want %v", got.Y, row10.Y-120)
	}
	if got, _ := tt.Find("shell00"); got.H != 0 {
		t.Errorf("shell00 out of sight is %+v", got)
	}

	// when
	// ... Down selects the second row
	tt.Key(0, ui.KeyDown)
	tt.Frame()

	// then
	// ... it is back in view
	if got, _ := tt.Find("shell01"); got.H == 0 {
		t.Errorf("shell01 not in view after Down: %+v", got)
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
	waitFor(t, tt, "the placeholder", func() bool { return tt.HasText("GoRex cannot show com.example.fake blocks.") })

	// then
	// ... the fake block's pane names its creator and has no terminal
	p := a.panes["block:fake"]
	if p == nil || p.term != nil || p.stream != nil {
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
	keepPrefs(t)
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
	// enlarges the client's text and ⇧⌘W closes the window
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
	if len(first.panes()) != 2 || right == left || left != first.panes()[0] || tabs != 2 || afterCtrlTab != 0 || afterCmd2 != 1 || len(a.tabs) != 1 || left.term.Font().Size != size+1 || !closed {
		t.Errorf("%d panes, focus %v then %v, %d tabs then %d, tab %d after ⌃Tab and %d after ⌘2, text size %v from %v, window closed %v",
			len(first.panes()), right, left, tabs, len(a.tabs), afterCtrlTab, afterCmd2, left.term.Font().Size, size, closed)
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
	// Only the line typed: cmd.exe's prompt holds the test's directory, named gorex….
	text := p.term.Text()
	if typed := text[strings.LastIndex(text, testShell.prompt):]; strings.Contains(typed, "x") || tabs != 2 || len(a.tabs) != 2 {
		t.Errorf("screen %q, %d tabs after the sequence, %d at the end", text, tabs, len(a.tabs))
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
	// ... the palette listed it flat, as Rex's lists its commands with nothing typed, found it alone, and it ran from the key, then the palette, in the session
	got, _ := os.ReadFile(ran)
	if listed.group != "" || len(items) != 1 || items[0].keys != keyLabel("ctrl+e") || string(got) != "key true\npalette true\n" {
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
	// Waits for what standin writes after the clear: Windows' console host
	// may send the command line and the clear as one cleared screen.
	first.term.Send([]byte(standinLine(hexStep(clearScreen+"cleared")) + "\r"))
	waitFor(t, tt, "the terminal focused and cleared", func() bool {
		text := first.term.Text()
		return a.focusReq == nil && strings.Contains(text, "cleared") && !strings.Contains(text, "standin")
	})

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

// TestFontSizeWholeClient checks that the font actions size the whole
// client, as Rex's app does, on GoRex's server and on Rex's: every pane
// through the Terminal Font Size setting, reset returning it to its
// default, with no error.
func TestFontSizeWholeClient(t *testing.T) {
	for name, open := range map[string]func(testing.TB) (*App, *ui.Tester){"GoRex": newTestApp, "Rex": newRexTestApp} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... the app with two panes, each showing its shell, the second focused
			keepPrefs(t)
			a, tt := open(t)
			first := a.tab().Focus
			shell := map[string]any{"flavor": rex.ShellFlavor, "options": map[string]any{"shell": "none", "command": []string{testShell.path}, "login": false}}
			if err := a.client.Call("session.new_split", map[string]any{"session_id": a.session, "anchor_id": first.Block, "direction": "horizontal", "side": "after", "focus": true, "layout": map[string]any{"block": shell}}, nil); err != nil {
				t.Fatal(err)
			}
			waitFor(t, tt, "both shells", func() bool {
				ps := a.tab().panes()
				return len(ps) == 2 && a.tab().Focus == ps[1] && ps[0].term != nil && ps[1].term != nil && strings.Contains(ps[1].term.Text(), testShell.prompt)
			})
			second := a.tab().Focus
			run := func(name string) {
				actionNamed(name).run(a, nil)
				tt.Frame()
			}

			// when
			// ... the font is increased twice and decreased once, then reset
			run("client.font.increase")
			run("client.font.increase")
			run("client.font.decrease")
			setting, firstSize, secondSize := prefs.FontSize, first.term.Font().Size, second.term.Font().Size
			run("client.font.reset")

			// then
			// ... the setting and both panes went one point up, then back to the default, with no error
			want := float32(defaultFontSize + 1)
			if a.err != "" || setting != want || firstSize != want || secondSize != want || prefs.FontSize != defaultFontSize || first.term.Font().Size != defaultFontSize || second.term.Font().Size != defaultFontSize {
				t.Errorf("error %q; the setting went to %v, the panes to %v and %v; reset, %v, %v and %v", a.err, setting, firstSize, secondSize, prefs.FontSize, first.term.Font().Size, second.term.Font().Size)
			}
		})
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

// TestPaletteGroups checks that the command palette with nothing typed
// lists GoRex's actions flat in Rex's groups' order, with no headings
// (the user's shot), but those that need arguments.
func TestPaletteGroups(t *testing.T) {
	// given
	// ... an app without tabs, the palette's view, and the palette's titles
	registerFonts()
	a := &App{shared: &shared{}, hostConn: &hostConn{}}
	tt := ui.NewTester(func(c *ui.Context) { a.palette(c, colorsOf(c)) }, 1000, 620)
	groups := []string{"Window", "App", "Session", "Tab", "Pane", "View"}
	want := []string{
		"New Window", "Close Window", "Toggle Full Screen", "Close",
		"Command Palette…", "Change Shortcut…",
		"New Session", "Change Session…", "Next Session", "Previous Session", "Rename Session", "Close Session", "Undo Close",
		"New Tab", "Close Tab", "Rename Tab", "Show Next Tab", "Show Previous Tab",
		"Split Pane Right", "Split Pane Down", "Focus Pane Left", "Focus Pane Right", "Focus Pane Up", "Focus Pane Down",
		"Focus Next Pane", "Focus Previous Pane", "Zoom Pane", "Close Pane", "Balance Splits", "Go to Anything…",
		"Increase Font Size", "Decrease Font Size", "Reset Font Size",
	}

	// when
	// ... the palette opens
	a.togglePalette(paletteActions)
	tt.Frame()

	// then
	// ... it shows the titles in order, and no group's heading
	texts := tt.Texts()
	got := slices.DeleteFunc(texts[:slices.Index(texts, "Reset Font Size")+1], func(s string) bool { return !slices.Contains(want, s) })
	if !slices.Equal(got, want) || slices.ContainsFunc(texts, func(s string) bool { return slices.Contains(groups, s) }) {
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

// TestAppOnRexOtherOwner checks that the app draws a block another
// client owns, at that client's size, as the server's terminal holds it,
// as when Rex's app shows the same pane in a smaller window: what a
// program prints for the server's width wraps where the server's does.
func TestAppOnRexOtherOwner(t *testing.T) {
	// given
	// ... the app on a throwaway Rex showing its shell, and another client that owns the block at 50×10
	a, tt := newRexTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	other := dial(t)
	defer other.Close()
	if err := other.Call("session.attach", map[string]any{"session_id": a.session}, nil); err != nil {
		t.Fatal(err)
	}
	if err := other.Call("session.own_block", map[string]any{"session_id": a.session, "block_ids": []string{p.Block}, "mode": "take"}, nil); err != nil {
		t.Fatal(err)
	}
	block := func(name string, args, out any) error {
		return other.Call(rex.TerminalCreator+"."+name, map[string]any{"session_id": a.session, "block_id": p.Block, "args": args}, out)
	}
	if err := block("resize", map[string]int{"columns": 50, "rows": 10}, nil); err != nil {
		t.Fatal(err)
	}
	var server struct {
		Content string `json:"content"`
	}
	screen := func() string {
		block("format", map[string]any{"trim": true, "unwrap": true}, &server)
		return strings.TrimSpace(server.Content)
	}

	// when
	// ... the shell prints a line longer than the server's 50 columns, then goes back to its row's start
	if err := block("write", map[string]string{"data": standinLine(hexStep(strings.Repeat("0", 60)+"\rB\n")) + "\r"}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "the server's screen", func() bool { return strings.Contains(screen(), "B000") })

	// then
	// ... the app's screen comes to hold what the server's does
	deadline := time.Now().Add(5 * time.Second)
	for strings.TrimSpace(p.term.Text()) != screen() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		tt.Frame()
	}
	if got, want := strings.TrimSpace(p.term.Text()), screen(); got != want {
		t.Errorf("the app shows\n%s\nthe server\n%s", got, want)
	}
}

// TestTakeover checks Rex's takeover, on Rex and on GoRex's server: an
// app showing a block another client sizes says so, with the size the
// terminal has, and a click on that notice takes the block, which then
// has this app's size, while the other app says so in turn.
func TestTakeover(t *testing.T) {
	for name, start := range map[string]func(testing.TB) (*App, *ui.Tester){"rex": newRexTestApp, "gorex": newTestApp} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... an app showing its shell, whose block it owns, and a second app with a smaller window on the same session
			a, tt := start(t)
			p := a.tab().Focus
			waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
			b := newShared(dial(t)).newWindow(a.session)
			bt := ui.NewTester(b.view, 700, 420)
			sized := func(term interface{ Size() (int, int) }) string {
				cols, rows := term.Size()
				return fmt.Sprintf("Sized by another client · %d×%d", cols, rows)
			}
			first := sized(p.term)
			waitFor(t, bt, "the second app's notice", func() bool { tt.Frame(); return bt.HasText(first) })
			q := b.tab().Focus

			// when
			// ... the second app's notice is clicked
			if err := bt.Click(first); err != nil {
				t.Fatal(err)
			}
			waitFor(t, bt, "the first app's notice", func() bool { tt.Frame(); return sized(q.term) != first && tt.HasText(sized(q.term)) })

			// then
			// ... the second app owns the block, at its own size, and shows no notice
			bt.Frame()
			if q.owner != b.client.ID || slices.ContainsFunc(bt.Texts(), func(s string) bool { return strings.HasPrefix(s, "Sized by") }) {
				t.Errorf("owner %q (the second app %q), texts %q", q.owner, b.client.ID, bt.Texts())
			}
		})
	}
}
