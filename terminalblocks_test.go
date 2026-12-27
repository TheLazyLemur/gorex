//go:build darwin || freebsd || linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// pluginHost is an app whose server has internal/rex's testdata/blocks as
// a plugin: log is what the plugin was sent, conf what configures it.
type pluginHost struct {
	t    *testing.T
	a    *App
	tt   *ui.Tester
	log  string
	conf string
}

func newPluginHost(t *testing.T) *pluginHost {
	t.Helper()
	// Built before the test's home is another, where go would have nothing.
	bin := filepath.Join(t.TempDir(), "blocks")
	if out, err := exec.Command("go", "build", "-o", bin, "gorex/internal/rex/testdata/blocks").CombinedOutput(); err != nil {
		t.Fatalf("building blocks: %v\n%s", err, out)
	}
	h := &pluginHost{t: t}
	h.a, h.tt = newConfiguredApp(t, func(dir string) string {
		h.log = filepath.Join(dir, "log")
		h.conf = fmt.Sprintf(`rex.plugin{ name = "probe", command = { %q, %q } }`, bin, h.log)
		return h.conf
	})
	waitFor(t, h.tt, "the plugin", func() bool {
		var out json.RawMessage
		h.a.client.Call("block_creator.list", map[string]any{}, &out)
		return strings.Contains(string(out), "com.example.probe")
	})
	return h
}

// order has the plugin do something in place of answering a message.
func (h *pluginHost) order(message, what string) {
	b, _ := json.Marshal(map[string]string{message: what})
	if err := os.WriteFile(h.log+".orders", b, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

// configure gives the server another configuration file.
func (h *pluginHost) configure(lua string) {
	h.t.Helper()
	if err := os.WriteFile(os.Getenv("REX_CONFIG"), []byte(lua), 0o644); err != nil {
		h.t.Fatal(err)
	}
	if err := h.a.client.Call("server.config_reload", map[string]any{}, nil); err != nil {
		h.t.Fatal(err)
	}
}

// call calls a method of a pane's block that the test does not wait for.
func (h *pluginHost) call(p *Pane, method string, args any) {
	c, in := h.a.client, map[string]any{"session_id": h.a.session, "block_id": p.Block, "method": method, "args": args}
	go c.Call("block.method", in, nil)
}

// read waits until the plugin was sent something with s in it.
func (h *pluginHost) read(s string) {
	h.t.Helper()
	waitFor(h.t, h.tt, "the plugin to read "+s, func() bool {
		b, _ := os.ReadFile(h.log)
		return strings.Contains(string(b), s)
	})
}

// screen opens a pane of the plugin's that draws, and waits for its first
// line, the size it was started with.
func (h *pluginHost) screen() *Pane {
	h.t.Helper()
	p := addBlock(h.t, h.a, "com.example.probe.screen", map[string]any{})
	waitFor(h.t, h.tt, "the plugin's terminal", func() bool { return p.term != nil && strings.Contains(p.term.Text(), "x") })
	h.tt.Frame()
	return p
}

// addBlock splits the focused pane to its right, for a block of a flavor.
func addBlock(t *testing.T, a *App, flavor string, options map[string]any) *Pane {
	t.Helper()
	if err := a.call("session.new_split", map[string]any{"anchor_id": a.tab().Focus.Block, "direction": "horizontal", "side": "after", "focus": true,
		"layout": map[string]any{"block": map[string]any{"flavor": flavor, "options": options}}}, nil); err != nil {
		t.Fatal(err)
	}
	a.sync()
	return a.tab().Focus
}

// TestPluginPane checks that the terminal of a plugin's block works in its
// pane as a shell's does: it draws and names the pane, takes keys, clicks,
// pastes, the theme and sizes, and find, copy mode and the font size work.
func TestPluginPane(t *testing.T) {
	// given
	// ... a plugin's block that asks for the mouse, and prints a title and
	// words
	keepPrefs(t)
	h := newPluginHost(t)
	a, tt := h.a, h.tt
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil })
	p := h.screen()
	h.call(p, "print", map[string]any{"data": "\033]2;Probe's title\a\033[?1000h\033[?1006halpha beta gamma\r\nalpha"})
	waitFor(t, tt, "the words", func() bool { return strings.Contains(p.term.Text(), "gamma\nalpha") })
	waitFor(t, tt, "the title", func() bool { return tt.HasText("Probe's title") })

	// when
	// ... a key is typed, the pane clicked, text pasted, a word found, one
	// copied in copy mode, the font made larger, and the pane split and
	// zoomed
	tt.Type("k")
	h.read(`"\"k\""`)
	tt.ClickAt(p.bounds.X+p.bounds.W/2, p.bounds.Y+p.bounds.H/2)
	h.read(`[\u003c0;`) // the log is JSON
	p.term.Paste("pasted")
	h.read("pasted")
	run(a, "client.find.open", nil)
	tt.Frame()
	tt.Frame()
	tt.Type("alpha")
	tt.Frame()
	found := len(a.find.matches)
	a.closeFind()
	a.refocus()
	tt.Frame()
	run(a, "pane.copy_mode.enter", nil)
	tt.Frame()
	for _, k := range []ui.Key{ui.KeyK, ui.Key0, ui.KeyW, ui.KeyV, ui.KeyE, ui.KeyY} {
		tt.Key(0, k)
		tt.Frame()
	}
	copied := tt.Clipboard()
	cols, rows := p.term.Size()
	a.split(true)
	waitFor(t, tt, "half the rows", func() bool { _, r := p.term.Size(); return r < rows*2/3 })
	a.focus(p)
	a.toggleZoom()
	waitFor(t, tt, "the whole window", func() bool { c, _ := p.term.Size(); return c > cols*3/2 })
	cols, _ = p.term.Size()
	for range 10 {
		a.sizeFont(1)
	}

	// then
	// ... all of it worked, and the plugin was told the last size
	waitFor(t, tt, "fewer columns", func() bool { c, _ := p.term.Size(); return c < cols*3/4 })
	c, r := p.term.Size()
	h.read(fmt.Sprintf(`"resize":[%d,%d`, c, r))
	if found != 2 || copied != "beta" {
		t.Errorf("%d matches, copied %q", found, copied)
	}
}

// TestPluginPaneAway checks that a pane whose plugin crashes stays, with
// the server's reason in place of its terminal and the find bar and copy
// mode put away, holds up no other pane, and gets its terminal and the
// keyboard back by itself.
func TestPluginPaneAway(t *testing.T) {
	// given
	// ... a plugin's block beside a shell, in copy mode with the find bar
	// open
	h := newPluginHost(t)
	a, tt := h.a, h.tt
	shell := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return strings.Contains(shell.term.Text(), testShell.prompt) })
	p := h.screen()
	a.enterCopyMode()
	a.copySearch(map[string]any{"direction": "forward"})
	tt.Frame()

	// when
	// ... the plugin crashes, then comes back
	h.order("block.call say", "exit")
	h.call(p, "say", map[string]any{})
	waitFor(t, tt, "the reason", func() bool { return tt.HasText("the plugin crashed") })
	attached, copying, finding := p.term != nil, a.copy != nil, a.find != nil
	shell.term.Send([]byte(testShell.say("still here") + "\r"))
	waitFor(t, tt, "the shell's answer", func() bool { return strings.Contains(shell.term.Text(), "\nstill here") })
	waitFor(t, tt, "the terminal", func() bool { return p.term != nil && a.focusReq == nil })
	tt.Type("k")
	h.read(`"\"k\""`)

	// then
	// ... nothing of the terminal was left meanwhile, and the reason went
	if attached || copying || finding || p.closed || tt.HasText("the plugin crashed") {
		t.Errorf("attached %v, copy mode %v, find bar %v, closed %v, texts %q", attached, copying, finding, p.closed, tt.Texts())
	}
}

// TestPluginPaneOpenedAway checks that a window that opens on a block whose
// plugin is gone shows why, holding the focus and the keys typed, and draws
// the block once the plugin is there, with the keyboard even when the
// window was in the background as it came back.
func TestPluginPaneOpenedAway(t *testing.T) {
	// given
	// ... a plugin's block, whose plugin is then taken out of the
	// configuration, and the window letting go of the session
	h := newPluginHost(t)
	a, tt := h.a, h.tt
	shell := a.tab().Focus.Block
	block, session := h.screen().Block, a.session
	h.configure("")
	waitFor(t, tt, "the reason", func() bool { return a.panes[block].away != nil })
	a.forget()

	// when
	// ... the window shows the session again, Tab and more are typed, and
	// the plugin is back while another window has the keyboard
	a.showSession(session)
	tt.Frame()
	tt.Frame()
	p := a.panes[block]
	why := p.away
	shown := why != nil && tt.HasText(why.Message)
	tt.Key(0, ui.KeyTab)
	tt.Type("stray")
	tt.Frame()
	focused := a.tab().Focus == p
	tt.SetFocused(false)
	h.configure(h.conf)
	waitFor(t, tt, "the terminal", func() bool { return p.term != nil && strings.Contains(p.term.Text(), "x") })
	tt.SetFocused(true)
	tt.Type("k")
	h.read(`"\"k\""`)

	// then
	// ... it showed the reason first, and no other pane got the keys
	text := a.panes[shell].term.Text()
	if !shown || !focused || strings.Contains(text, "stray") {
		t.Errorf("availability %+v, focused %v, shown %v, the shell beside it %q", why, focused, shown, text)
	}
}

// TestPluginPaneTitle checks that the title a plugin's block had before the
// app looked at it names its pane and its tab in the sidebar.
func TestPluginPaneTitle(t *testing.T) {
	// given
	// ... a plugin's block with a title
	h := newPluginHost(t)
	a, tt := h.a, h.tt
	p, session := h.screen(), a.session
	h.call(p, "print", map[string]any{"data": "\033]2;Probe's title\a"})
	waitFor(t, tt, "the title", func() bool { return tt.HasText("Probe's title") })

	// when
	// ... the app forgets all it knows of the session, and reads it again
	a.forget()
	a.world.forgetHost(a.hostConn)
	a.showSession(session)
	a.refreshView(a.hostConn, session)

	// then
	// ... the pane and the sidebar have the title
	waitFor(t, tt, "the pane's title", func() bool { name, _ := a.panes[p.Block].label(); return name == "Probe's title" })
	waitFor(t, tt, "the sidebar's title", func() bool {
		a.world.mu.Lock()
		defer a.world.mu.Unlock()
		return a.world.titles[p.Block] == "Probe's title"
	})
}

// TestPluginPaneHangs checks that a plugin that answers nothing holds up
// neither the window nor the closing of its panes, with a terminal or
// without.
func TestPluginPaneHangs(t *testing.T) {
	// given
	// ... a pane that draws and one that has nothing to draw, whose plugin
	// then hangs
	keepPrefs(t)
	h := newPluginHost(t)
	a, tt := h.a, h.tt
	p := h.screen()
	page := addBlock(t, a, "com.example.probe.page", map[string]any{})
	waitFor(t, tt, "the placeholder", func() bool { return tt.HasText("GoRex cannot show com.example.probe blocks.") })
	h.order("block.call say", "hang")
	h.call(p, "say", map[string]any{})
	h.read(`"method":"say"`)

	// when
	// ... the drawn pane is typed into and resized, the theme changes and
	// both close, the second with nothing to undo
	began := time.Now()
	a.focus(p)
	a.focusReq = p
	tt.Frame()
	tt.Type("k")
	a.toggleZoom()
	tt.SetDark(true)
	tt.Frame()
	a.endPane(p)
	prefs.UndoLimit = new(float64) // Off: closed for good
	a.endPane(page)
	tt.Frame()

	// then
	// ... at once
	if took := time.Since(began); took > time.Second || len(a.tab().panes()) != 1 {
		t.Errorf("took %v, %d panes left", took, len(a.tab().panes()))
	}
}

// TestCloseConfirmationUndo checks that with the Time limit Off, a block of
// another creator's can still be undone for the second its close may take,
// whatever Confirm before closing says.
func TestCloseConfirmationUndo(t *testing.T) {
	// given
	// ... the undo times of the closes sent, none to undo for a shell's
	keepPrefs(t)
	prefs.UndoLimit = new(float64)
	secs := make(chan int, 3)
	guard := rex.CheckCall
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		if method == "block.close" {
			var in struct {
				Secs int `json:"undoable_for_secs"`
			}
			json.Unmarshal(params, &in)
			secs <- in.Secs
		}
		return guard(c, method, params)
	}
	t.Cleanup(func() { rex.CheckCall = guard })
	h := newPluginHost(t)

	// when
	// ... a plugin's pane closes with each choice, confirmed as the
	// shortcut does where it asks
	var got []int
	var asked []bool
	for _, choice := range []string{"never", "automatic", "always"} {
		p := h.screen()
		prefs.CloseConfirm = choice
		h.a.closePane(p)
		h.tt.Frame()
		h.tt.Frame()
		asked = append(asked, h.a.asking != nil)
		time.Sleep(readTime)
		h.a.closeAgain(false)
		waitFor(t, h.tt, "the pane to close", func() bool { return h.a.panes[p.Block] == nil })
		got = append(got, <-secs)
	}

	// then
	// ... only Always asked, and each close can be undone for a second
	if !slices.Equal(got, []int{1, 1, 1}) || !slices.Equal(asked, []bool{false, false, true}) {
		t.Errorf("undoable for %v s, asked %v", got, asked)
	}
}

// TestTerminalsAskNothing checks that a shell's pane asks nothing of what
// its block has, as every terminal does.
func TestTerminalsAskNothing(t *testing.T) {
	// given
	// ... a count of the calls that ask
	var asked atomic.Int32
	guard := rex.CheckCall
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		if method == "session.describe_block" {
			asked.Add(1)
		}
		return guard(c, method, params)
	}
	t.Cleanup(func() { rex.CheckCall = guard })

	// when
	// ... an app opens a session, and splits its pane
	a, tt := newTestApp(t)
	first := a.tab().Focus
	attached := first.term != nil
	a.split(false)
	second := a.tab().Focus
	attached = attached && second.term != nil
	waitFor(t, tt, "the shells", func() bool {
		return strings.Contains(first.term.Text(), testShell.prompt) && strings.Contains(second.term.Text(), testShell.prompt)
	})

	// then
	// ... each had its terminal at once, and nothing was asked
	if n := asked.Load(); n != 0 || !attached {
		t.Errorf("asked %d times, attached at once %v", n, attached)
	}
}

// TestRexBrowserAndViewer runs the app on a real Rex, whose file browser
// and file viewer are blocks of other creators than the terminal's: it
// goes down the browser's list, opens a file in the viewer with Return,
// makes the viewer smaller and closes it with its own key, while a block
// of the browser's creator that draws nothing keeps the placeholder.
func TestRexBrowserAndViewer(t *testing.T) {
	// given
	// ... Rex's browser on a folder of two files, and its file system block
	a, tt := newRexTestApp(t)
	dir := filepath.Join(os.Getenv("GOREX_DIR"), "files")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"a.txt": "first file\n", "b.txt": "second file\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	addBlock(t, a, "com.superlogical.fs.fs", map[string]any{"working_dir": dir})
	waitFor(t, tt, "the placeholder", func() bool { return tt.HasText("GoRex cannot show com.superlogical.fs blocks.") })
	browser := addBlock(t, a, "com.superlogical.fs.browser", map[string]any{"working_dir": dir})
	waitFor(t, tt, "the files", func() bool { return browser.term != nil && strings.Contains(browser.term.Text(), "b.txt") })
	waitFor(t, tt, "the title", func() bool { name, _ := browser.label(); return strings.HasSuffix(name, "/files") })
	tt.Frame()

	// when
	// ... the second file is opened, its pane split, and q pressed in it
	tt.Key(0, ui.KeyDown)
	waitFor(t, tt, "the second file", func() bool { return strings.Contains(browser.term.Text(), "2/2") })
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the viewer", func() bool { return a.tab().Focus != browser && a.tab().Focus.term != nil })
	viewer := a.tab().Focus
	waitFor(t, tt, "the file", func() bool { return strings.Contains(viewer.term.Text(), "second file") })
	waitFor(t, tt, "its title", func() bool { name, _ := viewer.label(); return name == "b.txt" })
	cols, _ := viewer.term.Size()
	a.split(false)
	waitFor(t, tt, "the smaller viewer", func() bool { c, _ := viewer.term.Size(); return c < cols*2/3 })
	a.focus(viewer)
	a.focusReq = viewer
	tt.Frame()
	tt.Frame()
	tt.Type("q")

	// then
	// ... the viewer's pane closes, and the browser's stays
	waitFor(t, tt, "the viewer to close", func() bool { return viewer.closed })
	if browser.closed || browser.term == nil {
		t.Errorf("the browser closed %v, texts %q", browser.closed, tt.Texts())
	}
}

// TestRexBrowserSplitFolder checks that a split from Rex's file browser,
// which runs no process and says its folder in pwd and pwd_changed, opens
// in the folder the browser shows. It opened in the home folder.
func TestRexBrowserSplitFolder(t *testing.T) {
	// given
	// ... Rex's browser on a folder with one in it, shown by a window that was not there as it opened
	a, tt := newRexTestApp(t)
	dir := filepath.Join(os.Getenv("GOREX_DIR"), "fi les")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	block, session := addBlock(t, a, "com.superlogical.fs.browser", map[string]any{"working_dir": dir}).Block, a.session
	waitFor(t, tt, "the browser", func() bool { p := a.panes[block]; return p.term != nil && strings.Contains(p.term.Text(), "sub") })
	a.forget()
	a.showSession(session)
	waitFor(t, tt, "the browser again", func() bool { p := a.panes[block]; return p.term != nil && strings.Contains(p.term.Text(), "sub") })
	browser := a.panes[block]
	waitFor(t, tt, "its folder", func() bool { return browser.folder != "" })

	// when
	// ... its pane is split, it goes to the folder in it, and is split again
	a.split(false)
	first := a.tab().Focus
	a.focus(browser)
	a.focusReq = browser
	tt.Frame()
	tt.Frame()
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the folder in it", func() bool { return strings.HasSuffix(browser.folder, "/sub") })
	a.split(false)
	second := a.tab().Focus

	// then
	// ... the first shell is in the first folder and the second in the other
	waitFor(t, tt, "the shells", func() bool { return first.info.Dir != "" && second.info.Dir != "" })
	if first.info.Dir != dir || second.info.Dir != filepath.Join(dir, "sub") {
		t.Errorf("the splits opened in %q and %q, want %q and its sub", first.info.Dir, second.info.Dir, dir)
	}
}
