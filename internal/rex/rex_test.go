//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// testShell is the shell the tests' blocks run, and testWork its working
// directory.
var testShell, testWork = func() (string, string) {
	if runtime.GOOS == "windows" {
		return "cmd.exe", os.TempDir()
	}
	return "/bin/sh", "/tmp"
}()

// localPeer is the kind of a client of the server's socket or pipe.
var localPeer = map[bool]string{false: "peer", true: "windows_peer"}[runtime.GOOS == "windows"]

// serve starts a server in dir and connects to it; the channel gets what
// ServeWith returns. The test must stop the server, which cleanup waits
// for before dir is removed.
func serve(t testing.TB, dir string) (*Client, chan error) {
	t.Helper()
	testHome(t)
	t.Setenv("GOREX_DIR", dir)
	return serveAt(t, dir)
}

// serveAt is serve without GOREX_DIR, for a parallel test: the server's
// directory is dir, and its socket is the one its clients reach.
func serveAt(t testing.TB, dir string) (*Client, chan error) {
	t.Helper()
	return serveWith(t, DefaultOptions(dir))
}

// serveWith starts a server with o and connects to it, as serve does.
func serveWith(t testing.TB, o ServeOptions) (*Client, chan error) {
	t.Helper()
	// Its terminals' SSH agents are in its home's GoRex directory.
	testHome(t)
	if o.Config == "" {
		o.Config = filepath.Join(o.Dir, "init.lua")
	}
	done, returned := make(chan error, 1), make(chan struct{})
	go func() {
		done <- ServeWith(o)
		close(returned)
	}()
	t.Cleanup(func() {
		select {
		case <-returned:
		case <-time.After(15 * time.Second):
			t.Errorf("the server in %s still runs as the test ends", o.Dir)
		}
	})
	// A Windows named pipe is no file to wait for, so dialling is retried.
	c, err := dialSocket(socketIn(o.Dir))
	for i := 0; err != nil && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = dialSocket(socketIn(o.Dir))
	}
	if err != nil {
		t.Fatal(err)
	}
	return c, done
}

// dialSocket connects to the server listening on sock as Dial does.
func dialSocket(sock string) (*Client, error) { return dialApp(socketClient(sock)) }

// bash and perl are the system's, or where FreeBSD's packages put them.
var bash, perl = systemOr("/bin/bash"), systemOr("/usr/bin/perl")

// needBash skips a test that runs an interactive bash where there is none,
// as on Windows.
func needBash(t *testing.T) {
	if _, err := os.Stat(bash); err != nil {
		t.Skip("no bash")
	}
}

func systemOr(path string) string {
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return "/usr/local/bin/" + filepath.Base(path)
}

// testDir makes a directory for the test, removed as it ends. It is in
// /tmp but on Windows, so that a socket's path in it is short enough for
// macOS's sun_path.
func testDir(t testing.TB) string {
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "rex")
	if err != nil {
		t.Fatal(err)
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		testDirs.Store(real, true)
	}
	// And as made, which socketIn names a pipe after: on Windows a short
	// name in TEMP, as RUNNER~1, resolves to its long one.
	testDirs.Store(dir, true)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// testDirs holds the directories testDir made, as made and with
// symlinks resolved.
var testDirs sync.Map

// TestServeLeavesNoDirectory checks that a test's server, stopped as the
// test ends, writes nothing after the test's directory is removed.
func TestServeLeavesNoDirectory(t *testing.T) {
	// given
	// ... a test whose server has a session, stopped as the test ends
	var dir string
	t.Run("server", func(t *testing.T) {
		dir = testDir(t)
		c, _ := serve(t, dir)
		t.Cleanup(func() { c.Shutdown() })
		newSession(t, c, shellBlock())

		// when
		// ... the test ends
	})

	// then
	// ... its directory is gone
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		entries, _ := os.ReadDir(dir)
		t.Errorf("%s is left, with %v: %v", dir, entries, err)
	}
}

// testHome gives the test a home directory of its own, in HOME, so that
// the servers and Rex CLI it runs keep their runtime files there and not
// in the user's, and read no configuration file of the user's; a test
// already given one keeps it.
func testHome(t testing.TB) string {
	t.Helper()
	if home := os.Getenv("HOME"); home != "" {
		if _, ok := testDirs.Load(home); ok {
			return home
		}
	}
	home, err := filepath.EvalSymlinks(testDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// Windows's home is USERPROFILE.
	t.Setenv("USERPROFILE", home)
	// Nor does the configuration file come from elsewhere.
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("REX_CONFIG", "")
	return home
}

// blocksOf returns the blocks of a window of a view, in layout order.
func blocksOf(w WindowView) []string {
	var out []string
	for _, b := range w.Layers[0].Blocks {
		out = append(out, string(b.BlockID))
	}
	return out
}

func shellBlock() *LayoutNode {
	return &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{testShell}, Dir: testWork}}}
}

// TestServer checks a block end to end: its program's output reaches a
// stream, the server tells what runs in it and where, a second client
// gets the output replayed, and the block closes.
func TestServer(t *testing.T) {
	// given
	// ... a server with a shell block, and a line that prints hello (its
	// ... echo, as typed, does not hold the word) and leaves a program running
	typed, program := "echo he''llo; sleep 1\n", "sleep"
	if runtime.GOOS == "windows" {
		typed, program = "echo he^llo & ping -n 3 127.0.0.1 >nul\r", "ping"
	}
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	if err := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil); err != nil {
		t.Fatal(err)
	}
	var w struct {
		BlockIDs []string `json:"block_ids"`
	}
	if err := c.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": shellBlock()}, &w); err != nil || len(w.BlockIDs) == 0 {
		t.Fatalf("new_window %+v %v", w, err)
	}
	block := w.BlockIDs[0]

	// when
	// ... a stream of it is sized and the line typed
	s := c.Stream(sess.ID, block, 80, 24)
	if err := s.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte(typed)); err != nil {
		t.Fatal(err)
	}

	// then
	// ... the stream reads hello
	var out []byte
	buf := make([]byte, 4096)
	for deadline := time.Now().Add(5 * time.Second); !bytes.Contains(out, []byte("hello")) && time.Now().Before(deadline); {
		n, err := s.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			break
		}
	}
	if !bytes.Contains(out, []byte("hello")) {
		t.Fatalf("output %q", out)
	}

	// ... the block runs the program, in the shell's directory
	var info BlockInfo
	found := false
	for deadline := time.Now().Add(5 * time.Second); !found && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		list, err := c.Blocks(sess.ID)
		if err != nil || len(list) != 1 {
			t.Fatalf("list %+v %v", list, err)
		}
		info = list[0]
		found = strings.EqualFold(info.Program, program) && !info.Idle
	}
	t.Logf("info %+v", info)
	if !found {
		t.Errorf("info %+v", info)
	}
	if !strings.HasSuffix(strings.ToLower(info.Dir), strings.ToLower(testWork)) {
		t.Errorf("dir %q", info.Dir)
	}

	// ... a second client gets the output replayed
	s.Close()
	c2, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err := c2.Call("session.attach", map[string]any{"session_id": sess.ID}, nil); err != nil {
		t.Fatal(err)
	}
	s2 := c2.Stream(sess.ID, block, 100, 30)
	if err := s2.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	n, err := s2.Read(buf)
	if err != nil || !bytes.Contains(buf[:n], []byte("hello")) {
		t.Errorf("replay %q %v", buf[:n], err)
	}

	// ... closing the block leaves the session none
	if err := c.Call("block.close", map[string]any{"session_id": sess.ID, "block_id": block}, nil); err != nil {
		t.Fatal(err)
	}
	if list, err := c.Blocks(sess.ID); err != nil || len(list) != 0 {
		t.Errorf("blocks left %+v", list)
	}
}

// TestSessions drives a session's windows and blocks through Rex's
// methods, and checks its events, its errors, and that a new server
// starts it again.
func TestSessions(t *testing.T) {
	dir := testDir(t)
	c, done := serve(t, dir)
	events := make(chan Event, 256)
	c.OnEvent(func(e Event) { events <- e })
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil || sess.ID == "" {
		t.Fatalf("create %+v %v", sess, err)
	}
	sid := sess.ID
	call := func(method string, params map[string]any, out any) {
		t.Helper()
		params["session_id"] = sid
		if err := c.Call(method, params, out); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	view := func() SessionView {
		t.Helper()
		var v SessionView
		call("session.view", map[string]any{}, &v)
		return v
	}
	call("session.attach", map[string]any{}, nil)

	// A window of two blocks, then a split of the second.
	var w1 struct {
		WindowID string   `json:"window_id"`
		BlockIDs []string `json:"block_ids"`
	}
	call("session.new_window", map[string]any{"layout": &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.3, Before: shellBlock(), After: shellBlock()}}}, &w1)
	left, right := w1.BlockIDs[0], w1.BlockIDs[1]
	var sp struct {
		AnchorID string   `json:"anchor_id"`
		BlockIDs []string `json:"block_ids"`
		SplitIDs []string `json:"split_ids"`
	}
	call("session.new_split", map[string]any{"anchor_id": right, "direction": "vertical", "side": "after", "layout": shellBlock(), "focus": true}, &sp)
	below := sp.BlockIDs[0]
	v := view()
	w := v.Windows[0]
	if v.ActiveWindowID != ID(w1.WindowID) || w.FocusedBlockID != ID(below) || w.Label != DefaultWindowLabel(w1.WindowID) {
		t.Fatalf("view %+v window %+v", v, w)
	}
	if got := blocksOf(w); !slices.Equal(got, []string{left, right, below}) {
		t.Fatalf("blocks %v", got)
	}
	layout := w.Layers[0].Layout
	if after := layout.Split.After.Split; after == nil || after.Direction != "vertical" || layout.Split.Ratio != 0.3 {
		t.Fatalf("layout %+v", layout.Split)
	}
	if sp.AnchorID != right || !slices.Equal(sp.SplitIDs, []string{string(layout.Split.After.Split.SplitID)}) {
		t.Fatalf("split %+v", sp)
	}
	if layout.Rect != [4]float64{0, 0, 1, 1} || layout.Split.After.Split.After.Rect != [4]float64{0.3, 0.5, 0.7, 0.5} {
		t.Fatalf("rects %v %v", layout.Rect, layout.Split.After.Split.After.Rect)
	}

	// Focus, zoom and a border's move.
	call("session.focus_block", map[string]any{"block_id": left}, nil)
	var zoomed struct {
		BlockID string `json:"block_id"`
		Zoomed  bool   `json:"zoomed"`
	}
	call("session.zoom_block", map[string]any{}, &zoomed)
	if w := view().Windows[0]; w.FocusedBlockID != ID(left) || w.TiledZoomedBlockID != ID(left) || zoomed.BlockID != left || !zoomed.Zoomed {
		t.Fatalf("focus %s zoom %s, answered %+v", w.FocusedBlockID, w.TiledZoomedBlockID, zoomed)
	}
	call("session.focus_block", map[string]any{"block_id": below}, nil)
	call("session.resize_pane", map[string]any{"direction": "horizontal", "before_block_id": left, "after_block_id": below, "ratio": 0.6}, nil)
	if w := view().Windows[0]; w.TiledZoomedBlockID != "" || w.Layers[0].Layout.Split.Ratio != 0.6 {
		t.Fatalf("zoom %s ratio %v after focusing another block and moving the border", w.TiledZoomedBlockID, w.Layers[0].Layout.Split.Ratio)
	}

	// Closing the focused block gives the focus back to the one before,
	// and its neighbor takes its split's place.
	var closed struct {
		BlockID string `json:"block_id"`
	}
	call("block.close", map[string]any{"block_id": below}, &closed)
	w = view().Windows[0]
	if closed.BlockID != below || w.FocusedBlockID != ID(left) || w.Layers[0].Layout.Split.After.BlockID != ID(right) {
		t.Fatalf("after closing %s: focus %s layout %+v", closed.BlockID, w.FocusedBlockID, w.Layers[0].Layout.Split)
	}

	// A second window, labeled and moved first; a shell that exits closes
	// its block, and the window with it. It is no login program, whose
	// quick exit would keep its block open, as in Rex.
	var w2 struct {
		WindowID string   `json:"window_id"`
		BlockIDs []string `json:"block_ids"`
	}
	quitter, notLogin := shellBlock(), false
	quitter.Block.Options.Login = &notLogin
	call("session.new_window", map[string]any{"layout": quitter}, &w2)
	call("session.set_window_label", map[string]any{"window_id": w2.WindowID, "label": " logs "}, nil)
	call("session.move_window", map[string]any{"window_id": w2.WindowID, "before_window_id": w1.WindowID}, nil)
	v = view()
	if v.ActiveWindowID != ID(w2.WindowID) || v.Windows[0].WindowID != ID(w2.WindowID) || v.Windows[0].Label != "logs" {
		t.Fatalf("second window %+v", v)
	}
	s := c.Stream(sid, w2.BlockIDs[0], 80, 24)
	s.Write([]byte("exit\r\n"))
	deadline := time.Now().Add(5 * time.Second)
	for len(view().Windows) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the window of the shell that exited stays")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if v := view(); v.ActiveWindowID != ID(w1.WindowID) {
		t.Errorf("active %s, not the window left", v.ActiveWindowID)
	}

	// The events came wrapped as Rex's, each change's before its view's,
	// and the blocks it closed after.
	var seen []string
	for len(events) > 0 {
		e := <-events
		var se SessionEvent
		if e.Type != "session_event" || json.Unmarshal(e.Payload, &se) != nil || se.SessionID != sid {
			t.Fatalf("event %s %s", e.Type, e.Payload)
		}
		seen = append(seen, se.Event.Type)
	}
	// Terminal events come as programs run, in no order with the session's.
	seen = slices.DeleteFunc(seen, func(typ string) bool { return typ == "block_event" })
	for _, want := range []string{"block_created", "window_created", "active_window_changed", "session_view_changed", "block_closed", "window_label_changed", "window_closed"} {
		if !slices.Contains(seen, want) {
			t.Errorf("no %s event in %v", want, seen)
		}
	}
	if seen[len(seen)-2] != "session_view_changed" || seen[len(seen)-1] != "block_closed" {
		t.Errorf("last event %s in %v", seen[len(seen)-1], seen)
	}

	// Errors carry Rex's codes and statuses; a field the server does not
	// know is ignored.
	for _, tc := range []struct {
		method string
		params map[string]any
		code   string
		status int
	}{
		{"session.view", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000"}, CodeSessionNotFound, 404},
		{"session.view", map[string]any{"lable": "x"}, CodeBadRequest, 400},
		{"session.view", map[string]any{"session_id": 7}, CodeBadRequest, 400},
		{"block.close", map[string]any{"session_id": sid}, CodeBadRequest, 400},
		{"session.focus_block", map[string]any{"session_id": sid, "block_id": "block:00000000-0000-0000-0000-000000000000"}, CodeNotFound, 404},
		{"session.new_window", map[string]any{"session_id": sid, "layout": &LayoutNode{Block: &LayoutBlock{Flavor: "com.example.nope"}}}, CodeNotFound, 404},
		{"session.nope", map[string]any{}, CodeMethodNotFound, 404},
	} {
		var ae *APIError
		if err := c.Call(tc.method, tc.params, nil); !errors.As(err, &ae) || ae.Code != tc.code || ae.Status != tc.status {
			t.Errorf("%s %v: %v, not %s %d", tc.method, tc.params, err, tc.code, tc.status)
		}
	}
	call("session.view", map[string]any{"lable": "x"}, nil)

	// A new server starts the session again, as it was, with new shells.
	before := view()
	c.Shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, _ = serve(t, dir)
	defer c.Shutdown()
	call("session.attach", map[string]any{}, nil)
	after := view()
	if len(after.Windows) != 1 || !slices.Equal(blocksOf(after.Windows[0]), blocksOf(before.Windows[0])) ||
		after.Windows[0].Layers[0].Layout.Split.Ratio != 0.6 || after.ActiveWindowID != before.ActiveWindowID ||
		after.Windows[0].Layers[0].LayerID != before.Windows[0].Layers[0].LayerID {
		t.Fatalf("after a restart %+v, before %+v", after, before)
	}
	if list, _ := c.Blocks(sid); len(list) != 2 || list[0].Exited {
		t.Errorf("blocks after a restart %+v", list)
	}
}

// TestCreateWithWindows creates sessions with windows to start with: a
// session gets them in order, and a malformed one makes no session.
func TestCreateWithWindows(t *testing.T) {
	// given
	// ... a server
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var created struct {
		SessionID      string `json:"session_id"`
		InitialWindows []struct {
			WindowID string   `json:"window_id"`
			BlockIDs []string `json:"block_ids"`
			Revision uint64   `json:"revision"`
		} `json:"initial_windows"`
	}
	split := &LayoutNode{Split: &LayoutSplit{Direction: "vertical", Before: shellBlock(), After: shellBlock()}}

	// when
	// ... a session is created with a labelled window of a split, and a window of one block
	err := c.Call("session.create", map[string]any{"initial_windows": []map[string]any{
		{"window_label": "build", "layout": split},
		{"layout": shellBlock()},
	}}, &created)
	var v SessionView
	viewErr := c.Call("session.attach", map[string]any{"session_id": created.SessionID}, nil)
	if viewErr == nil {
		viewErr = c.Call("session.view", map[string]any{"session_id": created.SessionID}, &v)
	}

	// then
	// ... the view has both windows in order, the first active and labelled, with the blocks the answer named
	if err != nil || viewErr != nil || len(created.InitialWindows) != 2 || len(v.Windows) != 2 {
		t.Fatalf("created %+v view %+v: %v, %v", created, v, err, viewErr)
	}
	first, second := created.InitialWindows[0], created.InitialWindows[1]
	if v.ActiveWindowID != ID(first.WindowID) || v.Windows[0].Label != "build" || v.Windows[1].WindowID != ID(second.WindowID) {
		t.Errorf("view %+v", v)
	}
	if !slices.Equal(blocksOf(v.Windows[0]), first.BlockIDs) || len(first.BlockIDs) != 2 || !slices.Equal(blocksOf(v.Windows[1]), second.BlockIDs) {
		t.Errorf("blocks %v %v, view %v %v", first.BlockIDs, second.BlockIDs, blocksOf(v.Windows[0]), blocksOf(v.Windows[1]))
	}
	if first.Revision >= second.Revision || second.Revision != v.Revision {
		t.Errorf("revisions %d %d, view %d", first.Revision, second.Revision, v.Revision)
	}

	// when
	// ... a session is asked for with a good window and a malformed one
	err = c.Call("session.create", map[string]any{"initial_windows": []map[string]any{{"layout": shellBlock()}, {"layout": map[string]any{}}}}, nil)

	// then
	// ... it fails with bad_request, and no session or block is added
	var ae *APIError
	var list struct {
		Sessions []json.RawMessage `json:"sessions"`
	}
	c.Call("session.list", map[string]any{}, &list)
	blocks := 0
	for _, id := range list.Sessions {
		var sess struct {
			ID string `json:"session_id"`
		}
		json.Unmarshal(id, &sess)
		c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
		bs, _ := c.Blocks(sess.ID)
		blocks += len(bs)
	}
	if !errors.As(err, &ae) || ae.Code != CodeBadRequest || len(list.Sessions) != 1 || blocks != 3 {
		t.Errorf("%v: %d sessions, %d blocks", err, len(list.Sessions), blocks)
	}
}

// TestBlocksDirAtStart checks that Blocks names a new block's directory
// when asked the moment the block is made, on Rex's server as on GoRex's:
// Rex then describes only the process the terminal started, before it
// runs the block's program, and no foreground.
func TestBlocksDirAtStart(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, and a directory
	dir := testHome(t)
	theirs, err := dialSocket(socketIn(startRex(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	ours, _ := serve(t, testDir(t))
	defer ours.Shutdown()

	// when
	// ... each makes a session whose block starts in the directory, and is asked at once what runs there
	rex, gorex := dirAtStart(t, theirs, dir), dirAtStart(t, ours, dir)

	// then
	// ... both name the directory
	if rex != dir || gorex != dir {
		t.Errorf("Rex %q, GoRex %q, want %q", rex, gorex, dir)
	}
}

// TestBlockArgsOnlyFromThisMachine checks that Blocks names a program's
// arguments only to a client of this machine's own server: Rex's process
// method never sends them, so they are read from this machine's process
// table, which says nothing of a host reached at its endpoint.
func TestBlockArgsOnlyFromThisMachine(t *testing.T) {
	// given
	// ... a server whose block runs the test's shell with an argument
	dir := testDir(t)
	local, _ := serve(t, dir)
	defer local.Shutdown()
	arg := map[bool]string{false: "-s", true: "/q"}[runtime.GOOS == "windows"]
	var created struct {
		SessionID string `json:"session_id"`
	}
	block := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{testShell, arg}, Dir: testWork}}}
	must(t, local, "session.create", map[string]any{"initial_windows": []map[string]any{{"layout": block}}}, &created)
	must(t, local, "session.attach", map[string]any{"session_id": created.SessionID}, nil)

	// ... and a client that reaches it as a remote host, at its endpoint
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	remote, err := DialApp(ctx, Endpoint(socketIn(dir)))
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	must(t, remote, "session.attach", map[string]any{"session_id": created.SessionID}, nil)

	// when
	// ... each asks what runs in the block once the shell runs
	var here []BlockInfo
	for deadline := time.Now().Add(5 * time.Second); (len(here) != 1 || here[0].Shell == "") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		here, _ = local.Blocks(created.SessionID)
	}
	there, err := remote.Blocks(created.SessionID)

	// then
	// ... the local client has the shell's argument, the remote one none
	if len(here) != 1 || !slices.Contains(here[0].Args, arg) {
		t.Errorf("local %+v", here)
	}
	if err != nil || len(there) != 1 || there[0].Shell == "" || there[0].Args != nil {
		t.Errorf("remote %+v: %v", there, err)
	}
}

// dirAtStart makes a session on c whose block runs the test's shell in
// dir, and returns the directory Blocks names for it straight away.
func dirAtStart(t *testing.T, c *Client, dir string) string {
	t.Helper()
	var created struct {
		SessionID string `json:"session_id"`
	}
	block := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{testShell}, Dir: dir}}}
	must(t, c, "session.create", map[string]any{"initial_windows": []map[string]any{{"layout": block}}}, &created)
	must(t, c, "session.attach", map[string]any{"session_id": created.SessionID}, nil)
	list, err := c.Blocks(created.SessionID)
	if err != nil || len(list) != 1 {
		t.Fatalf("blocks %+v: %v", list, err)
	}
	return list[0].Dir
}

// TestHelp checks help.all: it describes every method the server has,
// sorted by name, with how to call it, its schemas and examples.
func TestHelp(t *testing.T) {
	// given
	// ... a server
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()

	// when
	// ... help.all is asked for
	var help HelpAll
	err := c.Call("help.all", map[string]any{}, &help)

	// then
	// ... the methods are sorted and documented, help.all, block.method and session.help without a result's schema, and the audio block's, the fs block's, the onboarding block's, the terminal's and the tunnel's block methods are listed
	undocumented := slices.ContainsFunc(help.Methods, func(m MethodHelp) bool {
		schemas := m.InputSchema != nil && m.OutputSchema != nil && m.RequestExample != "" && m.ResponseExample != ""
		return m.Description == "" || m.Invoke.Method != m.Name || len(m.ValidationNotes) == 0 || schemas == (m.Name == "help.all" || m.Name == "block.method" || m.Name == "session.help")
	})
	sorted := slices.IsSortedFunc(help.Methods, func(a, b MethodHelp) int { return strings.Compare(a.Name, b.Name) })
	callable := 0 // all but the methods of a later revision than the server's
	for name := range methods() {
		if since[name] <= apiRevision {
			callable++
		}
	}
	if err != nil || len(help.Methods) != callable || undocumented || !sorted {
		t.Errorf("help %+v: %v", help, err)
	}
	if len(help.BlockTypes) != 5 || help.BlockTypes[0].Creator != AudioCreator || len(help.BlockTypes[0].Methods) != len(audio.methods()) ||
		help.BlockTypes[1].Creator != FSCreator || len(help.BlockTypes[1].Methods) != len(fsCreator.methods()) ||
		help.BlockTypes[2].Creator != OnboardingCreator || len(help.BlockTypes[2].Methods) != len(onboarding.methods()) ||
		help.BlockTypes[3].Creator != TerminalCreator || len(help.BlockTypes[3].Methods) != len(terminalMethods()) ||
		help.BlockTypes[4].Creator != TunnelCreator || len(help.BlockTypes[4].Methods) != len(tunnel.methods()) {
		t.Errorf("block types %+v", help.BlockTypes)
	}
}

// TestClients checks clients' IDs and labels: attaching names the client,
// labels follow the rules, and the list shows the connected clients in
// the order they connected, by session when asked.
func TestClients(t *testing.T) {
	// given
	// ... a server with a session, and two clients, one attached to it
	c1, _ := serve(t, testDir(t))
	c2, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Shutdown() // c1 closes in the test
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c1.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	type attached struct {
		ClientID string      `json:"client_id"`
		View     SessionView `json:"view"`
	}
	attach := func() attached {
		t.Helper()
		var a attached
		if err := c1.Call("session.attach", map[string]any{"session_id": sess.ID}, &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	type listed struct {
		Clients []struct {
			ID   string `json:"client_id"`
			Info struct {
				Label string `json:"label"`
			} `json:"info"`
			Principal struct {
				Kind string `json:"kind"`
			} `json:"principal"`
			ConnectedAt time.Time `json:"connected_at"`
			SessionIDs  []string  `json:"session_ids"`
		} `json:"clients"`
	}
	list := func(params map[string]any) listed {
		t.Helper()
		var l listed
		if err := c2.Call("client.list", params, &l); err != nil {
			t.Fatal(err)
		}
		return l
	}

	// when
	// ... the first client attaches twice, and the other lists every client
	first := attach()
	if err := c1.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": shellBlock()}, nil); err != nil {
		t.Fatal(err)
	}
	again := attach()
	all := list(map[string]any{})

	// then
	// ... both attaches name the same client, the second with the newer view, and the list has both in the order they connected
	if !strings.HasPrefix(first.ClientID, "client:") || again.ClientID != first.ClientID {
		t.Errorf("client IDs %q, %q", first.ClientID, again.ClientID)
	}
	if first.View.SessionID != ID(sess.ID) || again.View.Revision <= first.View.Revision || len(again.View.Windows) != 1 {
		t.Errorf("views %+v, %+v", first.View, again.View)
	}
	if len(all.Clients) != 2 || all.Clients[0].ID != first.ClientID || all.Clients[1].ID == first.ClientID {
		t.Fatalf("list %+v", all)
	}
	if all.Clients[0].Principal.Kind == "" || all.Clients[0].ConnectedAt.IsZero() || !slices.Equal(all.Clients[0].SessionIDs, []string{sess.ID}) || all.Clients[1].SessionIDs != nil {
		t.Errorf("list %+v", all)
	}

	// when
	// ... the clients take the same label, one padded
	if err := c1.Call("client.set_label", map[string]any{"label": "  studio \t"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c2.Call("client.set_label", map[string]any{"label": "studio"}, nil); err != nil {
		t.Fatal(err)
	}
	all = list(map[string]any{})
	only := list(map[string]any{"session_id": sess.ID})

	// then
	// ... the labels are trimmed and shared, the IDs tell the clients apart, and the session's list has the attached one
	if all.Clients[0].Info.Label != "studio" || all.Clients[1].Info.Label != "studio" || all.Clients[0].ID == all.Clients[1].ID {
		t.Errorf("list %+v", all)
	}
	if len(only.Clients) != 1 || only.Clients[0].ID != first.ClientID {
		t.Errorf("list of the session %+v", only)
	}

	// when
	// ... a label is emptied
	if err := c1.Call("client.set_label", map[string]any{"label": "   "}, nil); err != nil {
		t.Fatal(err)
	}

	// then
	// ... the label is gone
	if got := list(map[string]any{}).Clients[0].Info.Label; got != "" {
		t.Errorf("label %q", got)
	}

	// when
	// ... labels that break a rule are set, and a client_id sent
	raw := func(label string) error {
		return c1.Call("client.set_label", json.RawMessage(label), nil)
	}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"too long", c1.Call("client.set_label", map[string]any{"label": strings.Repeat("é", 33)}, nil), "64 bytes"},
		{"control", c1.Call("client.set_label", map[string]any{"label": "a\x01b"}, nil), "control"},
		{"lone surrogate", raw(`{"label":"a\ud800b"}`), "UTF-8"},
		{"client_id", c1.Call("client.set_label", map[string]any{"label": "x", "client_id": all.Clients[1].ID}, nil), "client_id"},
	}

	// then
	// ... each fails with bad_request, naming the rule, and the label stays unset
	for _, tc := range cases {
		var ae *APIError
		if !errors.As(tc.err, &ae) || ae.Code != CodeBadRequest || !strings.Contains(ae.Msg, tc.want) {
			t.Errorf("%s: %v", tc.name, tc.err)
		}
	}
	if got := list(map[string]any{}).Clients[0].Info.Label; got != "" {
		t.Errorf("label %q after bad ones", got)
	}

	// when
	// ... the first client's connection closes
	c1.Close()
	deadline := time.Now().Add(5 * time.Second)
	for len(list(map[string]any{}).Clients) != 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	// then
	// ... it leaves the list
	if l := list(map[string]any{}); len(l.Clients) != 1 || l.Clients[0].ID == first.ClientID {
		t.Errorf("list %+v", l)
	}
}

// TestRelabel sets and restores the labels of a session and of a block,
// through Rex's methods, and checks that they and the label the server
// chose outlive a restart.
func TestRelabel(t *testing.T) {
	dir := testDir(t)
	c, done := serve(t, dir)
	events := make(chan Event, 256)
	c.OnEvent(func(e Event) { events <- e })
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{"label": "mine"}, &sess); err != nil {
		t.Fatal(err)
	}
	sid := sess.ID
	call := func(method string, params map[string]any) {
		t.Helper()
		params["session_id"] = sid
		if err := c.Call(method, params, nil); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	listed := func() string {
		t.Helper()
		var out struct {
			Sessions []struct {
				ID    string `json:"session_id"`
				Label string `json:"label"`
			} `json:"sessions"`
		}
		if err := c.Call("session.list", map[string]any{}, &out); err != nil || len(out.Sessions) != 1 {
			t.Fatalf("list %+v %v", out, err)
		}
		return out.Sessions[0].Label
	}
	view := func() SessionView {
		t.Helper()
		var v SessionView
		if err := c.Call("session.view", map[string]any{"session_id": sid}, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// sent drains the events heard so far, by type. A call's events are
	// queued before its answer, which the client reads after them; a
	// block's own events come when it sends them, a new shell's first
	// process_changed maybe after the call that made it, so they are left
	// out.
	sent := func() (types []string) {
		t.Helper()
		for len(events) > 0 {
			var se SessionEvent
			json.Unmarshal((<-events).Payload, &se)
			types = append(types, se.Event.Type)
		}
		return slices.DeleteFunc(types, func(typ string) bool { return typ == "block_event" })
	}
	call("session.attach", map[string]any{})
	sent()

	// A new label is trimmed, shown in the list and the view, and sent as
	// its event and then the view's; the same label again sends nothing.
	call("session.set_label", map[string]any{"label": "  work "})
	if v := view(); listed() != "work" || v.Label != "work" {
		t.Fatalf("list %q view %q", listed(), v.Label)
	}
	if got := sent(); !slices.Equal(got, []string{"session_label_changed", "session_view_changed"}) {
		t.Errorf("events %v", got)
	}
	revision := view().Revision
	call("session.set_label", map[string]any{"label": "work"})
	if got := sent(); len(got) != 0 || view().Revision != revision {
		t.Errorf("setting the same label sent %v, revision %d to %d", got, revision, view().Revision)
	}

	// An empty label restores the label the server chose, though the
	// session was created with one of its own; so does a missing one.
	call("session.set_label", map[string]any{"label": " "})
	chosen := listed()
	if chosen == "" || chosen == "mine" || chosen == "work" {
		t.Fatalf("restored label %q", chosen)
	}
	call("session.set_label", map[string]any{"label": "again"})
	call("session.set_label", map[string]any{})
	if listed() != chosen {
		t.Errorf("a missing label restored %q, not %q", listed(), chosen)
	}

	// A new block is labelled after its flavor; clearing its label
	// restores the default made from its ID.
	var w struct {
		BlockIDs []string `json:"block_ids"`
	}
	if err := c.Call("session.new_window", map[string]any{"session_id": sid, "layout": &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Before: shellBlock(), After: shellBlock()}}}, &w); err != nil {
		t.Fatal(err)
	}
	first, second := w.BlockIDs[0], w.BlockIDs[1]
	labels := func() (string, string) {
		t.Helper()
		bs := view().Windows[0].Layers[0].Blocks
		return bs[0].Label, bs[1].Label
	}
	if a, b := labels(); a != "shell" || b != "shell" {
		t.Fatalf("new blocks' labels %q %q", a, b)
	}
	sent()
	call("session.set_block_label", map[string]any{"block_id": first, "label": " build "})
	if a, b := labels(); a != "build" || b != "shell" {
		t.Fatalf("labels %q %q", a, b)
	}
	if got := sent(); !slices.Equal(got, []string{"session_view_changed"}) {
		t.Errorf("events %v", got)
	}
	call("session.set_block_label", map[string]any{"block_id": second, "label": "logs"})
	call("session.set_block_label", map[string]any{"block_id": second})
	if _, b := labels(); b != DefaultBlockLabel(second) || !strings.HasPrefix(b, "Block ") {
		t.Errorf("a missing label restored %q", b)
	}

	// Errors carry Rex's codes.
	split := string(view().Windows[0].Layers[0].Layout.Split.SplitID)
	for _, tc := range []struct {
		method string
		params map[string]any
		code   string
	}{
		{"session.set_label", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000", "label": "x"}, CodeSessionNotFound},
		{"session.set_label", map[string]any{"session_id": sid, "label": strings.Repeat("x", 129)}, CodeBadRequest},
		{"session.set_label", map[string]any{"session_id": sid, "label": "a\tb"}, CodeBadRequest},
		{"session.set_block_label", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000", "block_id": first}, CodeSessionNotFound},
		{"session.set_block_label", map[string]any{"session_id": sid, "label": "x"}, CodeBadRequest},
		{"session.set_block_label", map[string]any{"session_id": sid, "block_id": first, "label": strings.Repeat("x", 129)}, CodeBadRequest},
		{"session.set_block_label", map[string]any{"session_id": sid, "block_id": first, "label": "a\nb"}, CodeBadRequest},
		{"session.set_block_label", map[string]any{"session_id": sid, "block_id": "block:00000000-0000-0000-0000-000000000000", "label": "x"}, CodeNotFound},
		{"session.set_block_label", map[string]any{"session_id": sid, "block_id": split, "label": "x"}, CodeBadRequest},
	} {
		var ae *APIError
		if err := c.Call(tc.method, tc.params, nil); !errors.As(err, &ae) || ae.Code != tc.code {
			t.Errorf("%s %v: %v, not %s", tc.method, tc.params, err, tc.code)
		}
	}
	if a, _ := labels(); a != "build" || listed() != chosen {
		t.Errorf("a failed call changed a label: %q, %q", a, listed())
	}

	// The labels and the chosen one outlive a restart.
	call("session.set_label", map[string]any{"label": "kept"})
	c.Shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, _ = serve(t, dir)
	defer c.Shutdown()
	call("session.attach", map[string]any{})
	if a, _ := labels(); a != "build" || listed() != "kept" {
		t.Fatalf("after a restart: block %q session %q", a, listed())
	}
	call("session.set_label", map[string]any{})
	if listed() != chosen {
		t.Errorf("after a restart an empty label restored %q, not %q", listed(), chosen)
	}
}

func TestNewSessionLabel(t *testing.T) {
	// given
	// ... a session called "mine" that holds a chosen label
	s := &Server{rsessions: []*rsession{{model: sessionModel{Label: "mine"}, chosen: "quiet-meadow"}}}

	// when
	// ... more labels are picked than there are adjective-noun pairs
	seen := map[string]bool{"quiet-meadow": true}
	for range 150 {
		l := s.newSessionLabel()
		if seen[l] {
			t.Fatalf("%q was picked twice", l)
		}
		seen[l] = true
		s.rsessions = append(s.rsessions, &rsession{model: sessionModel{Label: l}, chosen: l})
	}

	// then
	// ... none repeats, and none loops forever
	if len(seen) != 151 {
		t.Errorf("%d distinct labels", len(seen))
	}
}

// TestBlocksListInTheOrderMade checks that blocks made within one
// millisecond list in the order they were made, as Rex's do: Rex's IDs
// rise within a millisecond, and lists, rex forward ls's among them, go
// by ID.
func TestBlocksListInTheOrderMade(t *testing.T) {
	// given
	// ... a session on a GoRex server
	c, _ := serveAt(t, testDir(t))
	defer c.Shutdown()
	var created struct {
		SessionID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{"label": "w"}, &created)
	session := created.SessionID
	must(t, c, "session.attach", map[string]any{"session_id": session}, nil)

	// when
	// ... forty forwards are made one after another, many within a millisecond
	var made []string
	for range 40 {
		var b struct {
			BlockID string `json:"block_id"`
		}
		must(t, c, "session.new_block", map[string]any{"session_id": session, "flavor": DialFlavor, "options": map[string]any{"host": "localhost", "port": 1}}, &b)
		made = append(made, b.BlockID)
	}

	// then
	// ... the session lists them in that order
	var list struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
		} `json:"blocks"`
	}
	must(t, c, "session.list_blocks", map[string]any{"session_id": session}, &list)
	var listed []string
	for _, b := range list.Blocks {
		listed = append(listed, b.BlockID)
	}
	if !slices.Equal(listed, made) {
		t.Errorf("listed\n%v\nmade\n%v", listed, made)
	}
}
