//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// openBytes opens a rex.data.bytes.v1 data connection with a ticket.
func openBytes(c *Client, ticket string) (*websocket.Conn, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, c.base+"/api/data", &websocket.DialOptions{HTTPClient: c.hc, Subprotocols: []string{bytesProtocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(maxDataMessage)
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{msgHello}, raw...)); err != nil {
		return nil, err
	}
	if _, b, err := ws.Read(ctx); err != nil || len(b) != welcomeSize || b[0] != msgWelcome {
		ws.CloseNow()
		return nil, fmt.Errorf("no welcome: % x %v", b, err)
	}
	return ws, nil
}

// readBytes reads a byte stream to its close: the bytes, whether an empty
// message ended them, and the close's status.
func readBytes(ws *websocket.Conn) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []byte
	ended := false
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			var ce websocket.CloseError
			errors.As(err, &ce)
			return fmt.Sprintf("%q ended %t, closed %d %q", got, ended, websocket.CloseStatus(err), ce.Reason)
		}
		ended = len(b) == 0
		got = append(got, b...)
	}
}

// transferTranscript downloads and uploads files through a terminal of
// the server c is connected to, in dir, and returns what each step gave,
// with what differs by server replaced.
func transferTranscript(t *testing.T, c *Client, dir string) string {
	t.Helper()
	var log strings.Builder
	writeFile(t, filepath.Join(dir, "report.txt"), "report body\n")
	writeFile(t, filepath.Join(dir, "old.txt"), "old\n")
	writeFile(t, filepath.Join(dir, "sub", "x"), "")
	long := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(dir, "old.txt"), long, long)
	// A file whose status changed within the last second has no version,
	// as Chtimes changes it.
	time.Sleep(1100 * time.Millisecond)
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/cat"}, Dir: dir}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	ids := map[string]string{blocks[0]: "<block>"}
	ref := func(kind string) string {
		r := kind + ":" + strings.TrimPrefix(newID("x"), "x:")
		ids[strings.TrimPrefix(r, kind+":")] = fmt.Sprintf("<%s %d>", kind, len(ids))
		return r
	}
	call := func(method string, args map[string]any) map[string]any {
		var out map[string]any
		err := c.Call(TerminalCreator+"."+method, map[string]any{"session_id": sid, "block_id": blocks[0], "args": args}, &out)
		var ae *APIError
		switch {
		case errors.As(err, &ae):
			fmt.Fprintf(&log, "%s %v: %s\n", method, args["path"], ae.Code)
		case err != nil:
			t.Fatal(err)
		default:
			shown := map[string]any{}
			for k, v := range out {
				shown[k] = v
			}
			for _, k := range []string{"ticket", "version", "modified_at"} {
				if shown[k] != nil {
					shown[k] = "<" + k + ">"
				}
			}
			b, _ := json.Marshal(shown)
			fmt.Fprintf(&log, "%s %v: %s\n", method, args["path"], b)
		}
		return out
	}
	stream := func(out map[string]any, send ...string) {
		if out["ticket"] == nil {
			return
		}
		ws, err := openBytes(c, out["ticket"].(string))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, m := range send {
			ws.Write(ctx, websocket.MessageBinary, []byte(m))
		}
		fmt.Fprintf(&log, "  stream: %s\n", readBytes(ws))
	}

	// downloads
	stream(call("download_begin", map[string]any{"ref": ref("download"), "path": "report.txt"}))
	stream(call("download_begin", map[string]any{"ref": ref("download"), "path": filepath.Join(dir, "report.txt")}))
	old := call("download_begin", map[string]any{"ref": ref("download"), "path": "old.txt"})
	call("download_begin", map[string]any{"ref": ref("download"), "path": "old.txt", "if_none_match": old["version"]})
	call("download_begin", map[string]any{"ref": ref("download"), "path": "old.txt", "if_none_match": "stale"})
	call("download_begin", map[string]any{"ref": ref("download"), "path": "nosuch.txt"})
	call("download_begin", map[string]any{"ref": ref("download"), "path": "sub"})
	call("download_begin", map[string]any{"ref": "bad", "path": "report.txt"})
	// uploads: a batch of two, one alone, and ones that break their size
	batch := strings.TrimPrefix(newID("x"), "x:")
	stream(call("upload_begin", map[string]any{"ref": ref("upload"), "name": "a b.txt", "size": 6, "batch": batch, "index": 0, "count": 2}), "first\n", "")
	stream(call("upload_begin", map[string]any{"ref": ref("upload"), "name": "../up/evil.txt", "size": 7, "batch": batch, "index": 1, "count": 2}), "second\n", "")
	stream(call("upload_begin", map[string]any{"ref": ref("upload"), "name": "alone", "size": 0}), "")
	stream(call("upload_begin", map[string]any{"ref": ref("upload"), "name": "long", "size": 2}), "abc", "")
	stream(call("upload_begin", map[string]any{"ref": ref("upload"), "name": "short", "size": 5}), "ab", "")
	call("upload_begin", map[string]any{"ref": ref("upload"), "name": "big", "size": 100<<20 + 1})
	call("upload_begin", map[string]any{"ref": ref("upload"), "name": "b", "size": 1, "batch": "x"})
	call("upload_begin", map[string]any{"ref": "bad", "name": "b", "size": 1})
	var screen formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(screen.Content, "alone") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true, "unwrap": true}}, &screen)
	}
	fmt.Fprintf(&log, "typed: %s\n", screen.Content)

	out := log.String()
	out = regexp.MustCompile(`/\S*/uploads/\d+-[0-9a-f]{16}/`).ReplaceAllString(out, "<uploads>/")
	for id, name := range ids {
		out = strings.ReplaceAll(out, strings.TrimPrefix(id, "block:"), name)
	}
	real, _ := filepath.EvalSymlinks(dir)
	return strings.ReplaceAll(strings.ReplaceAll(out, real, "<dir>"), dir, "<dir>")
}

// TestTransfers checks that a terminal's downloads and uploads go as
// Rex's do (story 112): download_begin's results and errors and the
// stream of a file's bytes, upload_begin's, a batch's files put in place
// and their paths typed once they all arrived, and the 100 MiB a
// terminal takes at most.
func TestTransfers(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, each with a terminal whose program echoes what is typed
	testHome(t)
	rexDir := startRex(t)
	theirs, err := dialSocket(filepath.Join(rexDir, "server.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	ours, _ := serve(t, testDir(t))
	defer ours.Shutdown()

	// when
	// ... the same files go up and down through each
	rex := transferTranscript(t, theirs, testDir(t))
	gorex := transferTranscript(t, ours, testDir(t))

	// then
	// ... each server answers and streams the same
	if rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
}

// smallVolume mounts a new disk of its own with a little more than
// MinUploadFree bytes free, and returns where, or skips without hdiutil.
func smallVolume(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("hdiutil"); err != nil {
		t.Skip("no hdiutil")
	}
	dir := testDir(t)
	image, mnt := filepath.Join(dir, "small.sparseimage"), filepath.Join(dir, "mnt")
	// 2300 MB gives APFS about 44 MB more than MinUploadFree; a sparse
	// image takes only what is written to it.
	if out, err := exec.Command("hdiutil", "create", "-size", "2300m", "-fs", "APFS", "-type", "SPARSE", "-volname", "gorextest", image).CombinedOutput(); err != nil {
		t.Fatalf("hdiutil create: %v %s", err, out)
	}
	if out, err := exec.Command("hdiutil", "attach", "-nobrowse", "-mountpoint", mnt, image).CombinedOutput(); err != nil {
		t.Fatalf("hdiutil attach: %v %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("hdiutil", "detach", "-force", mnt).CombinedOutput(); err != nil {
			t.Errorf("hdiutil detach: %v %s", err, out)
		}
	})
	return mnt
}

// uploadsTranscript reserves uploads in two terminals of the server c
// is connected to, whose uploads go to the disk at mnt, sized by how
// much more than MinUploadFree that disk has free, and returns what
// each upload_begin gave.
func uploadsTranscript(t *testing.T, c *Client, mnt string) string {
	t.Helper()
	free, err := freeBytes(mnt)
	if err != nil {
		t.Fatal(err)
	}
	room := free - MinUploadFree
	if room < 4<<20 || room > MaxUpload {
		t.Fatalf("the volume has %d bytes over MinUploadFree, not a few MB", room)
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/cat"}, Dir: testDir(t)}}}
	var log strings.Builder
	upload := func(sid, block string, size int64, label string) map[string]any {
		var out map[string]any
		err := c.Call(TerminalCreator+".upload_begin", map[string]any{"session_id": sid, "block_id": block, "args": map[string]any{"ref": "upload:" + strings.TrimPrefix(newID("x"), "x:"), "name": "f", "size": size}}, &out)
		var ae *APIError
		switch {
		case errors.As(err, &ae):
			fmt.Fprintf(&log, "%s: %s\n", label, ae.Code)
		case err != nil:
			t.Fatal(err)
		default:
			fmt.Fprintf(&log, "%s: ok\n", label)
		}
		return out
	}
	send := func(out map[string]any, size int64) {
		ws, err := openBytes(c, out["ticket"].(string))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for left := size; left > 0; left -= 32 << 10 {
			ws.Write(ctx, websocket.MessageBinary, make([]byte, min(left, 32<<10)))
		}
		ws.Write(ctx, websocket.MessageBinary, nil)
		fmt.Fprintf(&log, "  stream: %s\n", strings.TrimPrefix(readBytes(ws), `""`))
	}
	one, blocks1 := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": one}, nil)
	two, blocks2 := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": two}, nil)
	upload(one, blocks1[0], room/4, "a quarter")
	upload(one, blocks1[0], room/4, "another quarter")
	upload(one, blocks1[0], room, "all the room left with the quarters reserved")
	upload(one, blocks1[0], 0, "nothing")
	upload(two, blocks2[0], room/2, "half in another terminal")
	upload(two, blocks2[0], room/2-1<<20, "half less 1 MiB more")
	upload(two, blocks2[0], 2<<20, "2 MiB more")
	three, blocks3 := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": three}, nil)
	send(upload(three, blocks3[0], room*2/5, "two fifths, sent"), room*2/5)
	upload(three, blocks3[0], room*2/5, "two fifths more, the first arrived")
	return log.String()
}

// TestUploadsLeaveFreeSpace checks that a terminal takes an upload only
// while the disk its uploads go to keeps MinUploadFree bytes free, with
// the terminal's other uploads yet to arrive counted, as Rex's does.
func TestUploadsLeaveFreeSpace(t *testing.T) {
	// given
	// ... a disk with a few MB more than MinUploadFree free, a throwaway Rex and a GoRex server with their state on it
	testHome(t)
	mnt := smallVolume(t)
	rexDir := startRex(t, "--state-dir", filepath.Join(mnt, "rex"))
	theirs, err := dialSocket(filepath.Join(rexDir, "server.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	o := DefaultOptions(testDir(t))
	o.StateDir = filepath.Join(mnt, "gorex")
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// when
	// ... each server's terminals reserve uploads up to and past the room left
	rex := uploadsTranscript(t, theirs, mnt)
	gorex := uploadsTranscript(t, ours, mnt)

	// then
	// ... each server takes and refuses the same uploads
	if rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
	t.Log(rex)
}
