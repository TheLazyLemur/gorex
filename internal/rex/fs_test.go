//go:build darwin || linux

package rex

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/sys/unix"
)

// fsTree makes the files the fs cases copy in dir, each with a fixed
// modification time, so that each server's tar of them is the same.
func fsTree(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "src", "a.txt"), "hi\n")
	writeFile(t, filepath.Join(dir, "src", "sub", "b"), "x\n")
	writeFile(t, filepath.Join(dir, "other", "a.txt"), "other\n")
	writeFile(t, filepath.Join(dir, "dst", "keep"), "kept\n")
	writeFile(t, filepath.Join(dir, "dst", "file"), "a file\n")
	os.Chmod(filepath.Join(dir, "src", "a.txt"), 0o640)
	os.Symlink("a.txt", filepath.Join(dir, "src", "link"))
	if err := syscall.Mkfifo(filepath.Join(dir, "src", "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	ts := []unix.Timespec{unix.NsecToTimespec(when.UnixNano()), unix.NsecToTimespec(when.UnixNano())}
	for _, p := range []string{"src/a.txt", "src/sub/b", "src/link", "src/fifo", "other/a.txt", "src/sub", "src", "other"} {
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, filepath.Join(dir, p), ts, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			t.Fatal(err)
		}
	}
}

// tarListing is a tar's headers and contents, one entry a line, and the
// SHA-256 of its bytes.
func tarListing(raw []byte) string {
	var out strings.Builder
	r := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := r.Next()
		if err != nil {
			if err != io.EOF {
				fmt.Fprintf(&out, "    tar: %v\n", err)
			}
			break
		}
		body, _ := io.ReadAll(r)
		fmt.Fprintf(&out, "    %q %c %o %d %d link=%q uid=%d gid=%d %q %q %v %v %q\n", h.Name, h.Typeflag, h.Mode, h.Size, h.ModTime.UnixNano(), h.Linkname,
			h.Uid, h.Gid, h.Uname, h.Gname, h.Format, h.PAXRecords, body)
	}
	fmt.Fprintf(&out, "    %d bytes, SHA-256 %x\n", len(raw), sha256.Sum256(raw))
	return out.String()
}

// treeListing lists what is below dir: each path, its mode, size,
// modification time, link and contents: a time within the last hour,
// which the copy did not set, is <now>.
func treeListing(dir string) string {
	var lines []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		fi, _ := os.Lstat(p)
		rel, _ := filepath.Rel(dir, p)
		when := fmt.Sprint(fi.ModTime().UnixNano())
		if time.Since(fi.ModTime()) < time.Hour {
			when = "<now>"
		}
		line := fmt.Sprintf("    %s %v %s", rel, fi.Mode(), when)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			line += " -> " + target
		case fi.Mode().IsRegular():
			b, _ := os.ReadFile(p)
			line += fmt.Sprintf(" %q", b)
		}
		lines = append(lines, line)
		return nil
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

// uploadTar is a tar of entries, each a name and a body: a name ending /
// is a directory, and a body starting -> a symbolic link.
func uploadTar(entries ...string) []byte {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	when := time.Date(2025, 5, 6, 7, 8, 9, 987654321, time.UTC)
	for i := 0; i < len(entries); i += 2 {
		name, body := entries[i], entries[i+1]
		h := &tar.Header{Name: name, Mode: 0o644, ModTime: when, Typeflag: tar.TypeReg, Size: int64(len(body)), Format: tar.FormatPAX}
		switch {
		case strings.HasSuffix(name, "/"):
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o750, 0
		case strings.HasPrefix(body, "->"):
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, body[2:], 0
		}
		w.WriteHeader(h)
		if h.Typeflag == tar.TypeReg {
			w.Write([]byte(body))
		}
	}
	w.Close()
	return buf.Bytes()
}

// fsTranscript copies files through an fs block of the server c is
// connected to, in dir, and returns what each step gave, with what
// differs by server replaced.
func fsTranscript(t *testing.T, c *Client, dir string) string {
	t.Helper()
	fsTree(t, dir)
	var log strings.Builder
	var sid struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{"label": "fs"}, &sid)
	must(t, c, "session.attach", map[string]any{"session_id": sid.ID}, nil)
	newBlock := func(params map[string]any) string {
		params["session_id"], params["flavor"] = sid.ID, FSFlavor
		var out struct {
			BlockID string `json:"block_id"`
		}
		err := c.Call("session.new_block", params, &out)
		var ae *APIError
		if errors.As(err, &ae) {
			fmt.Fprintf(&log, "new %v: %s %s\n", params["options"], ae.Code, ae.Msg)
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return out.BlockID
	}
	block := newBlock(map[string]any{"options": map[string]any{"working_dir": dir}, "label": "rex cp"})
	newBlock(map[string]any{"options": map[string]any{"working_dir": filepath.Join(dir, "nosuch")}})
	newBlock(map[string]any{"options": map[string]any{"working_dir": "relative"}})
	newBlock(map[string]any{"options": map[string]any{"working_dir": filepath.Join(dir, "src", "a.txt")}})
	newBlock(map[string]any{"options": map[string]any{"working_dir": "~/nosuch"}})
	newBlock(map[string]any{"options": map[string]any{"working_dir": 1}})
	newBlock(map[string]any{"options": map[string]any{"bogus": 1}})
	plain := newBlock(map[string]any{})
	home := newBlock(map[string]any{"options": map[string]any{"working_dir": "~"}})
	var listed struct {
		Blocks []struct {
			Label     string `json:"label"`
			Creator   string `json:"creator_name"`
			Flavor    string `json:"flavor"`
			Placement string `json:"placement"`
		} `json:"blocks"`
	}
	must(t, c, "session.list_blocks", map[string]any{"session_id": sid.ID}, &listed)
	fmt.Fprintf(&log, "blocks: %+v\n", listed.Blocks)
	ref := func(kind string) string { return kind + ":" + strings.TrimPrefix(newID("x"), "x:") }
	call := func(method string, args map[string]any) map[string]any {
		var out map[string]any
		err := c.Call(FSCreator+"."+method, map[string]any{"session_id": sid.ID, "block_id": block, "args": args}, &out)
		var ae *APIError
		shownArgs := map[string]any{}
		for k, v := range args {
			if k != "ref" {
				shownArgs[k] = v
			}
		}
		a, _ := json.Marshal(shownArgs)
		switch {
		case errors.As(err, &ae):
			fmt.Fprintf(&log, "%s %s: %s %s\n", method, a, ae.Code, ae.Msg)
		case err != nil:
			t.Fatal(err)
		default:
			shown := map[string]any{}
			for k, v := range out {
				shown[k] = v
			}
			shown["ticket"] = "<ticket>"
			b, _ := json.Marshal(shown)
			fmt.Fprintf(&log, "%s %s: %s\n", method, a, b)
		}
		return out
	}
	// stream sends a tar, when there is one, then ends what it sends, and
	// reads the stream to its close.
	stream := func(out map[string]any, send []byte) {
		if out["ticket"] == nil {
			return
		}
		ws, err := openBytes(c, out["ticket"].(string))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if send != nil {
			ws.Write(ctx, websocket.MessageBinary, send)
		}
		ws.Write(ctx, websocket.MessageBinary, nil)
		var got []byte
		ended := false
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				var ce websocket.CloseError
				errors.As(err, &ce)
				fmt.Fprintf(&log, "  stream: ended %t, closed %d %q\n", ended, websocket.CloseStatus(err), ce.Reason)
				break
			}
			ended = len(b) == 0
			got = append(got, b...)
		}
		if len(got) > 0 {
			log.WriteString(tarListing(got))
		}
	}
	download := func(paths any, recursive bool) {
		stream(call("download_begin", map[string]any{"ref": ref("download"), "paths": paths, "recursive": recursive}), nil)
	}
	// homeDownload downloads from the block whose working directory is
	// the home directory.
	homeDownload := func(paths ...string) {
		var out map[string]any
		err := c.Call("block.method", map[string]any{"session_id": sid.ID, "block_id": home, "method": "download_begin", "args": map[string]any{"ref": ref("download"), "paths": paths}}, &out)
		var ae *APIError
		errors.As(err, &ae)
		fmt.Fprintf(&log, "home download %q: %v %v\n", paths, out["entries"], ae)
	}
	upload := func(path string, roots, entries, size int, tarball []byte) {
		stream(call("upload_begin", map[string]any{"ref": ref("upload"), "path": path, "roots": roots, "entries": entries, "size": size}), tarball)
		log.WriteString(treeListing(filepath.Join(dir, "dst")))
	}

	// downloads
	download([]string{"src"}, true)
	download([]string{"src"}, false)
	download([]string{"src/*"}, true)
	download([]string{"src/a.txt", "src/link"}, false)
	download([]string{"src/./sub/", "src//a.txt"}, true)
	download([]string{"src/*.txt", "src/su?"}, true)
	homeDownload("nosuch")
	homeDownload("~/nosuch")
	homeDownload("~")
	homeDownload(dir + "/src/a.txt")
	download([]string{filepath.Join(dir, "src", "sub", "b")}, false)
	download([]string{"src/a.txt", "other/a.txt"}, false)
	download([]string{"nosuch"}, false)
	download([]string{"src/nosuch*"}, false)
	download([]string{"fifo"}, false)
	download([]string{"src/["}, false)
	download([]string{}, false)
	download(nil, false)
	call("download_begin", map[string]any{"ref": "bad", "paths": []string{"src"}})
	call("download_begin", map[string]any{"ref": "download:xyz", "paths": []string{"src"}})
	call("download_begin", map[string]any{"ref": "bad", "paths": []string{}})
	call("download_begin", map[string]any{"ref": "upload:01a24b84-2b1e-7ead-b484-d747e1aa3ada", "paths": []string{"src"}})
	// uploads
	upload("dst", 1, 3, 4, uploadTar("up/", "", "up/f", "file", "up/l", "->f"))
	upload("dst/renamed", 1, 1, 2, uploadTar("one", "1\n"))
	upload("dst/", 1, 1, 2, uploadTar("two", "2\n"))
	upload("dst/up", 1, 2, 3, uploadTar("up/", "", "up/g", "new"))
	upload("dst", 1, 3, 4, uploadTar("up/", "", "up/f", "old", "up/h", "h"))
	upload("dst", 1, 1, 1, uploadTar("up", "x"))
	upload("dst", 2, 2, 2, uploadTar("p", "p", "q", "q"))
	upload("dst", 1, 1, 1, uploadTar("long", "too long"))
	upload("dst", 1, 1, 1, uploadTar("./dot", "d"))
	upload("dst", 1, 1, 1, uploadTar("/abs", "a"))
	upload("dst", 1, 2, 1, uploadTar("d/", "", "elsewhere/x", "x"))
	upload("dst", 1, 1, 0, uploadTar("hard", "->"))
	upload("dst/file", 1, 1, 3, uploadTar("file", "new"))
	upload("dst/new/", 1, 1, 1, uploadTar("x", "x"))
	upload("dst/nosuch/x", 1, 1, 1, uploadTar("x", "x"))
	upload("dst/file/x", 1, 1, 1, uploadTar("x", "x"))
	upload("dst/many", 2, 2, 2, uploadTar("p", "p", "q", "q"))
	upload("dst", 1, 2, 1, uploadTar("file/", "", "file/x", "x"))
	upload("dst", 1, 1, 1, uploadTar("keep", "k", "extra", "e"))
	upload("dst", 1, 1, 5, uploadTar("short", "s"))
	upload("dst", 1, 1, 1, uploadTar("../evil", "e"))
	upload("dst", 1, 1, 1, []byte("not a tar"))
	upload("", 1, 1, 1, uploadTar("dst/top", "t"))
	call("upload_begin", map[string]any{"ref": ref("upload"), "path": "dst", "roots": 0, "entries": 0, "size": 0})
	call("upload_begin", map[string]any{"ref": "bad", "path": "dst", "roots": 1, "entries": 1, "size": 1})
	call("upload_begin", map[string]any{"ref": ref("upload"), "path": "dst", "roots": 1, "entries": 1, "size": -1})
	// the blocks closed
	fmt.Fprintf(&log, "close: %q %q\n", codeOf(c, "block.close", map[string]any{"session_id": sid.ID, "block_id": plain}),
		codeOf(c, "block.close", map[string]any{"session_id": sid.ID, "block_id": block}))

	out := log.String()
	out = strings.ReplaceAll(out, strings.TrimPrefix(block, "block:"), "<block>")
	out = strings.ReplaceAll(out, strings.TrimPrefix(plain, "block:"), "<plain>")
	out = strings.ReplaceAll(out, strings.TrimPrefix(home, "block:"), "<home block>")
	real, _ := filepath.EvalSymlinks(dir)
	out = strings.ReplaceAll(strings.ReplaceAll(out, real, "<dir>"), dir, "<dir>")
	return strings.ReplaceAll(out, os.Getenv("HOME"), "<home>")
}

// TestFiles checks that an fs block copies files as Rex's does (#32):
// session.new_block's options, download_begin's results, errors and
// tars, and upload_begin's, with the files each upload leaves.
func TestFiles(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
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
	// ... the same files go down and up through each one's fs block
	rex := fsTranscript(t, theirs, testDir(t))
	gorex := fsTranscript(t, ours, testDir(t))

	// then
	// ... each server answers, streams and copies the same
	if rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
}

// noFSTranscript lists the creators of the server c is connected to, as
// block_creator.list and help.all give them, and what making an fs block
// there gives.
func noFSTranscript(t *testing.T, c *Client) string {
	t.Helper()
	var listed struct {
		Creators []struct {
			Name string `json:"name"`
		} `json:"creators"`
	}
	must(t, c, "block_creator.list", map[string]any{}, &listed)
	var help struct {
		BlockTypes []struct {
			Creator string `json:"creator"`
		} `json:"block_types"`
	}
	must(t, c, "help.all", map[string]any{}, &help)
	var sid struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{"label": "fs"}, &sid)
	must(t, c, "session.attach", map[string]any{"session_id": sid.ID}, nil)
	var ae *APIError
	errors.As(c.Call("session.new_block", map[string]any{"session_id": sid.ID, "flavor": FSFlavor}, nil), &ae)
	return fmt.Sprintf("creators %+v\nblock types %+v\nnew fs block: %+v\n", listed.Creators, help.BlockTypes, ae)
}

// TestNoFS checks that a server run with --no-fs offers no fs block, as
// Rex's does.
func TestNoFS(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, each without the fs block
	testHome(t)
	theirs, err := dialSocket(filepath.Join(startRex(t, "--no-fs"), "server.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	o := DefaultOptions(testDir(t))
	o.NoFS = true
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// when
	// ... each lists its creators and is asked for an fs block
	rex := noFSTranscript(t, theirs)
	gorex := noFSTranscript(t, ours)

	// then
	// ... each leaves the fs block out alike
	if rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
}

// staleStaging leaves in stateDir what servers that crashed during
// uploads leave of their staging directories in dir, and what a server
// still running keeps, whose lock held stays held.
func staleStaging(t *testing.T, stateDir, dir string) *os.File {
	t.Helper()
	stage := func(name string) string {
		writeFile(t, filepath.Join(dir, name, "f"), "f")
		return filepath.Join(dir, name)
	}
	record := func(server, name, path string) {
		writeFile(t, filepath.Join(stateDir, "fs-staging", server, name), path)
	}
	crashed, live := "12345-00112233445566ff", "999-0123456789abcdef"
	writeFile(t, filepath.Join(stateDir, "fs-staging", ".locks", crashed), "")
	writeFile(t, filepath.Join(stateDir, "fs-staging", ".locks", live), "")
	record(crashed, ".rex-fs-AAAAAAAAAAAAAAAAAAAAAAAAAA", stage(".rex-fs-AAAAAAAAAAAAAAAAAAAAAAAAAA"))
	record(crashed, ".rex-fs-short", stage(".rex-fs-short"))
	record(crashed, ".rex-fs-CCCCCCCCCCCCCCCCCCCCCCCCCC", stage(".rex-fs-EEEEEEEEEEEEEEEEEEEEEEEEEE"))
	record(crashed, "other", stage("other"))
	record(crashed, ".rex-fs-relative", "relative/.rex-fs-relative")
	record("777-aabbccddeeff0011", ".rex-fs-BBBBBBBBBBBBBBBBBBBBBBBBBB", stage(".rex-fs-BBBBBBBBBBBBBBBBBBBBBBBBBB"))
	record("12-ab", ".rex-fs-DDDDDDDDDDDDDDDDDDDDDDDDDD", stage(".rex-fs-DDDDDDDDDDDDDDDDDDDDDDDDDD"))
	record(live, ".rex-fs-LLLLLLLLLLLLLLLLLLLLLLLLLL", stage(".rex-fs-LLLLLLLLLLLLLLLLLLLLLLLLLL"))
	lock, err := os.OpenFile(filepath.Join(stateDir, "fs-staging", ".locks", live), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := LockFile(lock); err != nil {
		t.Fatal(err)
	}
	return lock
}

// TestStaleStaging checks that a server, as it starts, removes the
// staging directories that servers which crashed during uploads
// recorded, and their records, as Rex's does: those a record names by
// its absolute path and its own name, a staging directory's, but not
// those of a server that still runs.
func TestStaleStaging(t *testing.T) {
	// given
	// ... for a throwaway Rex and a GoRex server, a state directory with
	// the records of crashed servers and of one still running
	testHome(t)
	rexState, rexDir := filepath.Join(testDir(t), "state"), testDir(t)
	defer staleStaging(t, rexState, rexDir).Close()
	ourState, ourDir := filepath.Join(testDir(t), "state"), testDir(t)
	defer staleStaging(t, ourState, ourDir).Close()

	// when
	// ... each server starts with that state directory
	startRex(t, "--state-dir", rexState)
	o := DefaultOptions(testDir(t))
	o.StateDir = ourState
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// then
	// ... each leaves the same staging directories and records
	left := func(state, dir string) string {
		return strings.ReplaceAll(treeListing(dir)+treeListing(filepath.Join(state, "fs-staging")), dir, "<dir>")
	}
	if rex, gorex := left(rexState, rexDir), left(ourState, ourDir); rex != gorex {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, gorex)
	}
}
