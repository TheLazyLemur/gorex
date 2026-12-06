//go:build darwin || linux || windows

package rex

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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
	theirs, err := dialSocket(socketIn(startRex(t, "--no-fs")))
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
	if runtime.GOOS == "windows" {
		t.Skip("on Windows Rex's server removed the staging of the server whose lock the test held, as if it had crashed, and left the crashed one's lock file; how it tells a live server there is unprobed, so the test cannot make one Rex sees as live")
	}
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
