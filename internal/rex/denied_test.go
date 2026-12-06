//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestDeniedFolderStartsHome checks that a terminal asked to start in a
// folder the server may not enter starts in the home folder, as Rex's do.
func TestDeniedFolderStartsHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ignores a folder's mode, so none is denied by it")
	}
	// given
	// ... a folder no one may enter, and a block asked to start in it that prints where it is, the test's home resolved
	denied := filepath.Join(t.TempDir(), "denied")
	if err := os.Mkdir(denied, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(denied, 0o700) })
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	home, _ := os.UserHomeDir()
	home, _ = filepath.EvalSymlinks(home)
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", `echo "AT $(pwd)"; sleep 30`}, Dir: denied}}}

	// when
	// ... the block starts
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var screen formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(screen.Content, "AT ") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &screen)
	}

	// then
	// ... it started in the home folder
	if !strings.HasPrefix(screen.Content, "AT "+home) {
		t.Errorf("screen %q, home %s", screen.Content, home)
	}
}
