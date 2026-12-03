//go:build darwin || linux

package rex

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRexVariables checks that a terminal's Rex variables name GoRex's own
// server, not the Rex the server was started from.
func TestRexVariables(t *testing.T) {
	// given
	// ... a GoRex server started from inside a Rex terminal, and a block that prints its Rex variables
	t.Setenv("REX_SERVER", "unix:///elsewhere/rex/server.sock")
	t.Setenv("REX_SESSION", "session:rex")
	t.Setenv("REX_CLIENT", "client:rex")
	t.Setenv("REX_BIN_DIR", "/elsewhere/rex/bin")
	dir := testDir(t)
	c, _ := serve(t, dir)
	defer c.Shutdown()
	script := `env | grep '^REX_' | sort; echo END; sleep 600`
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Command: []string{"/bin/sh", "-c", script}, Dir: testWork}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... the block's screen is read once it has printed them
	var out formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.Content, "END") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &out)
	}

	// then
	// ... only REX_BLOCK and REX_SERVER are set, REX_SERVER naming GoRex's socket as a unix:// URL
	sock := "unix://" + (&url.URL{Path: filepath.Join(dir, "server.sock")}).EscapedPath()
	want := "REX_BLOCK=" + blocks[0] + "\nREX_SERVER=" + sock + "\nEND"
	if got := strings.TrimSpace(out.Content); got != want {
		t.Errorf("variables\n%s\nwant\n%s", got, want)
	}
}
