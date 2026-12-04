//go:build darwin

package rex

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLaunchedEnvironment checks that the server the app starts, run by
// launchd, gives its terminals none of the variables of what started the
// app, as Rex's does however its app was opened.
func TestLaunchedEnvironment(t *testing.T) {
	// given
	// ... a variable in this process's environment, and the server started as the app starts it, under a launchd job named after the test's own socket, as the test binary's TestServeProcess
	dir := testDir(t)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	home := testHome(t)
	t.Setenv("GOREX_DIR", dir)
	t.Setenv("GOREX_SERVE_PROCESS", "1")
	t.Setenv("GOREX_LEAK_PROBE", "from the app")
	label := launchLabel(SocketPath())
	if label == launchLabel(socketIn(filepath.Join(u.HomeDir, "Library", "Application Support", "GoRex"))) {
		t.Fatalf("the test's job would take the installed app's label %s", label)
	}
	saved := launchVars
	launchVars = append(slices.Clone(saved), "GOREX_SERVE_PROCESS")
	t.Cleanup(func() {
		launchVars = saved
		exec.Command("launchctl", "bootout", "gui/"+strconv.Itoa(os.Getuid())+"/"+label).Run()
	})
	if err := launch("-test.run=^TestServeProcess$", "-test.count=1"); err != nil {
		t.Fatal(err)
	}
	c, err := Dial()
	for deadline := time.Now().Add(10 * time.Second); err != nil && time.Now().Before(deadline); c, err = Dial() {
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil {
		b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
		t.Fatalf("the launched server did not answer: %v\n%s", err, b)
	}
	defer c.Shutdown()
	script := `echo "PROBE=$GOREX_LEAK_PROBE"; echo "HOME=$HOME"; echo "PATH=$PATH"; echo END; sleep 600`
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}, Dir: testWork}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... its block's screen is read once it has printed its variables
	var out formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.Content, "END") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &out)
	}

	// then
	// ... the block has no variable of the app's but the home, and the PATH Rex's server has
	want := "PROBE=\nHOME=" + home + "\nPATH=" + launchPath + "\nEND"
	if got := strings.TrimSpace(out.Content); got != want {
		t.Errorf("the block's environment\n%s\nwant\n%s", got, want)
	}
}
