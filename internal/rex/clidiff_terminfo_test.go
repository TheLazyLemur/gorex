//go:build darwin || linux

package rex

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// terminfoCases are unit 2.5's cases for terminfo, each CLI in a home of
// its own, where the ssh the CLIs run reads its configuration alone. What
// each leaves behind is compared as ssh and terminfo read it: the lines of
// the guard and the ssh configuration that are no comment, the Include
// line's comment, which marks it, and the entry's files, by digest.
func terminfoCases() []cliCase {
	var home string
	fresh := func(t *testing.T, _ *Client) {
		dir, err := filepath.EvalSymlinks(testDir(t))
		if err != nil {
			t.Fatal(err)
		}
		home = dir
	}
	in := func(more ...string) func() []string {
		return func() []string { return append([]string{"HOME=" + home}, more...) }
	}
	write := func(name, content string) func(*testing.T, *Client) {
		return func(t *testing.T, _ *Client) {
			p := filepath.Join(home, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	left := func(*testing.T, *Client) string { return terminfoFiles(home) }
	return []cliCase{
		{args: []string{"terminfo", "status"}, setup: fresh, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--dry-run"}, env: in(), check: left},
		{args: []string{"terminfo", "setup", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo", "remove", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "remove", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo", "remove"}, env: in(), check: left},
		{args: []string{"terminfo", "setup", "--entry-only"}, env: in(), check: left},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--entry-only", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "setup"}, env: in(), check: left},
		{args: []string{"terminfo", "setup"}, env: in(), check: left},
		{args: []string{"terminfo", "setup", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, env: in("REX_TERM=xterm-256color")},
		{args: []string{"terminfo", "status", "--json"}, env: in("REX_TERM=xterm-256color")},
		{args: []string{"terminfo", "status", "--json"}, env: in("REX_TERM=auto")},
		{args: []string{"terminfo", "status", "--json"}, env: in("REX_TERM=")},
		// Hosts Rex's rex terminfo host recorded, let through.
		{args: []string{"terminfo", "setup"}, before: write(".config/rex/terminfo-hosts", "fake.test\nb.fake.test\n"), env: in(), check: left},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "remove"}, env: in(), check: left},
		{args: []string{"terminfo", "remove"}, env: in()},
		{args: []string{"terminfo", "remove", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in("REX_TERM=xterm-rex")},
		// An ssh configuration of the account's own, kept below the
		// Include line, and when it goes.
		{args: []string{"terminfo", "setup", "--json"}, before: write(".ssh/config", "Host other\n  User someone\n"), env: in(), check: left},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "remove", "--json"}, env: in(), check: left},
		// One that sets TERM of its own, before the Include line.
		{args: []string{"terminfo", "setup"}, before: write(".ssh/config", "SetEnv TERM=xterm-kitty\n"), env: in(), check: left},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "setup", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--system", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "setup", "--system", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo", "remove", "--system", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "remove", "--system", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo"}, exitOnly: true},
		{args: []string{"terminfo", "bogus"}},
		{args: []string{"terminfo", "show", "extra"}},
		{args: []string{"terminfo", "status", "extra"}},
		{args: []string{"terminfo", "setup", "--bogus"}},
		// Its show is its own entry's source, which TestTerminfoEntry
		// compares.
		{args: []string{"terminfo", "show"}, exitOnly: true},
	}
}

// terminfoFiles is what a home holds of terminfo's, as ssh and terminfo
// read it.
func terminfoFiles(home string) string {
	var b strings.Builder
	for _, f := range []string{".config/rex/ssh_config", ".ssh/config", ".config/rex/terminfo-hosts"} {
		content, err := os.ReadFile(filepath.Join(home, f))
		var kept []string
		for _, l := range strings.Split(string(content), "\n") {
			if !strings.HasPrefix(l, "#") || strings.HasPrefix(l, "# Added by") {
				kept = append(kept, strings.ReplaceAll(l, home, "<home>"))
			}
		}
		fmt.Fprintf(&b, "%s (%v): %q\n", f, err != nil, strings.Join(kept, "\n"))
	}
	for _, f := range []string{"x/xterm-rex", "78/xterm-rex", "r/rex", "72/rex"} {
		content, err := os.ReadFile(filepath.Join(home, ".terminfo", f))
		fmt.Fprintf(&b, "%s (%v): %x\n", f, err != nil, sha256.Sum256(content))
	}
	return b.String()
}

// TestTerminfoEntry checks that GoRex's xterm-rex is Rex's: the same
// names and capabilities, in the same order, each in its own words.
func TestTerminfoEntry(t *testing.T) {
	// given
	// ... a socket neither CLI connects to, to print the entry
	testHome(t)
	sock := filepath.Join(testDir(t), "server.sock")

	// when
	// ... each CLI prints its entry
	rex, _, rexErr := rexCLI(t, sock, "terminfo", "show")
	gorex, _, gorexErr := gorexCLI(t, sock, nil, "", "terminfo", "show")

	// then
	// ... their lines but comments are the same
	if rexErr != nil || gorexErr != nil || uncommented(gorex) != uncommented(rex) {
		t.Errorf("GoRex's entry (%v)\n%s\nRex's (%v)\n%s", gorexErr, uncommented(gorex), rexErr, uncommented(rex))
	}
}

// uncommented is s without its comment lines.
func uncommented(s string) string {
	var kept []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "#") {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

// TestTerminfoAcrossApps checks that one setup serves both apps: Rex's
// CLI finds GoRex's ready, and GoRex's finds Rex's guard current.
func TestTerminfoAcrossApps(t *testing.T) {
	// given
	// ... an account GoRex's CLI set up
	testHome(t)
	sock := filepath.Join(testDir(t), "server.sock")
	if _, stderr, err := gorexCLI(t, sock, nil, "", "terminfo", "setup"); err != nil {
		t.Fatalf("GoRex's setup: %v\n%s", err, stderr)
	}

	// when
	// ... Rex's CLI reports it and sets it up again, writing its own
	// guard, and GoRex's sets it up after
	status, _, statusErr := rexCLI(t, sock, "terminfo", "status", "--json")
	rexSetup, _, rexErr := rexCLI(t, sock, "terminfo", "setup")
	gorexSetup, _, gorexErr := gorexCLI(t, sock, nil, "", "terminfo", "setup")

	// then
	// ... Rex's finds GoRex's entry and guard in effect, and GoRex's
	// finds Rex's guard current
	ready := strings.Contains(status, `"term": "xterm-rex"`) && strings.Contains(rexSetup, "xterm-rex is already installed")
	if statusErr != nil || rexErr != nil || gorexErr != nil || !ready || !strings.Contains(gorexSetup, "the ssh guard is already current") {
		t.Errorf("Rex's status (%v):\n%s\nRex's setup (%v):\n%s\nGoRex's setup after (%v):\n%s", statusErr, status, rexErr, rexSetup, gorexErr, gorexSetup)
	}
}

// TestTerminalType checks that a server started where rex terminfo setup
// made xterm-rex safe gives its terminals that TERM, as Rex's does.
func TestTerminalType(t *testing.T) {
	// given
	// ... an account GoRex's CLI set up, whose ssh reads its home's
	// configuration, and a server started there with a block that prints
	// its TERM
	testHome(t)
	t.Setenv("PATH", sshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, stderr, err := gorexCLI(t, filepath.Join(testDir(t), "server.sock"), nil, "", "terminfo", "setup"); err != nil {
		t.Fatalf("setup: %v\n%s", err, stderr)
	}
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", `echo "TERM=$TERM"; sleep 600`}, Dir: testWork}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... the block's screen is read once it has printed it
	var out formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.Content, "TERM=") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &out)
	}

	// then
	// ... it is xterm-rex
	if got := strings.TrimSpace(out.Content); got != "TERM=xterm-rex" {
		t.Errorf("the block printed %q", got)
	}
}
