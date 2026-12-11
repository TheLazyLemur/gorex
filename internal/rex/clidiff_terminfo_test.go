//go:build darwin || freebsd || linux || windows

package rex

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gorex/internal/fakessh"
)

// terminfoCases are unit 2.5's cases for terminfo, each CLI in a home of
// its own, where the ssh the CLIs run reads its configuration alone. What
// each leaves behind is compared as ssh and terminfo read it: the lines of
// the guard and the ssh configuration that are no comment, the Include
// line's comment, which marks it, and the entry's files, by digest. The
// host cases reach, through fakessh's ssh, a remote home of their own.
func terminfoCases() []cliCase {
	var home, remote, sshPath string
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
	// noSSH has the CLIs find no ssh on PATH.
	noSSH := func() []string { return []string{"HOME=" + home, "PATH=" + home} }
	// guardUnwritable starts a home afresh, where the guard cannot be
	// written.
	guardUnwritable := func(t *testing.T, c *Client) {
		fresh(t, c)
		dir := filepath.Join(home, ".config", "rex")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	// remoteHost starts a home afresh, with an ssh that reaches a remote
	// home of its own.
	remoteHost := func(t *testing.T, c *Client) {
		fresh(t, c)
		dir := testDir(t)
		remote = testDir(t)
		script, err := fakessh.Script(remote, filepath.Join(dir, "ssh.log"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		resolved, _ := filepath.EvalSymlinks(dir)
		fakeSSHDirs.Store(resolved, true)
		sshPath = "PATH=" + pathOf(dir)
	}
	viaSSH := func() []string { return []string{"HOME=" + home, sshPath} }
	// tic is the remote's tic, ending with status.
	tic := func(status int) func(*testing.T, *Client) {
		return func(t *testing.T, _ *Client) {
			p := filepath.Join(remote, "fakebin", "tic")
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(fmt.Sprintf("#!/bin/sh\necho tic failed >&2\nexit %d\n", status)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	bothLeft := func(*testing.T, *Client) string { return terminfoFiles(home) + remoteEntries(remote) }
	// externalGuard starts a home afresh, whose ssh configuration includes
	// a guard of its own, as home-manager's module writes one.
	externalGuard := func(t *testing.T, c *Client) {
		fresh(t, c)
		write("hm/ssh_config", "Match exec \"/bin/sh -c '[ x$TERM = xxterm-rex ]'\"\n    SetEnv TERM=xterm-256color\n")(t, c)
		write(".ssh/config", fmt.Sprintf("Include %q\n", filepath.Join(home, "hm", "ssh_config")))(t, c)
	}
	// includeNotFirst rewrites the ssh configuration with the Include line
	// of the guard below a setting of the account's own.
	includeNotFirst := func(t *testing.T, c *Client) {
		write(".ssh/config", fmt.Sprintf("Host other\n  User someone\n\nInclude %q\n", filepath.Join(home, ".config", "rex", "ssh_config")))(t, c)
	}
	// includeFirstThenSetEnv has a setting of the account's own below it.
	includeFirstThenSetEnv := func(t *testing.T, c *Client) {
		write(".ssh/config", fmt.Sprintf("Include %q\nSetEnv TERM=xterm-256color\n", filepath.Join(home, ".config", "rex", "ssh_config")))(t, c)
	}
	cases := []cliCase{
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
		{args: []string{"terminfo", "status"}, env: in("REX_TERM=xterm-256color")},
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
		// No ssh client to ask, in a home afresh.
		{args: []string{"terminfo", "status"}, setup: fresh, env: noSSH},
		{args: []string{"terminfo", "status", "--json"}, env: noSSH},
		{args: []string{"terminfo", "setup", "--entry-only"}, env: noSSH},
		{args: []string{"terminfo", "status"}, env: noSSH},
		{args: []string{"terminfo", "status", "--json"}, env: noSSH},
		{args: []string{"terminfo", "setup"}, env: noSSH, check: left},
		{args: []string{"terminfo", "setup", "--json"}, env: noSSH},
		{args: []string{"terminfo", "status"}, before: write(".config/rex/terminfo-hosts", "fake.test\n"), env: noSSH},
		{args: []string{"terminfo", "status", "--json"}, env: noSSH},
		// A guard setup cannot write, after the entry it installs.
		{args: []string{"terminfo", "setup"}, setup: guardUnwritable, env: in(), check: left},
		{args: []string{"terminfo", "setup", "--json"}, env: in(), check: left},
		// The Include line present, but not first, and then a SetEnv TERM
		// of the account's own downgrading every terminal, with no Include
		// line at all.
		{args: []string{"terminfo", "setup", "--json"}, setup: fresh, env: in(), check: left},
		{args: []string{"terminfo", "status"}, before: includeNotFirst, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, before: write(".ssh/config", "SetEnv TERM=xterm-256color\n"), env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, env: in("REX_TERM=xterm-256color")},
		{args: []string{"terminfo", "status"}, before: includeFirstThenSetEnv, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo"}, exitOnly: true},
		{args: []string{"terminfo", "bogus"}},
		{args: []string{"terminfo", "show", "extra"}},
		{args: []string{"terminfo", "status", "extra"}},
		{args: []string{"terminfo", "setup", "--bogus"}},
		// Its show is its own entry's source, which TestTerminfoEntry
		// compares.
		{args: []string{"terminfo", "show"}, exitOnly: true},
	}
	if runtime.GOOS == "windows" {
		// The fake ssh's host runs commands with sh, as a Unix host does,
		// and Windows has none: rex terminfo host is left untried there.
		return cases
	}
	return append(cases, []cliCase{
		// A guard of the account's ssh configuration's own, which setup
		// leaves to do the guard's work, with hosts recorded and with a
		// guard of Rex's that is out of date. Its exec is sh's, which
		// Windows has none of.
		{args: []string{"terminfo", "status"}, setup: externalGuard, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "setup", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo", "setup"}, env: in(), check: left},
		{args: []string{"terminfo", "setup", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, before: write(".config/rex/terminfo-hosts", "fake.test\n"), env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "status"}, before: write(".config/rex/ssh_config", "junk\n"), env: in()},
		{args: []string{"terminfo", "remove"}, env: in(), check: left},
		// Rex's configuration directory a file, where the hosts cannot be
		// read.
		{args: []string{"terminfo", "status"}, setup: fresh, before: write(".config/rex", "x\n"), env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "setup"}, env: in(), check: left},
		{args: []string{"terminfo", "status"}, env: in()},
		{args: []string{"terminfo", "status", "--json"}, env: in()},
		{args: []string{"terminfo", "setup", "--dry-run", "--json"}, env: in()},
		{args: []string{"terminfo", "host", "ls"}, env: in()},
		{args: []string{"terminfo", "host", "forget", "fake.test"}, env: in()},
		{args: []string{"terminfo", "remove", "--dry-run"}, env: in()},
		{args: []string{"terminfo", "remove"}, env: in(), check: left},
		{args: []string{"terminfo", "remove", "--json"}, env: in()},
		// rex terminfo host, in a home afresh, reaching a remote one.
		{args: []string{"terminfo", "host", "ls"}, setup: remoteHost, env: viaSSH},
		{args: []string{"terminfo", "host", "ls", "--json"}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", "fake.test"}, env: viaSSH, check: bothLeft},
		{args: []string{"terminfo", "host", "install", "FAKE.test"}, env: viaSSH, check: bothLeft},
		{args: []string{"terminfo", "host", "install", "tester@fake.test", "--", "-p", "2222"}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", "alias"}, before: write(".ssh/config", "Host alias\n  HostName Real.Example\n"), env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "ssh://tester@[::1]:2222"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "ssh://[::1]"}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", "ssh://tester@[fe80::1%en0]:22"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "list"}, env: viaSSH},
		{args: []string{"terminfo", "host", "ls", "--json"}, env: viaSSH},
		{args: []string{"terminfo", "setup"}, env: in(), check: left},
		{args: []string{"terminfo", "host", "install", "b.fake.test"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "forget", "B.FAKE.TEST"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "forget", "nope"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "c.fake.test"}, before: write(".ssh/config", "SetEnv TERM=xterm-256color\n"), env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "refused"}, env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "d.fake.test"}, before: tic(3), env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install", "d.fake.test"}, before: tic(127), env: viaSSH, check: left},
		{args: []string{"terminfo", "host", "install"}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", "a", "b"}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", ""}, env: viaSSH},
		{args: []string{"terminfo", "host", "install", "--", "-x"}, env: viaSSH},
		{args: []string{"terminfo", "host", "forget"}, env: viaSSH},
		{args: []string{"terminfo", "host", "forget", "--json", "x"}, env: viaSSH},
		{args: []string{"terminfo", "host", "ls", "x"}, env: viaSSH},
		{args: []string{"terminfo", "host", "bogus"}, env: viaSSH},
		{args: []string{"terminfo", "host"}, exitOnly: true},
	}...)
}

// remoteEntries are the files of a remote home's terminfo directory, by
// digest.
func remoteEntries(remote string) string {
	var b strings.Builder
	filepath.WalkDir(filepath.Join(remote, ".terminfo"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			content, _ := os.ReadFile(p)
			fmt.Fprintf(&b, "remote %s: %x\n", strings.TrimPrefix(p, remote), sha256.Sum256(content))
		}
		return err
	})
	return b.String()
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
	sock := socketIn(testDir(t))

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
	if runtime.GOOS == "windows" {
		t.Skip("both apps refuse setup on Windows, which TestTerminfoOnWindows compares")
	}
	// given
	// ... an account GoRex's CLI set up
	testHome(t)
	sock := socketIn(testDir(t))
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
	if runtime.GOOS == "windows" {
		t.Skip("setup is refused on Windows, where a terminal keeps xterm-256color, as TestTerminfoOnWindows checks")
	}
	// given
	// ... an account GoRex's CLI set up, whose ssh reads its home's
	// configuration, and a server started there with a block that writes
	// its environment
	testHome(t)
	t.Setenv("PATH", sshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, stderr, err := gorexCLI(t, socketIn(testDir(t)), nil, "", "terminfo", "setup"); err != nil {
		t.Fatalf("setup: %v\n%s", err, stderr)
	}
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	out := filepath.Join(dir, "env")
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("env", out, "sleep", "600"), Dir: testWork}}}
	newSession(t, c, layout)

	// when
	// ... the block has written its environment
	env := envWritten(out)

	// then
	// ... its TERM is xterm-rex
	if got := envValue(env, "TERM"); got != "xterm-rex" {
		t.Errorf("the block's TERM is %q", got)
	}
}

// TestTerminfoOnWindows checks that GoRex's CLI does on Windows what
// Rex's does there: setup and remove refuse, and status reports
// xterm-256color, whatever the account installed, because ConPTY stands
// between a terminal and its program, and asks ssh nothing.
func TestTerminfoOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Rex refuses terminfo setup on Windows alone")
	}
	// given
	// ... an account with the entry installed, a host recorded and a
	// guard of its own
	home := testHome(t)
	sock := socketIn(testDir(t))
	for name, content := range map[string]string{".terminfo/x/xterm-rex": "x", ".config/rex/terminfo-hosts": "fake.test\n", ".config/rex/ssh_config": "x\n"} {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// when
	// ... each CLI runs terminfo's commands
	// then
	// ... each ends the same
	for _, c := range []struct{ env, args []string }{
		{nil, []string{"terminfo", "status"}},
		{nil, []string{"terminfo", "status", "--json"}},
		{[]string{"REX_TERM=xterm-rex"}, []string{"terminfo", "status"}},
		{[]string{"REX_TERM=xterm-rex"}, []string{"terminfo", "status", "--json"}},
		{nil, []string{"terminfo", "setup"}},
		{nil, []string{"terminfo", "setup", "--dry-run", "--json"}},
		{nil, []string{"terminfo", "setup", "--system"}},
		{nil, []string{"terminfo", "remove"}},
		{nil, []string{"terminfo", "remove", "--system", "--json"}},
	} {
		rex, rexStderr, rexErr := rexCLIIn(t, sock, c.env, "", c.args...)
		gorex, gorexStderr, gorexErr := gorexCLI(t, sock, c.env, "", c.args...)
		if gorex != rex || gorexStderr != rexStderr || fmt.Sprint(gorexErr) != fmt.Sprint(rexErr) {
			t.Errorf("%v %v: GoRex's (%v)\n%s%s\nRex's (%v)\n%s%s", c.env, c.args, gorexErr, gorex, gorexStderr, rexErr, rex, rexStderr)
		}
	}
}
