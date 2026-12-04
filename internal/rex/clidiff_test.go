//go:build darwin || linux

package rex

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// cliCase is a command line run through Rex's CLI and GoRex's against the
// same server.
type cliCase struct {
	args []string
	// setup changes the server once, before both run; before changes it
	// before each runs, so that a command that changes the server finds it
	// the same for each.
	setup, before func(t *testing.T, c *Client)
	// env gives the terminal's Rex variables, after before; stdin is
	// piped to the command.
	env   func() []string
	stdin string
	// check tells what the command left behind, after each runs.
	check func(t *testing.T, c *Client) string
	// shape compares stdout's keys alone, where each CLI reports its own
	// build; exitOnly compares how the command ended alone, where each
	// prints its own words, as help does.
	shape, exitOnly bool
}

// cliCases are run in order against a server with no sessions.
func cliCases() []cliCase {
	return slices.Concat(cliBaseCases(), commandCases(), resourceCases())
}

// cliBaseCases are unit 2.1's cases: ls, version, whoami and kill.
func cliBaseCases() []cliCase {
	var abc struct{ session, block string }
	var z, zBlock string
	inBlock := func() []string { return []string{"REX_BLOCK=" + abc.block} }
	return []cliCase{
		{args: []string{"ls"}},
		{args: []string{"ls", "--json"}},
		{args: []string{"ls"}, setup: func(t *testing.T, c *Client) {
			catSession(t, c, "a")
			catSession(t, c, "a")
			abc.session, abc.block = catSession(t, c, "abc")
		}},
		{args: []string{"list"}},
		{args: []string{"ls", "-q"}},
		{args: []string{"ls", "--short=false"}},
		{args: []string{"ls", "--json"}},
		{args: []string{"ls", "--json=false"}},
		{args: []string{"-vv", "ls"}},
		{args: []string{"version"}, shape: true},
		{args: []string{"version", "--json"}, shape: true},
		{args: []string{"whoami"}},
		{args: []string{"whoami", "--json"}},
		{args: []string{"whoami"}, env: inBlock},
		{args: []string{"whoami", "--json"}, env: inBlock},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_SESSION=" + abc.session} }},
		{args: []string{"kill", "zzz"}},
		{args: []string{"kill", "a"}},
		{args: []string{"kill", "zzz", "a"}},
		{args: []string{"--color=always", "kill", "a"}},
		{args: []string{"kill", "k"}, before: func(t *testing.T, c *Client) { catSession(t, c, "k") }},
		{args: []string{"ls"}},
		{args: []string{"kill", "z"}, before: func(t *testing.T, c *Client) { z, zBlock = catSession(t, c, "z") }},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_BLOCK=" + zBlock} }},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_SESSION=" + z} }},
		{args: []string{"kill"}},
		{args: []string{"bogus"}},
		{args: []string{"ls", "--bogus"}},
		{args: []string{"ls", "extra"}},
		{args: []string{"ls", "--quiet", "--json"}},
		{args: []string{"ls", "--short=maybe"}},
		{args: []string{"--color=bad", "ls"}},
		{args: []string{"--timeout=bad", "ls"}},
		{args: []string{"--autostart=maybe", "ls"}},
		{args: []string{"version", "extra"}},
		{args: []string{"whoami", "extra"}},
		{args: []string{"--timeout=1ns", "ls"}},
		{args: []string{"help", "ls"}, exitOnly: true},
		{args: []string{"ls", "--help"}, exitOnly: true},
	}
}

// noServerCases are run where no server listens.
var noServerCases = []cliCase{
	{args: []string{"ls"}},
	{args: []string{"whoami", "--json"}},
	{args: []string{"kill", "a"}},
	{args: []string{"version"}, shape: true},
	{args: []string{"ls", "--bogus"}},
}

// catSession makes a session labelled label whose one block runs cat,
// and returns its ID and the block's.
func catSession(t *testing.T, c *Client, label string) (session, block string) {
	t.Helper()
	var out struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Command: []string{"/bin/cat"}}}}
	if err := c.Call("session.create", map[string]any{"label": label, "initial_windows": []map[string]any{{"layout": layout}}}, &out); err != nil {
		t.Fatal(err)
	}
	return out.ID, out.Windows[0].BlockIDs[0]
}

var (
	// cliPID is the pid the server saw a CLI's connection come from, and
	// cliConnected when.
	cliPID       = regexp.MustCompile(`(?m)^(\s*"pid": )\d+`)
	cliConnected = regexp.MustCompile(`(?m)^(\s*"connected_at": )"[^"]*"`)
	// cliVersion is the version a CLI says it is, as a client of the
	// server; each CLI's is its own, of the same length so far.
	cliVersion = regexp.MustCompile(`("name": "rex",\s*"version": "|\brex )\d+\.\d+\.\d+`)
	// windowLabel is a label the server made from a window's ID.
	windowLabel = regexp.MustCompile(`\bWindow [0-9a-f]{8}\b`)
	// shapeValue and shapeLine take the values out of JSON and of lines
	// of text.
	shapeValue = regexp.MustCompile(`(?m)^(\s*"[^"]+": )[^{\[]*?(,?)$`)
	shapeLine  = regexp.MustCompile(`(?m)^([a-z][a-z-]*:?) .*$`)
	// errorLine starts a line saying what failed, red or not.
	errorLine = regexp.MustCompile(`^(\x1b\[[0-9;]*m)?Error:(\x1b\[[0-9;]*m)? `)
)

// compared is how a case ended and what it printed, as compared: IDs,
// ID suffixes, ages and the CLI's own pid replaced by placeholders m
// keeps, and of stderr its shape alone: what each line is, but for the
// indented ones, which list targets or show the command's use.
func (cc cliCase) compared(m *placeholders, stdout, stderr string, err error) cliOutcome {
	o := cliOutcome{Status: "0"}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		o.Status = fmt.Sprint(exit.ExitCode())
	case err != nil:
		o.Status = err.Error()
	}
	if cc.exitOnly {
		return o
	}
	o.Stdout = cliPID.ReplaceAllString(stdout, "${1}<pid>")
	o.Stdout = cliConnected.ReplaceAllString(o.Stdout, "${1}<time>")
	o.Stdout = cliVersion.ReplaceAllString(o.Stdout, "${1}<version>")
	o.Stdout = cliText(m, windowLabel.ReplaceAllString(o.Stdout, "Window <hex>"))
	if len(stdout) > 64<<10 {
		// A long output is compared as it is, by its digest: in a long
		// run of digits, a placeholder could take the place of the end of
		// an ID one side has seen.
		o.Stdout = fmt.Sprintf("%d bytes, SHA-256 %x, from %q to %q", len(stdout), sha256.Sum256([]byte(stdout)), stdout[:80], stdout[len(stdout)-160:])
	}
	if cc.shape {
		o.Stdout = shapeLine.ReplaceAllString(shapeValue.ReplaceAllString(o.Stdout, "${1}<value>${2}"), "${1}")
	}
	var lines []string
	for _, l := range strings.Split(cliText(m, stderr), "\n") {
		switch {
		case errorLine.MatchString(l):
			l = errorLine.FindString(l) + "…"
		case l != "" && !strings.HasPrefix(l, "  "):
			l = "…"
		}
		lines = append(lines, l)
	}
	o.Stderr = strings.Join(lines, "\n")
	return o
}

// differCLI runs the cases through each CLI against the server on sock,
// which c, when there is one, is connected to, and reports each case that
// ends differently.
func differCLI(t *testing.T, sock string, c *Client, cases []cliCase) {
	t.Helper()
	theirs, ours := newPlaceholders(), newPlaceholders()
	for _, cc := range cases {
		if cc.setup != nil {
			cc.setup(t, c)
		}
		var env []string
		run := func(m *placeholders, cli func(*testing.T, string, []string, string, ...string) (string, string, error)) (cliOutcome, string, string) {
			if cc.before != nil {
				cc.before(t, c)
			}
			if cc.env != nil {
				env = cc.env()
			}
			stdout, stderr, err := cli(t, sock, env, cc.stdin, cc.args...)
			o := cc.compared(m, stdout, stderr, err)
			if cc.check != nil {
				o.After = cc.check(t, c)
			}
			return o, stdout, stderr
		}
		rex, rexOut, rexErr := run(theirs, rexCLIIn)
		gorex, gorexOut, gorexErr := run(ours, gorexCLI)
		if rex != gorex {
			t.Errorf("rex %s %q differs:\nRex's CLI:   %+v\nGoRex's CLI: %+v\nstderr: %q\nand %q%s", strings.Join(env, " "), cc.args, rex, gorex, rexErr, gorexErr, firstDifference(rexOut, gorexOut))
		}
	}
}

// firstDifference says where two long outputs, whose comparison shows
// only their ends, first differ.
func firstDifference(a, b string) string {
	if len(a) <= 64<<10 && len(b) <= 64<<10 {
		return ""
	}
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return fmt.Sprintf("\nstdout first differs at byte %d: %q\nand %q", i, a[max(0, i-150):min(len(a), i+150)], b[max(0, i-150):min(len(b), i+150)])
}

// TestCLIDifferential runs each command line through Rex's CLI and
// GoRex's, against a throwaway Rex, a GoRex server and no server, and
// compares how each ends and what each prints.
func TestCLIDifferential(t *testing.T) {
	t.Run("rex", func(t *testing.T) {
		// given
		// ... a throwaway Rex with no sessions
		dir := startRex(t)
		t.Setenv("GOREX_DIR", dir)
		c := dial(t)

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, filepath.Join(dir, "server.sock"), c, cliCases())
	})
	t.Run("gorex", func(t *testing.T) {
		// given
		// ... a GoRex server with no sessions
		c, _ := serve(t, testDir(t))
		t.Cleanup(func() { c.Shutdown() })

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, SocketPath(), c, cliCases())
	})
	t.Run("none", func(t *testing.T) {
		// given
		// ... a socket no server listens on
		sock := filepath.Join(testDir(t), "server.sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		l.Close()

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, sock, nil, slices.Concat(noServerCases, noServerCommandCases, noServerResourceCases))
	})
}

// TestCLIAutostart checks that GoRex's CLI, asked for GoRex's own server
// when none runs, starts one with --autostart, as its default asks.
func TestCLIAutostart(t *testing.T) {
	// given
	// ... a GoRex directory of the test's own, with no server
	testHome(t)
	t.Setenv("GOREX_DIR", testDir(t))
	t.Cleanup(func() {
		if c, err := Dial(); err == nil {
			c.Shutdown()
		}
	})

	// when
	// ... GoRex's CLI lists the sessions of GoRex's server, with --autostart
	stdout, stderr, err := gorexCLI(t, SocketPath(), nil, "", "--autostart", "ls")

	// then
	// ... a server started and listed none
	if err != nil || stdout != "LABEL  ID\n" {
		t.Errorf("rex --autostart ls: %v, %q, %q", err, stdout, stderr)
	}
}
