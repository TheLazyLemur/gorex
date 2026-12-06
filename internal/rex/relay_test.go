//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gorex/internal/programresume"
)

// hookReport runs the CLI bin as Claude Code's SessionStart hook of a
// stand-in claude started with args, in a terminal of the test's own
// whose token is token, with stdin on the hook's stdin, and returns the
// OSC 7577 report the terminal got and the stand-in's process ID.
func hookReport(t *testing.T, bin, sock, token, stdin string, args ...string) (programresume.Report, int, error) {
	t.Helper()
	target, env := guardedEnv(t, sock, nil, "__internal")
	hook := hookLine(bin, "-S", target, "--autostart=false", "__internal", "session-start", "--agent", "claude")
	env = append(env, programresume.TokenVar+"="+token, "REX_BLOCK=block:01a242b8-1583-7651-9fb4-000000000000", "HOOK="+hook, "HOOK_STDIN="+stdin)
	p, err := startPTY("", filepath.Join(resumer(t), "claude"+exeSuffix), append([]string{"claude"}, args...), testDir(t), env, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	read := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := p.read(buf)
			out.Write(buf[:n])
			if err != nil {
				close(read)
				return
			}
		}
	}()
	pid := p.pid()
	p.wait()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
	}
	p.close()
	i := bytes.Index(out.Bytes(), []byte(programresume.Prefix))
	if i < 0 {
		return programresume.Report{}, pid, os.ErrNotExist
	}
	rest := out.Bytes()[i+len(programresume.Prefix):]
	r, err := programresume.Parse(string(rest[:bytes.Index(rest, []byte("\x1b\\"))]), token, time.Now())
	return r, pid, err
}

// hookLine is the command line of args, each in double quotes, as an
// agent's hook names it to its shell, sh or cmd; no arg may hold what
// either reads inside them.
func hookLine(args ...string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = `"` + a + `"`
	}
	return strings.Join(quoted, " ")
}

// TestHookRelaysAsRex checks that GoRex's SessionStart hook reports to
// Claude Code's terminal what Rex's hook reports: the command that
// resumes the session, with the flags of Claude's command line the claude
// rule keeps, a clear with no session, and nothing for a subcommand the
// rule excepts.
func TestHookRelaysAsRex(t *testing.T) {
	testHome(t)
	sock := socketIn(testDir(t))
	session := `{"session_id":"` + resumeSession + `","source":"startup"}`
	for _, tc := range []struct {
		stdin, args string
		reports     bool
	}{
		{session, "--model opus --dangerously-skip-permissions --add-dir a b", true},
		{session, "--resume 7c1e0b52-93a4-4d1f-a6f0-2f4b8e1d9c33 -c --model=opus a prompt", true},
		{session, "--unknown-flag --model opus", true},
		{session, "mcp serve", false},
		{`{"session_id":"not-a-session"}`, "", true},
		{"", "--model opus", true},
	} {
		t.Run(tc.args, func(t *testing.T) {
			// given
			// ... a stand-in Claude Code started with args, whose hook gets stdin
			args := strings.Fields(tc.args)

			// when
			// ... each CLI runs as its hook
			rex, rexPID, rexErr := hookReport(t, rexBinary(t), sock, "AAAAAAAAAAAAAAAAAAAAAA", tc.stdin, args...)
			ours, ourPID, ourErr := hookReport(t, gorexCLIBin(t), sock, "BBBBBBBBBBBBBBBBBBBBBB", tc.stdin, args...)

			// then
			// ... each reports the same, signed with the terminal's token, for the stand-in
			if (rexErr == nil) != tc.reports || fmt.Sprint(rexErr) != fmt.Sprint(ourErr) || !slices.Equal(rex.Argv, ours.Argv) || rex.Clear != ours.Clear ||
				rexErr == nil && (rex.PID != rexPID || ours.PID != ourPID) {
				t.Errorf("Rex reported %+v (%v), GoRex %+v (%v)", rex, rexErr, ours, ourErr)
			}
		})
	}
}

// rexBinary is Rex's own CLI; the test is skipped when none is installed.
func rexBinary(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	return bin
}
