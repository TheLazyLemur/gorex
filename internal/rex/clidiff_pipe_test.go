//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"os"
	"runtime"
	"syscall"
	"testing"
)

// pipeCases are commands whose pipes break: an output no one reads, which
// ends the command, and a SIGPIPE from anything else, as a write to a
// server's socket that closed under it raises on Linux, which does not.
func pipeCases() []cliCase {
	return []cliCase{
		{args: []string{"ls"}, closedStdout: true},
		{args: []string{"events"}, interrupted: true, during: sigpipeCLI},
	}
}

// sigpipeCLI sends SIGPIPE to each command line connected to the server,
// the command a case runs, where a signal can be sent: not on Windows.
func sigpipeCLI(t *testing.T, c *Client) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	var now clientListOut
	must(t, c, "client.list", map[string]any{"kinds": []string{"cli"}}, &now)
	for _, l := range now.Clients {
		if l.Principal.PID == nil {
			t.Fatalf("a command line with no pid: %+v", l)
		}
		p, err := os.FindProcess(*l.Principal.PID)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Signal(syscall.SIGPIPE); err != nil {
			t.Fatal(err)
		}
	}
}

// closedStdoutCLI runs the CLI bin as guardedCLI does, its stdout a pipe
// whose reader has closed.
func closedStdoutCLI(t *testing.T, bin, sock string, env []string, args ...string) (stderr string, err error) {
	t.Helper()
	cmd := guardedCmd(t, bin, sock, env, args...)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	defer w.Close()
	var errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &errOut
	err = finish(t, cmd, args, nil)
	return errOut.String(), err
}
