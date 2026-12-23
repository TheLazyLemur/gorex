//go:build darwin || freebsd || linux

package rexlua

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A command a rex do script starts at its top level runs until the whole
// script ends, and the script is not done until the command and the
// programs it started are stopped.
func TestScriptStopsItsCommandsAsItEnds(t *testing.T) {
	// given
	// ... a script whose top level starts a shell that starts sleep, and
	// ... whose timer notes whether the shell still runs
	dir := t.TempDir()
	pidFile, noted := filepath.Join(dir, "pid"), filepath.Join(dir, "noted")
	src := fmt.Sprintf(`local h = rex.exec.start({"sh", "-c", %q})
while not rex.fs.exists(%q) do h:wait(0.05) end
rex.after(0.1, function() rex.fs.write(%q, tostring(h:running())) end)`, "sleep 300 & echo $! > "+pidFile+"; wait", pidFile, noted)
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "-e", Dir: dir, Host: benchHost{}, Err: io.Discard})

	// when
	// ... it runs, serves its timer and ends
	if _, err := s.Run(); err != nil {
		t.Fatal(err)
	}
	s.Serve(nil)
	s.Close()

	// then
	// ... the shell ran while the timer did, and sleep ended with the script
	running, err := os.ReadFile(noted)
	if err != nil {
		t.Fatal(err)
	}
	if string(running) != "true" {
		t.Errorf("the shell running in the timer: %s", running)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	// sleep, stopped, may wait a moment for whoever took it on to reap it.
	for deadline := time.Now().Add(2 * time.Second); syscall.Kill(pid, 0) == nil && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Error("sleep outlived the script")
	}
}
