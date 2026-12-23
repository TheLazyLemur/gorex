//go:build darwin || freebsd || linux

package rexlua

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// A command a rex do script starts at its top level runs until the whole
// script ends, and the script is not done until the command is stopped.
func TestScriptStopsItsCommandsAsItEnds(t *testing.T) {
	// given
	// ... a script whose top level starts a shell, and whose timer notes
	// ... whether the shell still runs
	dir := t.TempDir()
	pidFile, noted := filepath.Join(dir, "pid"), filepath.Join(dir, "noted")
	src := fmt.Sprintf(`local h = rex.exec.start({"sh", "-c", %q})
while not rex.fs.exists(%q) do h:wait(0.05) end
rex.after(0.1, function() rex.fs.write(%q, tostring(h:running())) end)`, "echo $$ > "+pidFile+"; exec sleep 300", pidFile, noted)
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "-e", Dir: dir, Host: benchHost{}, Err: io.Discard})

	// when
	// ... it runs, serves its timer and ends
	if _, err := s.Run(); err != nil {
		t.Fatal(err)
	}
	s.Serve(nil)
	s.Close()

	// then
	// ... the shell ran while the timer did, and ended with the script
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
	if syscall.Kill(pid, 0) == nil {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Error("the shell outlived the script")
	}
}

// A command a rex do script starts stays in rex do's process group, as
// Rex's, so that it can read the terminal and Ctrl-C reaches it.
func TestScriptCommandsStayInItsProcessGroup(t *testing.T) {
	// given
	// ... a script whose command says its process group
	src := `return rex.exec({"sh", "-c", "ps -o pgid= -p $$"}).stdout`
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "-e", Dir: t.TempDir(), Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it runs
	res, err := s.Run()
	if err != nil {
		t.Fatal(err)
	}

	// then
	// ... the command was in this process's group
	var out string
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(out), strconv.Itoa(syscall.Getpgrp()); got != want {
		t.Errorf("the command's process group: %s, want %s", got, want)
	}
}
