//go:build darwin || freebsd || linux

package rex

// The tests here send Unix signals, which Windows has none of.

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCloseEndsHangupIgnorers checks that closing a block ends a program
// that ignores the hangup, and a child it left in its process group, a
// second after the close, as Rex does, and that the close is answered
// once they are gone.
func TestCloseEndsHangupIgnorers(t *testing.T) {
	// given
	// ... a block whose program ignores SIGHUP, with a child in its group that ignores it too, and has printed both their IDs
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	script := `trap "" HUP; sleep 300 & echo "PIDS $$ $!"; while :; do sleep 1; done`
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}, Dir: testWork}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	printed := regexp.MustCompile(`PIDS (\d+) (\d+)`)
	var screen formatOut
	for deadline := time.Now().Add(5 * time.Second); !printed.MatchString(screen.Content) && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &screen)
	}
	m := printed.FindStringSubmatch(screen.Content)
	if m == nil {
		t.Fatalf("no IDs on\n%s", screen.Content)
	}
	program, _ := strconv.Atoi(m[1])
	child, _ := strconv.Atoi(m[2])

	// when
	// ... the block is closed
	start := time.Now()
	must(t, c, "block.close", map[string]any{"session_id": sid, "block_id": blocks[0]}, nil)
	answered := time.Since(start)
	running := []int{program, child}
	for deadline := time.Now().Add(100 * time.Millisecond); len(running) > 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		// A zombie is gone too: the child is orphaned, and where nothing reaps orphans, as under a container's PID 1, it stays one.
		running = slices.DeleteFunc(running, func(pid int) bool { return !processAlive(pid) || inspect(pid).zombie })
	}

	// then
	// ... the close was answered about a second later, Rex's wait, with both gone
	if answered < 900*time.Millisecond || answered > 2*time.Second || len(running) > 0 {
		t.Errorf("the close was answered after %v, with %v still running", answered, running)
	}
	for _, pid := range running {
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

// TestSIGTERM checks that a SIGTERM stops the server as server.stop does,
// its sessions saved for the next server in its directory.
func TestSIGTERM(t *testing.T) {
	// given
	// ... a GoRex server in a process of its own, with a session
	dir := testDir(t)
	done := serveProcess(t, dir)
	c, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		PID int `json:"pid"`
	}
	if err := c.Call("session.create", map[string]any{"label": "kept", "initial_windows": []any{map[string]any{"layout": map[string]any{"block": map[string]any{
		"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "login": false, "command": catCmd}}}}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Call("server.status", map[string]any{}, &st); err != nil {
		t.Fatal(err)
	}
	c.Close()

	// when
	// ... it gets a SIGTERM, then a server starts in its directory
	if err := syscall.Kill(st.PID, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	var served error
	select {
	case served = <-done:
	case <-time.After(10 * time.Second):
		served = errors.New("the server still runs")
	}
	next, _ := serve(t, dir)
	defer next.Shutdown()
	var list struct {
		Sessions []struct {
			Label string `json:"label"`
		} `json:"sessions"`
	}
	listErr := next.Call("session.list", map[string]any{}, &list)

	// then
	// ... the process ended cleanly and the next server has the session
	if served != nil || listErr != nil || len(list.Sessions) != 1 || list.Sessions[0].Label != "kept" {
		t.Errorf("served %v; sessions after %+v, %v", served, list, listErr)
	}
}

// TestSSHInterrupted checks that a command interrupted while ssh logs in
// says only that it was interrupted, with status 130, as Rex's does,
// though the interrupt ends its ssh too.
func TestSSHInterrupted(t *testing.T) {
	// given
	// ... rex reaching a host whose login never ends, in a process group of its own as a terminal's command is
	env, _, log := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://slow", "ls")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(20*time.Second, func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }).Stop()
	untilWritten(t, log)

	// when
	// ... Ctrl-C interrupts the whole group, rex and its ssh
	syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	err := cmd.Wait()

	// then
	// ... rex says it was interrupted, and nothing more
	if exitCode(err) != 130 || stderr.String() != "Error: interrupted\n" {
		t.Errorf("interrupted rex -S ssh://slow ls: %v %q", err, stderr.String())
	}
}
