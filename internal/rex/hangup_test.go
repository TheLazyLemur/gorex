//go:build darwin || freebsd || linux

package rex

import (
	"regexp"
	"slices"
	"strconv"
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
		running = slices.DeleteFunc(running, func(pid int) bool { return syscall.Kill(pid, 0) != nil })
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
