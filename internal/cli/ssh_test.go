package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSSHRoutesShareNoFolder checks that closing one route to a host leaves
// another of the same process its socket.
func TestSSHRoutesShareNoFolder(t *testing.T) {
	// given
	// ... three routes of one process to one host, the first with its lock
	t.Setenv("GOREX_DIR", t.TempDir())
	var routes []*sshRoute
	for range 3 {
		r, err := newRoute("ssh://devbox", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.sock = "/there.sock"
		if _, err := r.forwardSocket(); err != nil {
			t.Fatal(err)
		}
		routes = append(routes, r)
		defer r.close()
	}

	// when
	// ... the second closes
	routes[1].close()

	// then
	// ... the third's folder is there
	if _, err := os.Stat(filepath.Dir(routes[2].local)); err != nil || routes[1].local == routes[2].local {
		t.Errorf("%s and %s: %v", routes[1].local, routes[2].local, err)
	}
}

// TestSSHLeavesAChild checks that an ssh whose ProxyCommand outlives it, with
// its output open, holds nothing up once it is killed.
func TestSSHLeavesAChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the ssh is a shell script")
	}

	// given
	// ... an ssh that starts a child which stays
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nsleep 20 &\necho $! >&2\nexec sleep 20\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cmd := (&sshRoute{}).ssh(context.Background(), nil)
	inOwnGroup(cmd)
	out := &syncBuffer{}
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && out.String() == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	// when
	// ... it is killed
	at := time.Now()
	cmd.Process.Kill()
	cmd.Wait()

	// then
	// ... the wait for it is short
	if took := time.Since(at); out.String() == "" || took > 10*time.Second {
		t.Errorf("it took %v, and printed %q", took, out.String())
	}
}

// TestSSHOutputIsBounded checks that what a host prints without end is dropped.
func TestSSHOutputIsBounded(t *testing.T) {
	// given
	// ... a buffer for an ssh's output
	var b syncBuffer
	b.Write([]byte("first"))

	// when
	// ... far more is written than it keeps
	n, err := b.Write([]byte(strings.Repeat("x", 3*maxSSHOutput)))

	// then
	// ... the writer is told nothing, and the start is kept
	if got := b.String(); n != 3*maxSSHOutput || err != nil || len(got) != maxSSHOutput || !strings.HasPrefix(got, "firstx") {
		t.Errorf("%d bytes kept, wrote %d, %v", len(got), n, err)
	}
}
