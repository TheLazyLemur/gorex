//go:build darwin || linux

package rex

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// liveRexSocket is where the Rex this machine's user runs listens. No test
// may ever point Rex's CLI at it: it would stop, close or change their
// sessions.
func liveRexSocket() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Application Support", "rex", "server.sock")
}

// rexTarget returns the URL rex's -S option takes for sock, or why sock
// may not be the target of Rex's CLI: it must be a socket in a directory
// testDir made, and never the live Rex's socket, through any symlink.
func rexTarget(sock string) (string, error) {
	if sock == "" {
		return "", errors.New("no target socket")
	}
	resolved, err := filepath.EvalSymlinks(sock)
	if err != nil {
		return "", fmt.Errorf("target socket %s: %w", sock, err)
	}
	live, err := filepath.EvalSymlinks(liveRexSocket())
	if err != nil {
		live = liveRexSocket()
	}
	if resolved == live || filepath.Clean(sock) == liveRexSocket() {
		return "", fmt.Errorf("target socket %s is the live Rex's", sock)
	}
	if _, ok := testDirs.Load(filepath.Dir(resolved)); !ok {
		return "", fmt.Errorf("target socket %s is not in a directory this test made", sock)
	}
	fi, err := os.Stat(resolved)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("target %s is not a socket", sock)
	}
	return (&url.URL{Scheme: "unix", Path: resolved}).String(), nil
}

// rexCLI runs Rex's own CLI, with args, against the server listening on
// sock, and returns what it printed on stdout and stderr and how it ended.
// The target is given to it as -S and as REX_SERVER, in its environment
// alone, with no other Rex variable of this terminal's and a home of the
// test's own, so that nothing falls back to the live Rex. The test fails
// before anything runs when the target is not one the test made; it is
// skipped when no rex is installed. Every rex a test runs goes through
// here.
func rexCLI(t *testing.T, sock string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	target, terr := rexTarget(sock)
	if terr != nil {
		t.Fatalf("refusing to run rex %s: %v", strings.Join(args, " "), terr)
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == "-S" || strings.HasPrefix(a, "--server") }) {
		t.Fatalf("refusing to run rex %s: the helper names the server", strings.Join(args, " "))
	}
	bin, lerr := exec.LookPath("rex")
	if lerr != nil {
		t.Skip("no rex on PATH")
	}
	cmd := exec.Command(bin, append([]string{"-S", target}, args...)...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") && !strings.HasPrefix(kv, "HOME=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "REX_SERVER="+target, "HOME="+testDir(t))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		err = fmt.Errorf("rex %s timed out: %w", strings.Join(args, " "), <-done)
	}
	return out.String(), errOut.String(), err
}

func TestRexCLIGuard(t *testing.T) {
	// given
	// ... a socket the test made, a symlink to the live Rex's socket in a
	// directory it made, a socket in a directory it did not make, and a
	// plain file
	dir := testDir(t)
	ours := filepath.Join(dir, "server.sock")
	l, err := net.Listen("unix", ours)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	link := filepath.Join(dir, "live.sock")
	if err := os.Symlink(liveRexSocket(), link); err != nil {
		t.Fatal(err)
	}
	foreignDir, err := os.MkdirTemp("/tmp", "foreign")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(foreignDir)
	foreign := filepath.Join(foreignDir, "server.sock")
	fl, err := net.Listen("unix", foreign)
	if err != nil {
		t.Fatal(err)
	}
	defer fl.Close()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the guard judges each, and the test's own socket
	_, emptyErr := rexTarget("")
	_, liveErr := rexTarget(liveRexSocket())
	_, linkErr := rexTarget(link)
	_, foreignErr := rexTarget(foreign)
	_, plainErr := rexTarget(plain)
	got, oursErr := rexTarget(ours)

	// then
	// ... it refuses all but the test's own socket, which it names as a unix URL
	for name, err := range map[string]error{"unset": emptyErr, "live": liveErr, "symlink to live": linkErr, "foreign": foreignErr, "plain file": plainErr} {
		if err == nil {
			t.Errorf("the guard let the %s target through", name)
		}
	}
	resolved, _ := filepath.EvalSymlinks(ours)
	if oursErr != nil || got != "unix://"+resolved {
		t.Errorf("the guard refused the test's own socket: %q %v", got, oursErr)
	}
}
