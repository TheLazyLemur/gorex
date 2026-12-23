//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// loginPath is the PATH of the account's login shell, which the server's
// shorter one lacks (Homebrew, ~/.local/bin), as rex.exec.login_path
// returns it. A shell is started the first time a script asks, and the
// asks until it answers find it not ready; the PATH it reports is kept for
// as long as the server runs, and a failure for loginPathRetry.
type loginPath struct {
	mu      sync.Mutex
	path    string
	err     error
	failed  time.Time
	running chan struct{}
}

const (
	loginPathTimeout = 5 * time.Second
	loginPathRetry   = 30 * time.Second
)

var errLoginPathPending = errors.New("not ready")

// get returns the PATH, waiting at most wait for a shell that is under way,
// none when wait is 0.
func (l *loginPath) get(wait time.Duration) (string, error) {
	l.mu.Lock()
	if l.path == "" && l.running == nil && (l.err == nil || time.Since(l.failed) >= loginPathRetry) {
		l.err, l.running = nil, make(chan struct{})
		go l.lookup(l.running)
	}
	path, err, running := l.path, l.err, l.running
	l.mu.Unlock()
	if path != "" || err != nil {
		return path, err
	}
	if wait == 0 {
		return "", errLoginPathPending
	}
	select {
	case <-running:
		return l.get(0)
	case <-time.After(wait):
		return "", fmt.Errorf("the login shell did not report its PATH within %v", wait)
	}
}

// lookup asks the login shell for its PATH and keeps the answer.
func (l *loginPath) lookup(done chan struct{}) {
	path, err := loginShellPath(loginShell())
	l.mu.Lock()
	l.running = nil
	if err != nil {
		l.err, l.failed = err, time.Now()
	} else {
		l.path = path
	}
	l.mu.Unlock()
	close(done)
}

// loginShellPathMarker leads the line that holds the PATH, which the shell's
// startup files may write other lines around.
const loginShellPathMarker = "rex-login-path="

// loginShellPath runs a command through the login shell sh, as a block's
// command runs, which prints the PATH it finds after the startup files ran.
// shortcut: on Windows, which has no login shell, the PATH of the process.
func loginShellPath(sh string) (string, error) {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("PATH"); p != "" {
			return p, nil
		}
		return "", errors.New("the process has no PATH")
	}
	path, argv, _, err := BlockOptions{Shell: sh, Command: []string{"/bin/sh", "-c", `printf '\n` + loginShellPathMarker + `%s\n' "$PATH"`}}.program("", os.Environ())
	if err != nil {
		return "", fmt.Errorf("running %s as a login shell: %w", sh, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), loginPathTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.Args = argv
	ownGroup(cmd)
	// A program the startup files left running holds the pipe open; once the shell has exited, that is no failure.
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s did not finish reading its login files: %w", path, ctx.Err())
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return "", fmt.Errorf("running %s as a login shell: %w", path, err)
	}
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if p, ok := strings.CutPrefix(lines[i], loginShellPathMarker); ok && p != "" {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s reported no PATH after reading its login files", path)
}
