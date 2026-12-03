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
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// liveRexSocket is where the Rex this machine's user runs listens. No test
// may ever point Rex's CLI at it: it would stop, close or change their
// sessions. It comes from the account's home, not from HOME, which tests
// change.
func liveRexSocket() string {
	u, err := user.Current()
	if err != nil {
		panic(err)
	}
	return filepath.Join(u.HomeDir, "Library", "Application Support", "rex", "server.sock")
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
	return (&url.URL{Scheme: "unix", Path: filepath.Clean(sock)}).String(), nil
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
	cmd := exec.Command(bin, append([]string{"-S", target, "--autostart=false"}, args...)...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") && !strings.HasPrefix(kv, "HOME=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "REX_SERVER="+target, "HOME="+testHome(t))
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

// cliStep is a command of Rex's CLI. until makes it run again, for a while,
// until what it prints holds until; a step whose output differs by design,
// as where GoRex has fewer creators or no Tailscale, is compared by how it
// ends alone.
type cliStep struct {
	args          []string
	until         string
	outputDiffers bool
}

// cliSteps are run in order against a throwaway Rex and a GoRex server.
// Every block runs a command of its own, never the user's shell.
var cliSteps = []cliStep{
	{args: []string{"new", "work", "--shell=none", "--", "/bin/cat"}},
	{args: []string{"session", "new", "other", "--json", "--shell=none", "--", "/bin/cat"}},
	{args: []string{"ls"}},
	{args: []string{"ls", "--json"}},
	{args: []string{"session", "inspect", "work"}},
	{args: []string{"send", "-s", "work", "hello"}},
	{args: []string{"capture", "-s", "work", "--trim"}, until: "hello"},
	{args: []string{"send-key", "-s", "work", "enter"}},
	{args: []string{"block", "call", "-s", "work", "size"}},
	{args: []string{"split", "-s", "work", "--shell=none", "--", "/bin/cat"}},
	{args: []string{"block", "ls", "-s", "work"}},
	{args: []string{"window", "new", "-s", "work", "--shell=none", "--", "/bin/cat"}},
	{args: []string{"window", "ls", "-s", "work"}},
	{args: []string{"window", "rename", "-s", "work", "-w", "2", "second"}},
	{args: []string{"block", "rename", "-s", "work", "-w", "1", "named"}},
	{args: []string{"zoom", "-s", "work", "-w", "1"}},
	{args: []string{"focus", "-s", "work", "-w", "1"}},
	{args: []string{"session", "rename", "work", "job"}},
	{args: []string{"block", "ls", "-s", "job"}},
	{args: []string{"window", "ls", "-s", "job"}},
	{args: []string{"client", "ls"}},
	{args: []string{"api", "call", "session.list"}},
	{args: []string{"run", "-s", "job", "--wait", "--shell=none", "--", "/bin/sh", "-c", "sleep 0.5; exit 3"}},
	{args: []string{"run", "-s", "job", "--keep-open", "--wait", "--shell=none", "--", "/bin/sh", "-c", "exit 0"}},
	{args: []string{"split", "-s", "job", "--wait", "--shell=none", "--", "/bin/sh", "-c", "exit 4"}},
	{args: []string{"block", "ls", "-s", "job"}},
	{args: []string{"kill", "other"}},
	{args: []string{"ls"}},
	{args: []string{"server", "status"}, outputDiffers: true},
	{args: []string{"whoami"}, outputDiffers: true},
	{args: []string{"block", "types"}, outputDiffers: true},
	{args: []string{"block", "inspect", "-s", "job"}, outputDiffers: true},
	{args: []string{"actions"}, outputDiffers: true},
	{args: []string{"keymap"}, outputDiffers: true},
	{args: []string{"api", "call", "server.stop"}},
}

var (
	cliID    = regexp.MustCompile(`[a-z_]+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	cliShort = regexp.MustCompile(`\b[0-9a-f]{6}\b`)
	cliAge   = regexp.MustCompile(`\b\d+s ago\b`)
)

// cliOutcome is how a step ended and what it printed, IDs, ID suffixes and
// ages replaced by placeholders.
type cliOutcome struct {
	Status, Stdout, Stderr string
}

// runCLI runs the steps against the server on sock.
func runCLI(t *testing.T, sock string) []cliOutcome {
	t.Helper()
	m := newPlaceholders()
	text := func(s string) string {
		for _, id := range cliID.FindAllString(s, -1) {
			m.collect(id)
		}
		s = m.normalise(s).(string)
		return cliAge.ReplaceAllString(cliShort.ReplaceAllString(s, "<short>"), "<age>")
	}
	var out []cliOutcome
	for _, st := range cliSteps {
		stdout, stderr, err := rexCLI(t, sock, st.args...)
		for deadline := time.Now().Add(5 * time.Second); !strings.Contains(stdout, st.until) && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
			stdout, stderr, err = rexCLI(t, sock, st.args...)
		}
		o := cliOutcome{Status: fmt.Sprint(err), Stdout: text(stdout), Stderr: text(stderr)}
		if st.outputDiffers {
			o.Stdout, o.Stderr = "", ""
		}
		out = append(out, o)
	}
	return out
}

// serveProcess runs a GoRex server in a directory of the test's own, in a
// process of its own, so that a test can signal it: the test binary,
// running TestServeProcess. The channel gets how the process ended; the
// server stops as the test ends.
func serveProcess(t *testing.T, dir string) chan error {
	t.Helper()
	testHome(t)
	t.Setenv("GOREX_DIR", dir)
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeProcess$", "-test.count=1")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "GOREX_SERVE_PROCESS=1")
	log, err := os.Create(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done, exited := make(chan error, 1), make(chan struct{})
	go func() {
		done <- cmd.Wait()
		log.Close()
		close(exited)
	}()
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	})
	for i := 0; i < 250; i++ {
		if c, err := Dial(); err == nil {
			c.Close()
			return done
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
	t.Fatalf("GoRex did not start:\n%s", b)
	return nil
}

// TestServeProcess is the server serveProcess runs.
func TestServeProcess(t *testing.T) {
	if os.Getenv("GOREX_SERVE_PROCESS") == "" {
		t.Skip("serveProcess runs it")
	}
	if err := Serve(); err != nil {
		t.Fatal(err)
	}
}

// TestRexCLI runs Rex's own CLI against a throwaway Rex and a GoRex server,
// each with a client of GoRex's connected, and compares what each command
// prints and how it ends, the last one stopping the server with
// server.stop. Rex's rex server stop is not among them: it finds a server
// by the runtime file Rex's server writes in Rex's own folder, and GoRex,
// a separate app, writes nothing there.
func TestRexCLI(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, each with a client connected
	rexDir := startRex(t)
	t.Setenv("GOREX_DIR", rexDir)
	rexWatcher, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	done := serveProcess(t, testDir(t))
	ours := SocketPath()
	ourWatcher, err := Dial()
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... the CLI's commands run against each
	theirs := runCLI(t, filepath.Join(rexDir, "server.sock"))
	got := runCLI(t, ours)
	var served error
	select {
	case served = <-done:
	case <-time.After(5 * time.Second):
		served = errors.New("the server still runs")
	}
	for _, w := range []*Client{rexWatcher, ourWatcher} {
		select {
		case <-w.Closed():
		case <-time.After(5 * time.Second):
			w.Close()
			<-w.Closed()
		}
	}

	// then
	// ... each prints the same and ends the same, and server.stop drops the
	// other client with no close frame, as Rex does
	for i, st := range cliSteps {
		if theirs[i] != got[i] {
			t.Errorf("rex %s differs:\nRex:   %+v\nGoRex: %+v", strings.Join(st.args, " "), theirs[i], got[i])
		}
	}
	if served != nil {
		t.Errorf("GoRex's server: %v", served)
	}
	if rs, os := websocket.CloseStatus(rexWatcher.err), websocket.CloseStatus(ourWatcher.err); rs != -1 || os != -1 {
		t.Errorf("server.stop left the other client with close status %d on Rex, %d on GoRex: %v, %v", rs, os, rexWatcher.err, ourWatcher.err)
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
		"flavor": "com.superlogical.terminal.shell", "options": map[string]any{"shell": "none", "command": []string{"/bin/cat"}}}}}}}, nil); err != nil {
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
	if oursErr != nil || got != "unix://"+ours {
		t.Errorf("the guard refused the test's own socket: %q %v", got, oursErr)
	}
}
