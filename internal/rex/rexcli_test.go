//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"errors"
	"fmt"
	"gorex/internal/fakessh"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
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
// testDir made, or nothing yet, and never the live Rex's socket, through
// any symlink.
func rexTarget(sock string) (string, error) {
	if sock == "" {
		return "", errors.New("no target socket")
	}
	if runtime.GOOS == "windows" {
		// A test's server listens on the pipe socketIn names after a
		// directory the test made; the live Rex's is rex-<SID>.
		if socketDir(sock) == "" {
			return "", fmt.Errorf("target pipe %s is not one of a directory this test made", sock)
		}
		return Endpoint(sock), nil
	}
	resolved, err := filepath.EvalSymlinks(sock)
	_, lerr := os.Lstat(sock)
	missing := errors.Is(lerr, fs.ErrNotExist)
	if missing {
		// None there yet, as for a server GoRex's CLI starts: its
		// directory decides. A symlink, even to nothing, is never missing.
		dir, derr := filepath.EvalSymlinks(filepath.Dir(sock))
		resolved, err = filepath.Join(dir, filepath.Base(sock)), derr
	}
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
	if fi, err := os.Stat(resolved); !missing && (err != nil || fi.Mode()&os.ModeSocket == 0) {
		return "", fmt.Errorf("target %s is not a socket", sock)
	}
	return (&url.URL{Scheme: "unix", Path: filepath.Clean(sock)}).String(), nil
}

// socketDir is the directory of the server listening on sock: its
// directory, or on Windows, where a socket is a pipe named after it, the
// directory testDir made whose pipe it is, or none.
func socketDir(sock string) string {
	if runtime.GOOS != "windows" {
		return filepath.Dir(sock)
	}
	made := ""
	testDirs.Range(func(dir, _ any) bool {
		if socketIn(dir.(string)) == sock {
			made = dir.(string)
		}
		return made == ""
	})
	return made
}

// rexCLI runs Rex's own CLI, with args, against the server listening on
// sock, through guardedCLI; it is skipped when no rex is installed. Every
// Rex CLI a test runs goes through here.
func rexCLI(t *testing.T, sock string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return rexCLIIn(t, sock, nil, "", args...)
}

// rexCLIIn is rexCLI in a terminal whose Rex variables are env, with
// stdin piped to it.
func rexCLIIn(t *testing.T, sock string, env []string, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	bin, lerr := exec.LookPath("rex")
	if lerr != nil {
		t.Skip("no rex on PATH")
	}
	return guardedCLI(t, bin, sock, env, stdin, args...)
}

// gorexCLI runs GoRex's own CLI, cmd/rex built once for the test binary,
// as rexCLIIn runs Rex's. Every GoRex CLI a test runs goes through here.
func gorexCLI(t *testing.T, sock string, env []string, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return guardedCLI(t, gorexCLIBin(t), sock, env, stdin, args...)
}

// exeSuffix ends the name of a program's file: .exe on Windows.
var exeSuffix = map[bool]string{false: "", true: ".exe"}[runtime.GOOS == "windows"]

// gorexCLIBin is GoRex's CLI, built the first time it is asked for.
func gorexCLIBin(t *testing.T) string {
	t.Helper()
	cliBuild.Do(func() {
		dir, err := os.MkdirTemp("", "gorex-cli")
		if err != nil {
			cliBuild.err = err
			return
		}
		// Windows runs a program by its .exe name alone.
		cliBuild.dir, cliBuild.bin = dir, filepath.Join(dir, "rex"+exeSuffix)
		// With the account's home, not the test's, so that the build finds
		// the module and build caches.
		cmd := exec.Command("go", "build", "-o", cliBuild.bin, "gorex/cmd/rex")
		cmd.Env = append(os.Environ(), "HOME="+accountHome, "USERPROFILE="+accountProfile)
		if out, err := cmd.CombinedOutput(); err != nil {
			cliBuild.err = fmt.Errorf("building cmd/rex: %v\n%s", err, out)
		}
		// Windows finds a program's DLLs beside it or on PATH, which a
		// test may give a CLI of its own: libghostty-vt's goes beside it.
		for _, d := range filepath.SplitList(os.Getenv("PATH")) {
			if b, err := os.ReadFile(filepath.Join(d, "ghostty-vt.dll")); err == nil {
				cliBuild.err = os.WriteFile(filepath.Join(dir, "ghostty-vt.dll"), b, 0o755)
				break
			}
		}
	})
	if cliBuild.err != nil {
		t.Fatal(cliBuild.err)
	}
	return cliBuild.bin
}

// cliBuild is GoRex's CLI, built the first time a test runs it, in a
// directory TestMain removes.
var cliBuild struct {
	sync.Once
	dir, bin string
	err      error
}

// accountHome and accountProfile are HOME and USERPROFILE as the test
// binary started, before tests change them.
var accountHome, accountProfile = os.Getenv("HOME"), os.Getenv("USERPROFILE")

// guardedCLI runs the CLI bin, with args, against the server listening
// on sock, and returns what it printed on stdout and stderr and how it
// ended. The target is given to it as -S and as REX_SERVER, in its
// environment alone, with no other Rex variable of this terminal's but
// env's REX_BLOCK, REX_SESSION or REX_CLIENT, and a home of the test's
// own, so that nothing falls back to the live Rex, and stdin piped to it,
// when there is any. The test fails before anything runs when the target
// is not one the test made.
func guardedCLI(t *testing.T, bin, sock string, env []string, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := guardedCmd(t, bin, sock, env, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err = finish(t, cmd, args, nil)
	return out.String(), errOut.String(), err
}

// guardedCmd is guardedCLI's command, not yet started.
func guardedCmd(t *testing.T, bin, sock string, env []string, args ...string) *exec.Cmd {
	t.Helper()
	for i, a := range args {
		// A listen address is the server's to refuse; any other ssh:// one
		// is an ssh to run.
		listen := i > 0 && slices.Contains([]string{"--listen", "--extra-listen"}, args[i-1])
		if strings.HasPrefix(a, "ssh://") && !listen && !fakeSSHFirst(env) {
			t.Fatalf("refusing to run rex %s: an ssh:// address must reach a fake ssh's host", strings.Join(args, " "))
		}
		if a == "-S" && i+1 < len(args) && testServerArg(args[i+1], env) {
			continue
		}
		if a == "-S" || strings.HasPrefix(a, "--server") {
			t.Fatalf("refusing to run rex %s: the helper names the server", strings.Join(args, " "))
		}
	}
	target, cmdEnv := guardedEnv(t, sock, env, args...)
	if err := refuseLoginsAt(sock, args); err != nil {
		t.Fatalf("refusing to run rex %s: %v", strings.Join(args, " "), err)
	}
	flags := []string{"-S", target}
	// A case that sets REX_AUTOSTART tests what it decides, so the helper's own --autostart=false stays out of the way.
	if !slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "REX_AUTOSTART=") }) {
		flags = append(flags, "--autostart=false")
	}
	cmd := exec.Command(bin, append(flags, args...)...)
	cmd.Env = cmdEnv
	// PWD, when env gives one, is where it runs; a command that writes
	// into the project it runs in runs nowhere else, never in this
	// repository.
	for _, kv := range env {
		if dir, ok := strings.CutPrefix(kv, "PWD="); ok {
			cmd.Dir = dir
		}
	}
	if cmd.Dir == "" && slices.Contains(args, "--project") {
		t.Fatalf("refusing to run rex %s: --project needs PWD, a directory the test made", strings.Join(args, " "))
	}
	return cmd
}

// agentVariables name the configuration directories of the coding agents
// rex skill writes into; a CLI the tests run never gets this account's.
var agentVariables = []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "OPENCODE_CONFIG_DIR", "PI_CODING_AGENT_DIR"}

// systemPath are the directories of a PATH a test gives that need not be
// its own: they hold no coding agent.
var systemPath = map[bool][]string{
	false: {"/usr/bin", "/bin", "/usr/sbin", "/sbin"},
	true:  {filepath.Join(os.Getenv("SystemRoot"), "System32"), os.Getenv("SystemRoot")},
}[runtime.GOOS == "windows"]

// pathOf is a PATH of dirs, then systemPath's.
func pathOf(dirs ...string) string {
	return strings.Join(append(dirs, systemPath...), string(os.PathListSeparator))
}

// guardedEnv is the environment guardedCmd runs a CLI in, for args, and
// the target's URL: REX_SERVER the target, no other Rex variable of this
// terminal's but env's REX_BLOCK, REX_SESSION, REX_CLIENT or REX_TERM, a
// home of the test's own, no XDG, terminfo or coding agents' directories
// but env's REX_CONFIG, XDG_CONFIG_HOME and agentVariables in a directory
// the test made, so that what it writes goes there, and testSSH first on
// PATH, so that what ssh reads is there too, unless env gives a PATH of
// the test's own directories and systemPath's, and a PWD the test made.
// The test fails when the target is not one the test made.
func guardedEnv(t *testing.T, sock string, env []string, args ...string) (string, []string) {
	t.Helper()
	if err := refuseLoginArgs(args); err != nil {
		t.Fatalf("refusing to run rex %s: %v", strings.Join(args, " "), err)
	}
	target, terr := rexTarget(sock)
	if terr != nil {
		t.Fatalf("refusing to run rex %s: %v", strings.Join(args, " "), terr)
	}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if resolved, err := filepath.EvalSymlinks(value); name == "HOME" && err == nil {
			if _, made := testDirs.Load(resolved); made {
				continue
			}
		}
		if slices.Contains(append([]string{"REX_CONFIG", "XDG_CONFIG_HOME", "PWD"}, agentVariables...), name) && inTestDir(value) {
			continue
		}
		if name == "PATH" && !slices.ContainsFunc(filepath.SplitList(value), func(d string) bool { return !slices.Contains(systemPath, d) && !inTestDir(d) }) {
			continue
		}
		if name == "REX_HOME" && testHomeEndpoint(value) {
			continue
		}
		// REX_TEST_RECONNECT_GRACE only lengthens a server's wait for a client, and no Rex reads REX_ODD_VAR.
		if !slices.Contains([]string{"REX_BLOCK", "REX_SESSION", "REX_CLIENT", "REX_TERM", "REX_AUTOSTART", "REX_TEST_RECONNECT_GRACE", "REX_ODD_VAR"}, name) {
			t.Fatalf("refusing to run rex %s with %s: only a terminal's block, session, client, TERM and autostart, a server's reconnect grace, REX_ODD_VAR, and a home, configuration directory or file, agent's directory, PATH or working directory in a directory the test made, may be set", strings.Join(args, " "), kv)
		}
	}
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		// OSC7577_TOKEN signs Program Resume reports to this terminal's
		// Rex: a CLI given it could write one to the live Rex.
		if !slices.ContainsFunc([]string{"REX_", "HOME=", "XDG_", "TERMINFO", "PATH=", "OSC7577_TOKEN="}, func(p string) bool { return strings.HasPrefix(kv, p) }) && !slices.Contains(agentVariables, name) {
			out = append(out, kv)
		}
	}
	path := sshDir + string(os.PathListSeparator) + os.Getenv("PATH")
	out = append(append(out, "REX_SERVER="+target, "HOME="+testHome(t), "PATH="+path), env...)
	// Windows's home is USERPROFILE: a home env gives is its too.
	for _, kv := range env {
		if home, ok := strings.CutPrefix(kv, "HOME="); ok && runtime.GOOS == "windows" {
			out = append(out, "USERPROFILE="+home)
		}
	}
	return target, out
}

// testAddrs holds the TCP addresses of the servers tests started, on
// loopback or the tests' tailnet, which a CLI may be pointed at.
var testAddrs sync.Map

// testServerArg reports whether a -S a case gives itself, past the
// helper's own, reaches a server the test made, or none: a loopback address
// a test server listens on, as host:port or a URL of it, a URL of a
// .invalid name, or a host's label,
// which the test's own home resolves, the case giving REX_HOME.
func testServerArg(v string, env []string) bool {
	if strings.HasPrefix(v, "ssh://") {
		return fakeSSHFirst(env)
	}
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
		// A .invalid name, or none, never resolves: nothing is reached.
		host, _, _ := strings.Cut(v, "/")
		host, _, _ = strings.Cut(host, "?")
		host, _, _ = strings.Cut(host, "#")
		host = host[strings.LastIndex(host, "@")+1:]
		if host == "" || strings.HasSuffix(host, ".invalid") {
			return true
		}
	}
	if _, ok := testAddrs.Load(v); ok {
		return true
	}
	return !strings.ContainsAny(v, ":/.") && slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "REX_HOME=") })
}

// noSuchHome is the endpoint of a socket no server has, which a home may
// name, to be away.
var noSuchHome = map[bool]string{false: "unix:///tmp/gorex-test-no-such.sock", true: "npipe:////./pipe/gorex-test-no-such"}[runtime.GOOS == "windows"]

// testHomeEndpoint reports whether REX_HOME's value is a test server's:
// a socket in a directory the test made, or a loopback address one
// listens on.
func testHomeEndpoint(v string) bool {
	if v == noSuchHome {
		return true
	}
	if p, ok := strings.CutPrefix(v, "unix://"); ok {
		return inTestDir(p)
	}
	if p, ok := strings.CutPrefix(v, "npipe://"); ok {
		return socketDir(filepath.FromSlash(p)) != ""
	}
	_, ok := testAddrs.Load(v)
	return ok
}

// inTestDir reports whether path, an absolute one, lies in a directory
// testDir made, so that a CLI's configuration never is the account's.
func inTestDir(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	// The nearest directory that exists decides, its symlinks resolved.
	dir := filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(dir)
	for err != nil && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		resolved, err = filepath.EvalSymlinks(dir)
	}
	for d := resolved; err == nil && d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, ok := testDirs.Load(d); ok {
			return true
		}
	}
	return false
}

// finish starts cmd, runs while, when there is one, as it runs, and
// waits for it to end, for 30 seconds at most.
func finish(t *testing.T, cmd *exec.Cmd, args []string, while func()) error {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if while != nil {
		while()
	}
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		return fmt.Errorf("rex %s timed out: %w", strings.Join(args, " "), <-done)
	}
}

// whileCLI runs the CLI bin as guardedCLI does, with the client c
// connected to the same server: once the CLI's own client has connected,
// and a moment more for it to ask for what it waits on, during runs;
// then, with interrupt, the CLI is interrupted once what it printed
// holds until and nothing more has come for a moment.
func whileCLI(t *testing.T, bin, sock string, env []string, c *Client, during func(*testing.T, *Client), interrupt bool, until string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := guardedCmd(t, bin, sock, env, args...)
	interruptible(cmd)
	// A t.Fatal while it runs leaves it running past the test, and its
	// server: end it, and what it started, as the test ends.
	t.Cleanup(func() {
		if cmd.Process != nil {
			killGroup(cmd)
		}
	})
	var out, errOut lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = finish(t, cmd, args, func() {
		// Its own client, by its pid: others come and go, as the
		// guard's, which the server may still list as it leaves.
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var now clientListOut
			must(t, c, "client.list", map[string]any{"kinds": []string{"cli"}}, &now)
			if slices.ContainsFunc(now.Clients, func(l listedClient) bool {
				return l.Principal.PID != nil && *l.Principal.PID == cmd.Process.Pid
			}) || time.Now().After(deadline) {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
		if during != nil {
			during(t, c)
		}
		if !interrupt {
			return
		}
		for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), until) && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		// Events that follow until's, as a label's session_view_changed,
		// arrive in their own time: interrupt once nothing more comes.
		for seen, deadline := out.String(), time.Now().Add(5*time.Second); time.Now().Before(deadline); {
			time.Sleep(300 * time.Millisecond)
			if now := out.String(); now != seen {
				seen = now
				continue
			}
			break
		}
		interruptCmd(cmd)
	})
	return out.String(), errOut.String(), err
}

// lockedBuffer is a buffer a command writes while a test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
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
	{args: append([]string{"new", "work", "--shell=none", "--"}, catCmd...)},
	{args: append([]string{"session", "new", "other", "--json", "--shell=none", "--"}, catCmd...)},
	{args: []string{"ls"}},
	{args: []string{"ls", "--json"}},
	{args: []string{"session", "inspect", "work"}},
	{args: []string{"send", "-s", "work", "hello"}},
	{args: []string{"capture", "-s", "work", "--trim"}, until: "hello"},
	{args: []string{"send-key", "-s", "work", "enter"}},
	{args: []string{"block", "call", "-s", "work", "size"}},
	{args: append([]string{"split", "-s", "work", "--shell=none", "--"}, catCmd...)},
	{args: []string{"block", "ls", "-s", "work"}},
	{args: append([]string{"window", "new", "-s", "work", "--shell=none", "--"}, catCmd...)},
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
	{args: append([]string{"run", "-s", "job", "--wait", "--shell=none", "--"}, standin("sleep", "0.5", "exit", "3")...)},
	{args: append([]string{"run", "-s", "job", "--keep-open", "--wait", "--shell=none", "--"}, standin("exit", "0")...)},
	{args: append([]string{"split", "-s", "job", "--wait", "--shell=none", "--"}, standin("exit", "4")...)},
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
	cliAge   = regexp.MustCompile(`\b\d+[smh] ago\b`)
	// ageColumn is the age column's padding, which follows how many
	// digits the oldest age has, and so when the client connected.
	ageColumn = regexp.MustCompile(`(AGE|<age>) +`)
)

// cliText is s with its IDs replaced by the placeholders m keeps, and ID
// suffixes and ages by placeholders of their own.
func cliText(m *placeholders, s string) string {
	for _, id := range cliID.FindAllString(s, -1) {
		m.collect(id)
	}
	s = m.normalise(s).(string)
	return ageColumn.ReplaceAllString(cliAge.ReplaceAllString(cliShort.ReplaceAllString(s, "<short>"), "<age>"), "$1 ")
}

// cliOutcome is how a step ended and what it printed, IDs, ID suffixes and
// ages replaced by placeholders, and what it left behind, where a case
// looks.
type cliOutcome struct {
	Status, Stdout, Stderr, After string
}

// runCLI runs the steps against the server on sock.
func runCLI(t *testing.T, sock string) []cliOutcome {
	t.Helper()
	m := newPlaceholders()
	text := func(s string) string { return cliText(m, s) }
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

// TestMain builds the programs in sshDir, and removes them and the GoRex
// CLI gorexCLI built.
func TestMain(m *testing.M) {
	// Run as fakeSSH's ssh, the test binary is that ssh alone.
	if code, ok := fakessh.Run(); ok {
		os.Exit(code)
	}
	// Started as a module's process, which only the rex CLI may be, it would
	// run every test again, and each would start another.
	if os.Getenv("REX_PLUGIN_PIPES") != "" {
		fmt.Fprintln(os.Stderr, "the server started its own program to run a module")
		os.Exit(1)
	}
	// A test binary a test starts again uses the programs its starter
	// built, or, run as serveProcess's server, none.
	build := os.Getenv(programsVar) == "" && os.Getenv("GOREX_SERVE_PROCESS") == ""
	if build {
		// With the account's home, not the test's, so that the build finds
		// the module and build caches.
		cmd := exec.Command("go", "build", "-o", sshDir+string(filepath.Separator), "./testdata/ssh", "./testdata/standin", "./testdata/blocks")
		cmd.Env = append(os.Environ(), "HOME="+accountHome, "USERPROFILE="+accountProfile)
		if out, err := cmd.CombinedOutput(); err != nil {
			panic(fmt.Sprintf("building the tests' programs: %v\n%s", err, out))
		}
		os.Setenv(programsVar, sshDir)
	}
	// No server or CLI a test runs lends this account's SSH agent.
	os.Unsetenv("SSH_AUTH_SOCK")
	CheckCall = guardCall
	code := m.Run()
	if build {
		os.RemoveAll(sshDir)
	}
	if cliBuild.dir != "" {
		os.RemoveAll(cliBuild.dir)
	}
	if resumerBuild.dir != "" {
		os.RemoveAll(resumerBuild.dir)
	}
	if left := fakessh.Leaked(); len(left) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: the tests left ssh forwards running:\n%s\n", strings.Join(left, "\n"))
		code = 1
	}
	os.Exit(code)
}

// sshDir holds the programs TestMain builds from testdata: ssh, which a
// CLI the tests run finds first on its PATH, and standin. Its path is the
// test process's own.
var sshDir = func() string {
	if dir := os.Getenv(programsVar); dir != "" {
		return dir
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("gorex-test-%d", os.Getpid()))
}()

// programsVar names sshDir to a test binary a test starts again.
const programsVar = "GOREX_TEST_PROGRAMS"

// TestServeProcess is the server serveProcess runs.
func TestServeProcess(t *testing.T) {
	if os.Getenv("GOREX_SERVE_PROCESS") == "" {
		t.Skip("serveProcess runs it")
	}
	if err := Serve("", nil); err != nil {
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
	theirs := runCLI(t, socketIn(rexDir))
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

func TestRexCLIGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the guard of Unix sockets and their symlinks; Windows' admits a made directory's pipe alone")
	}
	// given
	// ... a socket the test made, a symlink to the live Rex's socket in a
	// directory it made, a socket in a directory it did not make, a plain
	// file, sockets not there yet in each directory, and a symlink to one
	// not there yet in the directory it did not make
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
	dangling := filepath.Join(dir, "dangling.sock")
	if err := os.Symlink(filepath.Join(foreignDir, "later.sock"), dangling); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the guard judges each, and the test's own socket
	_, emptyErr := rexTarget("")
	_, liveErr := rexTarget(liveRexSocket())
	_, linkErr := rexTarget(link)
	_, foreignErr := rexTarget(foreign)
	_, plainErr := rexTarget(plain)
	_, missingErr := rexTarget(filepath.Join(dir, "later.sock"))
	_, foreignMissingErr := rexTarget(filepath.Join(foreignDir, "later.sock"))
	_, danglingErr := rexTarget(dangling)
	got, oursErr := rexTarget(ours)

	// then
	// ... it refuses all but the test's own socket, which it names as a
	// unix URL, and one not there yet in the test's directory
	for name, err := range map[string]error{"unset": emptyErr, "live": liveErr, "symlink to live": linkErr, "foreign": foreignErr, "plain file": plainErr, "missing foreign": foreignMissingErr, "dangling symlink": danglingErr} {
		if err == nil {
			t.Errorf("the guard let the %s target through", name)
		}
	}
	if oursErr != nil || got != "unix://"+ours || missingErr != nil {
		t.Errorf("the guard refused the test's own socket: %q %v, or one not there yet: %v", got, oursErr, missingErr)
	}
}

// TestGuardKeepsAgentDirectories checks that a CLI the tests run never
// gets this account's coding agents' directories, which rex skill writes
// into, from the environment the tests run in.
func TestGuardKeepsAgentDirectories(t *testing.T) {
	// given
	// ... each agent's variable set, as in an account that moved them
	for _, name := range agentVariables {
		t.Setenv(name, "/account/"+name)
	}
	sock := socketIn(testDir(t))

	// when
	// ... the guard makes a CLI's environment
	_, env := guardedEnv(t, sock, nil, "skill", "setup")

	// then
	// ... none of them is in it
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); slices.Contains(agentVariables, name) {
			t.Errorf("a CLI would get %s", kv)
		}
	}
}
