//go:build darwin || freebsd || linux || windows

package rex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"gorex/internal/fakessh"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The ssh:// tests run GoRex's CLI with fakeSSH's ssh first on its PATH:
// the test binary as fakessh's ssh, which TestMain runs.

// fakeSSHDirs holds the directories of the fake ssh programs tests made,
// which a CLI pointed at an ssh:// address must find first on its PATH.
var fakeSSHDirs sync.Map

// fakeSSH makes an ssh that reaches, at any ssh:// address, a host whose
// home is remote, logging each call to log; with gorex true, GoRex's rex
// is installed in that home as rex server install puts it. It returns the
// CLI's environment for it: its PATH, then a home of the test's own.
func fakeSSH(t *testing.T, gorex bool) (env []string, remote, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh's host runs commands with sh, as a Unix host does, and Windows has none")
	}
	dir, remote := testDir(t), testDir(t)
	log = filepath.Join(dir, "ssh.log")
	script, err := fakessh.Script(remote, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if gorex {
		bin := filepath.Join(remote, ".local", "share", "gorex", "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gorexCLIBin(t), filepath.Join(bin, "rex")); err != nil {
			t.Fatal(err)
		}
	}
	resolved, _ := filepath.EvalSymlinks(dir)
	fakeSSHDirs.Store(resolved, true)
	// The CLI's own sockets and askpass socket go in a directory of the test's.
	t.Setenv("GOREX_DIR", testDir(t))
	t.Cleanup(func() { stopRemote(remote) })
	return []string{"PATH=" + pathOf(dir), "HOME=" + testDir(t)}, remote, log
}

// remoteSocket is where the server GoRex's rex starts in the remote home
// listens, as GoRex puts it on this machine.
func remoteSocket(remote string) string {
	base := filepath.Join(remote, ".config")
	if runtime.GOOS == "darwin" {
		base = filepath.Join(remote, "Library", "Application Support")
	}
	return filepath.Join(base, "GoRex", "server.sock")
}

// stopRemote stops the server running in a remote home, if one does.
func stopRemote(remote string) {
	sock := remoteSocket(remote)
	c, err := DialCLI(context.Background(), sock)
	if err != nil {
		return
	}
	c.Call("server.stop", map[string]any{}, nil)
	c.Close()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeSSHFirst reports whether the PATH env gives starts with a fake ssh
// fakeSSH made, which every ssh:// address a CLI is given must reach.
func fakeSSHFirst(env []string) bool {
	for _, kv := range env {
		if path, ok := strings.CutPrefix(kv, "PATH="); ok {
			first, _, _ := strings.Cut(path, ":")
			resolved, err := filepath.EvalSymlinks(first)
			_, made := fakeSSHDirs.Load(resolved)
			return err == nil && made
		}
	}
	return false
}

// sshCLI runs GoRex's CLI, through the guarded helper, with -S at an
// ssh:// address that fakeSSH's ssh reaches.
func sshCLI(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return gorexCLI(t, socketIn(testDir(t)), env, "", args...)
}

// TestSSHReachesHostServer checks that -S ssh://HOST starts GoRex's server
// on the host with GoRex's rex there and reaches it through a socket
// forwarded with Rex's ssh options.
func TestSSHReachesHostServer(t *testing.T) {
	// given
	// ... a host with GoRex's rex installed and no server running
	env, remote, log := fakeSSH(t, true)

	// when
	// ... rex asks the host's server for its status
	stdout, stderr, err := sshCLI(t, env, "-S", "ssh://devbox", "server", "status", "--json")
	calls, _ := os.ReadFile(log)

	// then
	// ... the host's GoRex server answers, reached through a forward made as Rex makes it
	forward := "-N -T -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -o StreamLocalBindMask=0177 -o ServerAliveInterval=15 -o ServerAliveCountMax=5 -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -L "
	if err != nil || !strings.Contains(stdout, `"`+remoteSocket(remote)+`"`) || !strings.Contains(string(calls), forward) || !strings.Contains(string(calls), "-o ControlPersist=10 -o ClearAllForwardings=yes -o ForwardAgent=no") {
		t.Errorf("rex -S ssh://devbox server status: %v %q %q; ssh ran:\n%s", err, stdout, stderr, calls)
	}
}

// TestSSHReachesNamedSocket checks that ssh://HOST/SOCKET reaches the server
// at that socket, as Rex's does: with no rex of GoRex's on the host, which
// may run Rex's alone, and none asked for.
func TestSSHReachesNamedSocket(t *testing.T) {
	// given
	// ... a host without GoRex's rex, and a server at a socket there with a session
	env, _, log := fakeSSH(t, false)
	dir := testDir(t)
	c, _ := serve(t, dir)
	defer c.Shutdown()
	sock := socketIn(dir)
	if err := c.Call("session.create", map[string]any{"label": "named"}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... rex lists the sessions at that socket, for a user with an escape in
	// the name, and then at one no server has; and is to uninstall that server
	stdout, stderr, err := sshCLI(t, env, "-S", "ssh://a%2Bb@devbox"+sock, "session", "ls")
	calls, _ := os.ReadFile(log)
	_, none, noneErr := sshCLI(t, env, "-S", "ssh://devbox/tmp/none.sock", "session", "ls")
	os.Remove(log)
	_, uninstall, uninstallErr := sshCLI(t, env, "server", "uninstall", "--yes", "ssh://devbox"+sock)
	uninstallCalls, _ := os.ReadFile(log)

	// then
	// ... it lists the server's, through a forward to the socket alone, and
	// says of the other what Rex says, and uninstalls nothing
	if err != nil || !strings.Contains(stdout, "named") || !strings.Contains(string(calls), ":"+sock+" -- ssh://a%2Bb@devbox\n") || strings.Contains(string(calls), " sh -c ") {
		t.Errorf("rex -S ssh://devbox%s session ls: %v %q %q; ssh ran:\n%s", sock, err, stdout, stderr, calls)
	}
	if noneErr == nil || !strings.Contains(none, "no Rex server is running at /tmp/none.sock on devbox") {
		t.Errorf("rex -S ssh://devbox/tmp/none.sock session ls: %v %q", noneErr, none)
	}
	if uninstallErr == nil || !strings.Contains(uninstall, "leave the socket out") || len(uninstallCalls) > 0 {
		t.Errorf("rex server uninstall of a named socket: %v %q; ssh ran:\n%s", uninstallErr, uninstall, uninstallCalls)
	}
}

// TestSSHWithoutTerminal checks that a command whose stdin and stderr are
// /dev/null, a character device but no terminal, reaches the host with an
// ssh that asks nothing, as Rex's does.
func TestSSHWithoutTerminal(t *testing.T) {
	// given
	// ... a host with GoRex's rex, and rex for it with stdin and stderr at /dev/null
	env, _, log := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://devbox", "ls")
	var out bytes.Buffer
	cmd.Stdout = &out

	// when
	// ... it lists the host's sessions
	err := finish(t, cmd, []string{"ls"}, nil)
	calls, _ := os.ReadFile(log)

	// then
	// ... its forward runs in batch mode, as with no terminal to ask at
	if err != nil || !strings.Contains(string(calls), "-o ServerAliveCountMax=5 -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -L ") {
		t.Errorf("rex -S ssh://devbox ls: %v %q; ssh ran:\n%s", err, out.String(), calls)
	}
}

// TestSSHFallsBackToDialStdio checks that a host that refuses forwarded
// connections is reached through rex __internal dial-stdio there, as
// Rex's is.
func TestSSHFallsBackToDialStdio(t *testing.T) {
	// given
	// ... a host with GoRex's rex that refuses forwarding
	env, remote, log := fakeSSH(t, true)

	// when
	// ... rex asks the host's server for its status
	stdout, stderr, err := sshCLI(t, env, "-S", "ssh://noforward", "server", "status", "--json")
	calls, _ := os.ReadFile(log)

	// then
	// ... the host's server answers through dial-stdio
	if err != nil || !strings.Contains(stdout, `"`+remoteSocket(remote)+`"`) || !strings.Contains(string(calls), "__internal dial-stdio") {
		t.Errorf("rex -S ssh://noforward server status: %v %q %q; ssh ran:\n%s", err, stdout, stderr, calls)
	}
}

// TestSSHRemembersARefusedForward checks that a command reaching a host
// that refused an earlier command's forward goes straight to dial-stdio,
// as Rex's does.
func TestSSHRemembersARefusedForward(t *testing.T) {
	// given
	// ... a host with GoRex's rex that refused an earlier command's forward
	env, _, log := fakeSSH(t, true)
	sshCLI(t, env, "-S", "ssh://noforward", "ls")
	os.Remove(log)

	// when
	// ... another command reaches it
	_, stderr, err := sshCLI(t, env, "-S", "ssh://noforward", "ls")
	calls, _ := os.ReadFile(log)

	// then
	// ... it reaches the host's server through dial-stdio, trying no forward
	if err != nil || strings.Contains(string(calls), " -L ") || !strings.Contains(string(calls), "__internal dial-stdio") {
		t.Errorf("rex -S ssh://noforward ls: %v %q; ssh ran:\n%s", err, stderr, calls)
	}
}

// TestSSHRetriesAForwardRefusedADayAgo checks that a refusal is
// remembered for a day, as Rex's is: after it, a command forwards again,
// and one that works forgets the refusal.
func TestSSHRetriesAForwardRefusedADayAgo(t *testing.T) {
	// given
	// ... a host remembered as refusing the forward a day and a minute ago
	env, _, log := fakeSSH(t, true)
	state := filepath.Join(Dir(), "host-endpoints.json")
	refused := time.Now().Add(-24*time.Hour - time.Minute).UTC().Format(time.RFC3339)
	if err := os.WriteFile(state, fmt.Appendf(nil, `{"version":1,"hosts":{},"ssh_forward_refused":{"ssh://devbox":%q}}`, refused), 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... a command reaches it
	_, stderr, err := sshCLI(t, env, "-S", "ssh://devbox", "ls")
	calls, _ := os.ReadFile(log)
	kept, _ := os.ReadFile(state)

	// then
	// ... it forwards again, and the refusal is forgotten
	if err != nil || !strings.Contains(string(calls), " -L ") || strings.Contains(string(kept), "ssh_forward_refused") {
		t.Errorf("rex -S ssh://devbox ls: %v %q; ssh ran:\n%s\nthe state file holds:\n%s", err, stderr, calls, kept)
	}
}

// TestSSHForwardSocketBehindALock checks that the command holding a
// host's lock forwards the host's own socket, named as Rex names it, and
// that a command beside it forwards one under a folder of its own.
func TestSSHForwardSocketBehindALock(t *testing.T) {
	// given
	// ... rex events forwarding to a host
	env, remote, log := fakeSSH(t, true)
	events := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://devbox", "events")
	if err := events.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { events.Process.Signal(syscall.SIGINT); events.Wait() }()
	first := untilForwarding(t, log)

	// when
	// ... rex ls reaches the host while it runs
	ls := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://devbox", "ls")
	out, err := ls.CombinedOutput()

	// then
	// ... events forwards the host's socket, and ls one in its own folder
	sum := sha256.Sum256([]byte("ssh://devbox\x00" + remoteSocket(remote)))
	name := hex.EncodeToString(sum[:8]) + ".sock"
	want := []string{first, filepath.Join(filepath.Dir(first), fmt.Sprintf("p%d", ls.Process.Pid), "ssh", name)}
	if got := forwardSockets(log); err != nil || filepath.Base(first) != name || !slices.Equal(got, want) {
		t.Errorf("rex ls beside rex events: %v %q; forwarded %q, want %q", err, out, got, want)
	}
}

// TestSSHForwardEndsWithItsCommand checks that a command's forward ends
// when the command is killed by a signal it cannot catch, as Rex's does.
func TestSSHForwardEndsWithItsCommand(t *testing.T) {
	// given
	// ... rex events forwarding to a host
	env, _, log := fakeSSH(t, true)
	events := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://devbox", "events")
	if err := events.Start(); err != nil {
		t.Fatal(err)
	}
	untilForwarding(t, log)

	// when
	// ... it is killed
	events.Process.Kill()
	events.Wait()

	// then
	// ... its forward ends too
	if left := fakessh.Running(log); len(left) > 0 {
		t.Errorf("killed rex events left its forward running: %v", left)
	}
}

// TestSSHDialStdioEndsWithItsClient checks that the dial-stdio a command
// runs on a host ends when the command is killed, as Rex's helper on the
// host does.
func TestSSHDialStdioEndsWithItsClient(t *testing.T) {
	// given
	// ... rex events reaching a host that refuses forwarding through dial-stdio
	env, remote, _ := fakeSSH(t, true)
	events := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://noforward", "events")
	if err := events.Start(); err != nil {
		t.Fatal(err)
	}
	untilDialStdio(t, remote)

	// when
	// ... it is killed
	events.Process.Kill()
	events.Wait()

	// then
	// ... no dial-stdio of its runs on the host
	if left := dialStdios(remote, 5*time.Second); len(left) > 0 {
		t.Errorf("killed rex events left dial-stdio running on the host: %q", left)
	}
}

// dialStdios are the dial-stdio processes GoRex's rex in the home remote
// runs, once those ending have had up to wait to.
func dialStdios(remote string, wait time.Duration) []string {
	for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		out, _ := exec.Command("ps", "-A", "-o", "command=").Output()
		var left []string
		for _, l := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), remote) && strings.Contains(l, "__internal dial-stdio") {
				left = append(left, l)
			}
		}
		if len(left) == 0 || time.Now().After(deadline) {
			return left
		}
	}
}

// untilDialStdio waits until GoRex's rex in the home remote runs a
// dial-stdio.
func untilDialStdio(t *testing.T, remote string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if len(dialStdios(remote, 0)) > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no dial-stdio ran on the host")
}

// forwardSockets are the sockets here that the forwards logged to log
// listen on, in the order they were made.
func forwardSockets(log string) []string {
	b, _ := os.ReadFile(log)
	var socks []string
	for _, l := range strings.Split(string(b), "\n") {
		if _, fwd, ok := strings.Cut(l, " -L "); ok {
			local, _, _ := strings.Cut(fwd, ":")
			socks = append(socks, local)
		}
	}
	return socks
}

// untilForwarding waits until the first forward logged to log listens,
// and returns its socket.
func untilForwarding(t *testing.T, log string) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if socks := forwardSockets(log); len(socks) > 0 {
			if _, err := os.Stat(socks[0]); err == nil {
				return socks[0]
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no forward listened; ssh ran:\n%s", strings.Join(forwardSockets(log), "\n"))
	return ""
}

// TestSSHFailures checks how a host that cannot be reached is reported:
// ssh's refusal, and a host without GoRex's rex, each with status 4.
func TestSSHFailures(t *testing.T) {
	cases := []struct {
		host, stderr string
		gorex        bool
	}{
		{"refused", "Error: connecting to Rex server ssh://refused: ssh authentication failed (ssh://refused): tester@refused: Permission denied (publickey,password).\nssh could not ask for a passphrase or password here. Add the key to ssh-agent with ssh-add, or run the command in a terminal\n", true},
		{"bare", "Error: connecting to Rex server ssh://bare: GoRex's rex was not found on bare. To install it there from here, run \"rex server install ssh://bare\"\n", false},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			// given
			// ... a host ssh cannot reach GoRex's server on
			env, _, _ := fakeSSH(t, c.gorex)

			// when
			// ... rex lists its sessions
			stdout, stderr, err := sshCLI(t, env, "-S", "ssh://"+c.host, "ls")

			// then
			// ... the command fails with status 4, saying why as Rex's does
			if exitCode(err) != 4 || stdout != "" || stderr != c.stderr {
				t.Errorf("rex -S ssh://%s ls: %v %q %q", c.host, err, stdout, stderr)
			}
		})
	}
}

// untilWritten waits until something is written to the file at path.
func untilWritten(t *testing.T, path string) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if b, _ := os.ReadFile(path); len(b) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("nothing was written to %s", path)
}

// exitCode is the status a command ended with.
func exitCode(err error) int {
	if e, ok := err.(*exec.ExitError); ok {
		return e.ExitCode()
	}
	return 0
}

// TestSSHTunnelAsksTheApp checks that rex __internal ssh-tunnel, the app's
// way to a host, hands ssh's question to the app, takes its answer, and
// says where the host's server can be reached.
func TestSSHTunnelAsksTheApp(t *testing.T) {
	// given
	// ... a host whose ssh asks for a key's passphrase, and the helper started for it
	env, remote, _ := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "ssh://asker")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	lines := bufio.NewScanner(out)
	next := func() map[string]any {
		var m map[string]any
		lines.Scan()
		json.Unmarshal(lines.Bytes(), &m)
		return m
	}

	// when
	// ... the app answers the question it is asked, then stops the helper
	prompt := next()
	fmt.Fprintf(in, `{"type":"answer","id":%q,"text":"sesame"}`+"\n", prompt["id"])
	done, ready := next(), next()
	c, dialErr := DialCLI(context.Background(), fmt.Sprint(ready["socket"]))
	fmt.Fprintln(in, `{"type":"stop"}`)
	exit := next()

	// then
	// ... the app was asked the passphrase, the helper said where the host's server is, and why it ended
	if prompt["type"] != "prompt" || prompt["kind"] != "secret" || prompt["text"] != "Enter passphrase for key '/k': " || done["reason"] != "answered" ||
		ready["type"] != "ready" || ready["mode"] != "forward" || ready["remote_socket"] != remoteSocket(remote) || dialErr != nil ||
		exit["type"] != "exit" || exit["reason"] != "the app asked the helper to stop" {
		t.Errorf("the helper said %v, %v, %v and %v; dialling its socket: %v", prompt, done, ready, exit, dialErr)
	}
	if c != nil {
		c.Close()
	}
}

// TestSSHTunnelWithoutPrompts checks that the helper told not to prompt
// runs ssh in batch mode with the CLI's keepalives, as Rex's does, and,
// reaching a host that refuses forwarding through dial-stdio, says so in
// a state line after ready.
func TestSSHTunnelWithoutPrompts(t *testing.T) {
	// given
	// ... a host with GoRex's rex that refuses forwarding, and the helper started for it without prompts
	env, _, log := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "--no-prompt", "ssh://noforward")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	lines := bufio.NewScanner(out)

	// when
	// ... the helper is ready, then stopped
	lines.Scan()
	ready := lines.Text()
	lines.Scan()
	state := lines.Text()
	fmt.Fprintln(in, `{"type":"stop"}`)
	lines.Scan()
	calls, _ := os.ReadFile(log)

	// then
	// ... it said it reaches the server through dial-stdio and why, its ssh never asking and keeping alive as the CLI's
	forward := "-N -T -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -o StreamLocalBindMask=0177 -o ServerAliveInterval=15 -o ServerAliveCountMax=5 -o ControlMaster=no -o ControlPath=none -o BatchMode=yes -L "
	if !strings.Contains(ready, `"mode":"stdio"`) || state != `{"type":"state","state":"ready","mode":"stdio","reason":"the host does not allow forwarding to the server's socket","error_kind":"forward"}` ||
		!strings.Contains(string(calls), forward) || strings.Contains(string(calls), "ConnectTimeout") || strings.Contains(string(calls), "echo;") {
		t.Errorf("the helper said %s and %s; ssh ran:\n%s", ready, state, calls)
	}
}

// TestSSHTunnelReconnects checks that the helper makes a forward that
// drops again, as Rex's does, saying so in state lines with what ssh
// printed.
func TestSSHTunnelReconnects(t *testing.T) {
	// given
	// ... a host whose first forward drops after its first connection, and the helper started for it
	env, _, _ := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "--no-prompt", "ssh://flaky")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	lines := bufio.NewScanner(out)

	// when
	// ... the helper is ready, its forward drops, and it is ready again
	lines.Scan()
	ready := lines.Text()
	lines.Scan()
	reconnecting := lines.Text()
	lines.Scan()
	again := lines.Text()
	var socket struct{ Socket string }
	json.Unmarshal([]byte(ready), &socket)
	c, dialErr := DialCLI(context.Background(), socket.Socket)
	fmt.Fprintln(in, `{"type":"stop"}`)

	// then
	// ... it said why it reconnects, and its socket leads to the host's server again
	if !strings.Contains(ready, `"type":"ready"`) || reconnecting != `{"type":"state","state":"reconnecting","mode":"forward","reason":"ssh tunnel failed (ssh://flaky): Connection to flaky closed by remote host.","error_kind":"other"}` ||
		again != `{"type":"state","state":"ready","mode":"forward"}` || dialErr != nil {
		t.Errorf("the helper said %s, %s and %s; dialling its socket: %v", ready, reconnecting, again, dialErr)
	}
	if c != nil {
		c.Close()
	}
}

// TestSSHTunnelTakesAnOlderServer checks that the helper reaches a host's
// server as old as the app takes, at first and once its forward dropped,
// where the command line, which needs its own revision, is refused.
func TestSSHTunnelTakesAnOlderServer(t *testing.T) {
	// given
	// ... a host whose server speaks the app's oldest revision alone, whose rex says where it listens, and whose first forward drops
	env, remote, _ := fakeSSH(t, false)
	sock := remoteSocket(remote)
	bin := filepath.Join(remote, ".local", "share", "gorex", "bin")
	for _, dir := range []string{filepath.Dir(sock), bin} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	olderServerAt(t, sock, AppOldestRevision)
	if err := os.WriteFile(filepath.Join(bin, "rex"), fmt.Appendf(nil, "#!/bin/sh\necho '{\"endpoint\":%q}'\n", Endpoint(sock)), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "--no-prompt", "ssh://flaky")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	lines := bufio.NewScanner(out)

	// when
	// ... the helper is ready, its forward drops, and it is ready again; and rex asks the server's status
	lines.Scan()
	ready := lines.Text()
	lines.Scan()
	lines.Scan()
	again := lines.Text()
	var socket struct{ Socket string }
	json.Unmarshal([]byte(ready), &socket)
	c, dialErr := DialApp(context.Background(), Endpoint(socket.Socket))
	fmt.Fprintln(in, `{"type":"stop"}`)
	_, stderr, err := sshCLI(t, env, "-S", "ssh://devbox", "server", "status")

	// then
	// ... the app reached the server both times, and rex was told both revisions
	if !strings.Contains(ready, `"type":"ready"`) || again != `{"type":"state","state":"ready","mode":"forward"}` || dialErr != nil {
		t.Errorf("the helper said %s, then %s; dialling its socket: %v", ready, again, dialErr)
	}
	want := fmt.Sprintf("server speaks %d to %d, client needs %d to %d", AppOldestRevision, AppOldestRevision, apiRevision, apiRevision)
	if err == nil || !strings.Contains(stderr, want) {
		t.Errorf("rex -S ssh://devbox server status: %v, said %q; want %q", err, stderr, want)
	}
	if c != nil {
		c.Close()
	}
}

// TestSSHTunnelDialStdioEndsWithTheConnection checks that the dial-stdio
// the helper runs on a host for one of the app's connections ends when
// that connection closes, as Rex's helper on the host does.
func TestSSHTunnelDialStdioEndsWithTheConnection(t *testing.T) {
	// given
	// ... the helper reaching a host that refuses forwarding through dial-stdio, and a connection through it
	env, remote, _ := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "--no-prompt", "ssh://noforward")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	lines := bufio.NewScanner(out)
	lines.Scan()
	var ready struct{ Socket string }
	json.Unmarshal(lines.Bytes(), &ready)
	c, err := DialCLI(context.Background(), ready.Socket)
	if err != nil {
		t.Fatal(err)
	}
	untilDialStdio(t, remote)

	// when
	// ... the connection closes, the helper still running
	c.Close()

	// then
	// ... no dial-stdio of the helper's runs on the host
	if left := dialStdios(remote, 5*time.Second); len(left) > 0 {
		t.Errorf("a closed connection left dial-stdio running on the host: %q", left)
	}
}

// TestSSHTunnelEndsWithTheApp checks that the helper ends its forward
// when the app goes, which closes both the helper's input and output.
func TestSSHTunnelEndsWithTheApp(t *testing.T) {
	// given
	// ... a host with GoRex's rex, and the helper ready for it
	env, _, log := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "__internal", "ssh-tunnel", "--no-prompt", "ssh://devbox")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	bufio.NewScanner(out).Scan()

	// when
	// ... the app goes
	out.Close()
	in.Close()
	cmd.Wait()

	// then
	// ... no forward of the helper's runs
	if left := fakessh.Running(log); len(left) > 0 {
		t.Errorf("the helper left its forward running: %v", left)
	}
}

// TestSSHOutputGone checks that a command reaching a host over ssh ends
// its forward when what reads its output goes, as with rex ls | head.
func TestSSHOutputGone(t *testing.T) {
	// given
	// ... a host with GoRex's rex, and rex ls for it, its output already gone
	env, _, log := fakeSSH(t, true)
	cmd := guardedCmd(t, gorexCLIBin(t), socketIn(testDir(t)), env, "-S", "ssh://devbox", "ls")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() }).Stop()
	out.Close()

	// when
	// ... it writes the sessions
	cmd.Wait()

	// then
	// ... no forward of its runs
	if left := fakessh.Running(log); len(left) > 0 {
		t.Errorf("rex ls left its forward running: %v", left)
	}
}

// TestServerInstallSSH checks that rex server install ssh://HOST puts
// GoRex's rex in GoRex's own directory on the host, has it install
// gorex.service and gorex.socket there as systemd user units, enabling the
// socket and lingering, as Rex's install does with rex.socket, and adds
// the host; and that rex server uninstall disables and removes the units
// and the rex again.
func TestServerInstallSSH(t *testing.T) {
	// given
	// ... a Linux host with systemd and without GoRex, and this machine's own server, which keeps the hosts
	env, remote, _ := fakeSSH(t, false)
	fakebin := filepath.Join(remote, "fakebin")
	os.MkdirAll(fakebin, 0o755)
	os.WriteFile(filepath.Join(fakebin, "uname"), []byte("#!/bin/sh\ncase $1 in -s) echo Linux;; *) exec /usr/bin/uname \"$@\";; esac\n"), 0o755)
	// systemctl and loginctl log their arguments; enabling the socket starts the server, as its first connection would.
	os.WriteFile(filepath.Join(fakebin, "systemctl"), []byte("#!/bin/sh\necho \"systemctl $*\" >> \"$HOME/systemd.log\"\ncase \"$*\" in \"--user enable --now gorex.socket\") GODEBUG= \"$HOME/.local/share/gorex/bin/rex\" server start >/dev/null;; esac\n"), 0o755)
	os.WriteFile(filepath.Join(fakebin, "loginctl"), []byte("#!/bin/sh\necho \"loginctl $*\" >> \"$HOME/systemd.log\"\n"), 0o755)
	// The CLI copies the rex built for the host's platform, beside it.
	cli := gorexCLIBin(t)
	beside := filepath.Join(filepath.Dir(cli), "rex-linux-"+goArchOf(t))
	os.Symlink(cli, beside)
	dir := testDir(t)
	c, _ := serve(t, dir)
	defer c.Shutdown()
	installed := filepath.Join(remote, ".local", "share", "gorex", "bin", "rex")
	units := filepath.Join(remote, ".config", "systemd", "user")
	// The unit names the rex by its real path.
	realRemote, _ := filepath.EvalSymlinks(remote)
	exe := filepath.Join(realRemote, ".local", "share", "gorex", "bin", "rex")

	// when
	// ... GoRex is installed on the host, then uninstalled
	stdout, stderr, err := gorexCLI(t, socketIn(dir), env, "", "server", "install", "--yes", "--label", "devbox", "ssh://devbox")
	service, _ := os.ReadFile(filepath.Join(units, "gorex.service"))
	socket, _ := os.ReadFile(filepath.Join(units, "gorex.socket"))
	var hosts hostsListOut
	c.Call("hosts.list", map[string]any{}, &hosts)
	_, uninstallOut, uninstallErr := gorexCLI(t, socketIn(dir), env, "", "server", "uninstall", "--yes", "ssh://devbox")
	_, goneErr := os.Stat(filepath.Dir(installed))
	_, unitsErr := os.Stat(filepath.Join(units, "gorex.service"))
	calls, _ := os.ReadFile(filepath.Join(remote, "systemd.log"))

	// then
	// ... the units ran that rex on GoRex's socket with the cgroup delegated, the host was added, and the units and the rex are gone
	wantCalls := fmt.Sprintf("systemctl --user show --property=Version\nsystemctl --user daemon-reload\nsystemctl --user enable --now gorex.socket\nloginctl enable-linger %d\nsystemctl --user disable --now gorex.socket gorex.service\nsystemctl --user daemon-reload\n", os.Getuid())
	if err != nil || !strings.Contains(string(service), "\nExecStart=\""+exe+"\" server run --log-format text\n") || !strings.Contains(string(service), "\nDelegate=yes\n") ||
		!strings.Contains(string(socket), "\nListenStream="+remoteSocket(remote)+"\n") || len(hosts.Hosts) != 1 || !strings.Contains(string(hosts.Hosts[0].raw), `"ssh://devbox"`) ||
		uninstallErr != nil || goneErr == nil || unitsErr == nil || string(calls) != wantCalls {
		t.Errorf("install: %v %q %q\n%s\n%s\nhosts %s; uninstall: %v %q; the rex's folder: %v; the units: %v\ncalls:\n%s", err, stdout, stderr, service, socket, indent(hosts.Hosts), uninstallErr, uninstallOut, goneErr, unitsErr, calls)
	}
}

// goArchOf is this machine's architecture as uname -m names it, in Go's
// name.
func goArchOf(t *testing.T) string {
	out, err := exec.Command("/usr/bin/uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[strings.TrimSpace(string(out))]
}

// sshHostServer runs GoRex's server in a process of its own, with fakeSSH's
// ssh, and connects to it, attached to a session. stop ends the server.
func sshHostServer(t *testing.T, env []string) (c *revConn, session, sock string, stop func()) {
	t.Helper()
	sock = socketIn(testDir(t))
	cmd := guardedCmd(t, gorexCLIBin(t), sock, env, "server", "run", "--listen", Endpoint(sock))
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop = sync.OnceFunc(func() {
		cmd.Process.Signal(os.Interrupt)
		defer time.AfterFunc(10*time.Second, func() { cmd.Process.Kill() }).Stop()
		cmd.Wait()
	})
	t.Cleanup(stop)
	for i := 0; i < 250; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("the server did not start: %s", out.String())
	}
	c, _ = dialRevision(t, sock, `{"type":"hello","api_revision":48}`)
	b, e := c.call(t, "session.create", `{"label":"far"}`)
	if e != nil {
		t.Fatal(e.Message)
	}
	var made createOut
	json.Unmarshal(b, &made)
	c.call(t, "session.attach", `{"session_id":"`+made.SessionID+`"}`)
	return c, made.SessionID, sock, stop
}

// putSSHHost adds an ssh:// host to a server's list, returning its ID.
func putSSHHost(t *testing.T, c *revConn, host string) string {
	b, e := c.call(t, "hosts.put", fmt.Sprintf(`{"host":{"label":%q,"endpoints":["ssh://%[1]s"]}}`, host))
	if e != nil {
		t.Fatal(e.Message)
	}
	var out hostsPutOut
	json.Unmarshal(b, &out)
	return out.Host.ID
}

// TestSSHHostRunsBlocks checks that a server makes, uses and closes a block on
// an ssh:// host of its list, with an ssh that asks nothing, and that no ssh
// outlives the block, a host that refuses forwarding reached all the same.
func TestSSHHostRunsBlocks(t *testing.T) {
	for _, host := range []string{"devbox", "noforward"} {
		t.Run(host, func(t *testing.T) {
			// given
			// ... a server with an ssh:// host in its list
			env, remote, log := fakeSSH(t, true)
			c, session, sock, stop := sshHostServer(t, env)
			id := putSSHHost(t, c, host)

			// when
			// ... a client makes a block there, asks its size, reads it, and closes it
			made, failed := farCall(t, c, "session.new_block", fmt.Sprintf(`{"session_id":%q,"host":%q,%s}`, session, id, farSh))
			var block newBlockOut
			json.Unmarshal([]byte(strings.TrimPrefix(made, "ok ")), &block)
			size, _ := farCall(t, c, "block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"size","args":{}}`, session, block.BlockID))
			ticket, _ := farCall(t, c, "data.connect", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"data_ref_id":"terminal","subprotocol":%q}`, session, block.BlockID, terminalProtocol))
			var data dataConnectOut
			json.Unmarshal([]byte(strings.TrimPrefix(ticket, "ok ")), &data)
			raw, _ := base64.RawURLEncoding.DecodeString(data.Ticket)
			reader, err := dialSocket(sock)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			stream, _, _, err := reader.dialData(append([]byte{msgHello}, raw...))
			if err != nil {
				t.Fatalf("its stream: %v", err)
			}
			_, screen, err := stream.Read(t.Context())
			stream.CloseNow()
			there, _ := DialCLI(context.Background(), remoteSocket(remote))
			var sessions json.RawMessage
			there.Call("session.list", nil, &sessions)
			there.Close()
			closed, _ := farCall(t, c, "block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, session, block.BlockID))
			calls, _ := os.ReadFile(log)

			// then
			// ... it ran on the host, in batch mode, and its ssh ends a while after it
			if !failed || err != nil || len(screen) == 0 || !strings.Contains(size, `"columns":80`) || !strings.Contains(string(sessions), "far (remote)") || !strings.HasPrefix(closed, "ok") {
				t.Errorf("made %s, its size %s, the host's sessions %s, closing it %s; ssh ran:\n%s", made, size, sessions, closed, calls)
			}
			for _, l := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
				if strings.Contains(l, "-- ssh://") && (!strings.Contains(l, "BatchMode=yes") || strings.Contains(l, "ForwardAgent=yes")) {
					t.Errorf("ssh ran as %s", l)
				}
			}
			within(t, 20*time.Second, "its ssh ends", func() bool { return len(fakessh.Running(log)) == 0 })

			// when
			// ... the server stops with another block there
			farCall(t, c, "session.new_block", fmt.Sprintf(`{"session_id":%q,"host":%q,%s}`, session, id, farSh))
			stop()

			// then
			// ... no ssh is left
			within(t, 5*time.Second, "no ssh is left", func() bool { return len(fakessh.Running(log)) == 0 })
		})
	}
}

// TestSSHHostNamesNoVariable checks that a host whose server says it listens at
// a path with ${NAME} in it is refused: ssh would put this machine's value there,
// and send it to the host.
func TestSSHHostNamesNoVariable(t *testing.T) {
	// given
	// ... a host with a rex that answers with such a path
	env, remote, log := fakeSSH(t, false)
	bin := filepath.Join(remote, ".local", "share", "gorex", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "rex"), []byte("#!/bin/sh\necho '{\"endpoint\":\"unix:///x/${HOME}\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the command line reaches for its server
	_, stderr, err := sshCLI(t, env, "-S", "ssh://devbox", "ls")

	// then
	// ... it says why it does not, and forwards nothing
	if err == nil || !strings.Contains(stderr, "ssh cannot forward") || len(forwardSockets(log)) != 0 {
		t.Errorf("%v: %s; forwarded %q", err, stderr, forwardSockets(log))
	}
}

// TestSSHHostAsksNoOne checks that a host whose ssh refuses, asks, or never
// answers fails the block in a bounded time, saying why, and holds up nothing.
func TestSSHHostAsksNoOne(t *testing.T) {
	// given
	// ... a server with ssh:// hosts that cannot be reached
	env, _, log := fakeSSH(t, true)
	c, session, _, _ := sshHostServer(t, env)
	for host, why := range map[string]string{
		"refused":  "Permission denied (publickey,password)",
		"stranger": "Host key verification failed",
		"asker":    "Permission denied (publickey)",
		"slow":     "",
	} {
		t.Run(host, func(t *testing.T) {
			id := putSSHHost(t, c, host)

			// when
			// ... a client asks for a block there, and for its sessions after it
			at := time.Now()
			send(t, c.ws, fmt.Sprintf(`{"type":"request","id":"far","method":"session.new_block","payload":{"session_id":%q,"host":%q,%s}}`, session, id, farSh))
			var got string
			listed := time.Duration(0)
			send(t, c.ws, `{"type":"request","id":"list","method":"session.list","payload":{}}`)
			for got == "" || listed == 0 {
				_, b, err := c.ws.Read(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				var r response
				json.Unmarshal(b, &r)
				switch {
				case r.ID == "far" && r.Error != nil:
					got = fmt.Sprintf("%d %s: %s", r.Error.Status, r.Error.Code, r.Error.Message)
				case r.ID == "far":
					got = string(b)
				case r.ID == "list":
					listed = time.Since(at)
				}
			}

			// then
			// ... the block fails in ssh's words, in time, and the list did not wait
			if !strings.HasPrefix(got, `409 conflict: creating "com.superlogical.terminal.shell": the host could not be reached: connecting to host "`+host+`": ssh://`+host+`: `) || !strings.Contains(got, why) {
				t.Errorf("the client got %s", got)
			}
			if took := time.Since(at); took > hostWaits.dial+5*time.Second || listed > 2*time.Second {
				t.Errorf("it took %v, and the list %v", took, listed)
			}
			within(t, 5*time.Second, "no ssh is left", func() bool { return len(fakessh.Running(log)) == 0 })
		})
	}
}
