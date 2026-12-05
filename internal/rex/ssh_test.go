//go:build darwin || linux

package rex

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The ssh:// tests run GoRex's CLI with fakeSSH's ssh first on its PATH:
// the test binary, which reaches a "host" that is this machine with a
// home of the test's own, so that no test ever runs the account's ssh.

// fakeSSHEnv is set, to the remote home, when the test binary runs as
// fakeSSH's ssh; TestMain hands it to fakeSSHMain.
const fakeSSHEnv = "GOREX_FAKE_SSH_HOME"

// fakeSSHDirs holds the directories of the fake ssh programs tests made,
// which a CLI pointed at an ssh:// address must find first on its PATH.
var fakeSSHDirs sync.Map

// fakeSSH makes an ssh that reaches, at any ssh:// address, a host whose
// home is remote, logging each call to log; with gorex true, GoRex's rex
// is installed in that home as rex server install puts it. It returns the
// CLI's environment for it: its PATH, then a home of the test's own.
func fakeSSH(t *testing.T, gorex bool) (env []string, remote, log string) {
	t.Helper()
	dir, remote := testDir(t), testDir(t)
	log = filepath.Join(dir, "ssh.log")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nexport %s='%s' GOREX_FAKE_SSH_LOG='%s'\nexec '%s' -- \"$@\"\n", fakeSSHEnv, remote, log, exe)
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
	return []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + testDir(t)}, remote, log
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

// fakeSSHMain is ssh for a host on this machine: it logs its arguments,
// runs a command with sh in the remote home, its /Applications there too, without this one's Rex and
// GoRex variables, forwards -L between sockets, and answers -O at once.
// Some hosts fail as a real one would: refused refuses every login,
// noforward refuses forwarded connections, and asker asks its passphrase
// through SSH_ASKPASS first, as ssh does with SSH_ASKPASS_REQUIRE=force.
func fakeSSHMain(remote, log string, args []string) int {
	if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, strings.Join(args, " "))
		f.Close()
	}
	var forwards []string
	control := false
	i := 0
options:
	for ; i < len(args); i++ {
		switch args[i] {
		case "-T", "-N":
		case "-o":
			i++
		case "-L":
			i++
			forwards = append(forwards, args[i])
		case "-O":
			i++
			control = true
		case "--":
			i++
			break options
		default:
			break options
		}
	}
	host := strings.TrimPrefix(args[i], "ssh://")
	command := args[i+1:]
	switch {
	case control:
		return 0
	case host == "refused":
		fmt.Fprintln(os.Stderr, "tester@refused: Permission denied (publickey,password).")
		return 255
	case host == "asker":
		out, err := exec.Command(os.Getenv("SSH_ASKPASS"), "Enter passphrase for key '/k': ").Output()
		if err != nil || strings.TrimSpace(string(out)) != "sesame" {
			fmt.Fprintln(os.Stderr, "tester@asker: Permission denied (publickey).")
			return 255
		}
	}
	if len(forwards) > 0 {
		local, sock, _ := strings.Cut(forwards[0], ":")
		os.Remove(local)
		l, err := net.Listen("unix", local)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 255
		}
		for n := 2; ; n++ {
			c, err := l.Accept()
			if err != nil {
				return 255
			}
			if host == "noforward" {
				fmt.Fprintf(os.Stderr, "channel %d: open failed: administratively prohibited: open failed\n", n)
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				s, err := net.Dial("unix", sock)
				if err != nil {
					return
				}
				defer s.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(c, s); done <- struct{}{} }()
				go func() { io.Copy(s, c); done <- struct{}{} }()
				<-done
			}()
		}
	}
	// The host's /Applications is in its home, so that no app of this
	// machine's is ever run.
	cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(strings.Join(command, " "), `"/Applications/`, `"`+remote+`/Applications/`))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") && !strings.HasPrefix(kv, "GOREX_") && !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "SSH_ASKPASS") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+remote, "PATH="+filepath.Join(remote, "fakebin")+":/usr/bin:/bin")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Run()
	return cmd.ProcessState.ExitCode()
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
	return gorexCLI(t, filepath.Join(testDir(t), "unused.sock"), env, "", args...)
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
	cmd := guardedCmd(t, gorexCLIBin(t), filepath.Join(testDir(t), "unused.sock"), env, "__internal", "ssh-tunnel", "ssh://asker")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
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

// TestServerInstallSSH checks that rex server install ssh://HOST puts
// GoRex's rex in GoRex's own directory on the host, starts its server and
// adds the host, and that rex server uninstall removes the rex again.
func TestServerInstallSSH(t *testing.T) {
	// given
	// ... a Linux host without GoRex, and this machine's own server, which keeps the hosts
	env, remote, _ := fakeSSH(t, false)
	fakebin := filepath.Join(remote, "fakebin")
	os.MkdirAll(fakebin, 0o755)
	os.WriteFile(filepath.Join(fakebin, "uname"), []byte("#!/bin/sh\ncase $1 in -s) echo Linux;; *) exec /usr/bin/uname \"$@\";; esac\n"), 0o755)
	// The CLI copies the rex built for the host's platform, beside it.
	cli := gorexCLIBin(t)
	beside := filepath.Join(filepath.Dir(cli), "rex-linux-"+goArchOf(t))
	os.Symlink(cli, beside)
	dir := testDir(t)
	c, _ := serve(t, dir)
	defer c.Shutdown()
	installed := filepath.Join(remote, ".local", "share", "gorex", "bin", "rex")

	// when
	// ... GoRex is installed on the host, then uninstalled
	stdout, stderr, err := gorexCLI(t, socketIn(dir), env, "", "server", "install", "--yes", "--label", "devbox", "ssh://devbox")
	_, statErr := os.Stat(installed)
	var hosts hostsListOut
	c.Call("hosts.list", map[string]any{}, &hosts)
	_, uninstallOut, uninstallErr := gorexCLI(t, socketIn(dir), env, "", "server", "uninstall", "--yes", "ssh://devbox")
	_, goneErr := os.Stat(filepath.Dir(installed))

	// then
	// ... the rex was there with a server answering, the host was added, and the rex is gone
	if err != nil || statErr != nil || len(hosts.Hosts) != 1 || !strings.Contains(string(hosts.Hosts[0].raw), `"ssh://devbox"`) || uninstallErr != nil || goneErr == nil {
		t.Errorf("install: %v %q %q (%v); hosts %s; uninstall: %v %q; the rex's folder: %v", err, stdout, stderr, statErr, indent(hosts.Hosts), uninstallErr, uninstallOut, goneErr)
	}
}

// goArchOf is this machine's architecture as uname -m names it, in Go's
// name.
func goArchOf(t *testing.T) string {
	out, err := exec.Command("/usr/bin/uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[strings.TrimSpace(string(out))]
}
