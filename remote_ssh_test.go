package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/fakessh"
	"gorex/internal/rex"
)

// userHome is the user's home, before a test sets its own.
var userHome, _ = os.UserHomeDir()

// cliBuild is GoRex's rex CLI, built once for the tests that run it.
var cliBuild struct {
	once     sync.Once
	bin, out string
	err      error
}

// gorexCLI is GoRex's rex CLI, built from this module.
func gorexCLI(t *testing.T) string {
	t.Helper()
	cliBuild.once.Do(func() {
		dir, err := os.MkdirTemp("", "gorex-cli")
		if err != nil {
			cliBuild.err = err
			return
		}
		afterTests = append(afterTests, func() { os.RemoveAll(dir) })
		cliBuild.bin = filepath.Join(dir, "rex")
		cmd := exec.Command("go", "build", "-o", cliBuild.bin, "gorex/cmd/rex")
		// Go keeps its modules and builds under the user's home, not the
		// test's, whose read-only module cache would outlive the test.
		cmd.Env = append(os.Environ(), "HOME="+userHome)
		out, err := cmd.CombinedOutput()
		cliBuild.out, cliBuild.err = string(out), err
	})
	if cliBuild.err != nil {
		t.Fatalf("building rex: %v\n%s", cliBuild.err, cliBuild.out)
	}
	return cliBuild.bin
}

// sshHosts puts fakessh's ssh first on the PATH, reaching at any ssh://
// address a home with GoRex's rex installed, and the app's rex CLI in its
// place, and starts that home's GoRex server, which the host's rex finds
// running; it returns that server's instance.
func sshHosts(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh's host is this machine, where it runs what ssh is given with /bin/sh, as an ssh:// host does; Windows has no /bin/sh")
	}
	bin, remote := testDir(t), testDir(t)
	t.Cleanup(func() { os.RemoveAll(bin); os.RemoveAll(remote) })
	script, err := fakessh.Script(remote, filepath.Join(bin, "ssh.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cli := gorexCLI(t)
	installed := filepath.Join(remote, ".local", "share", "gorex", "bin")
	if err := os.MkdirAll(installed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cli, filepath.Join(installed, "rex")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	was := rexCLI
	rexCLI = func() string { return cli }
	t.Cleanup(func() { rexCLI = was })

	dir := filepath.Join(remote, ".config", "GoRex")
	if runtime.GOOS == "darwin" {
		dir = filepath.Join(remote, "Library", "Application Support", "GoRex")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	o := rex.DefaultOptions(dir)
	o.Shell, o.ExitEmpty = testShell.path, false
	go rex.ServeWith(o)
	var c *rex.Client
	for i := 0; i < 250 && c == nil; i++ {
		time.Sleep(20 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, _ = rex.DialCLI(ctx, o.Socket)
		cancel()
	}
	if c == nil {
		t.Fatal("the host's server did not start")
	}
	var status struct {
		InstanceID string `json:"instance_id"`
	}
	if err := c.Call("server.status", map[string]any{}, &status); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Shutdown(); time.Sleep(100 * time.Millisecond) })
	return status.InstanceID
}

// TestAddSSHHost checks that Add Remote Host… takes an ssh:// address,
// asks ssh's question for a key's passphrase as Rex's app does, shows the
// host's server once its helper is ready, and stops the helper once
// Disconnect Host… lets the host go.
func TestAddSSHHost(t *testing.T) {
	// given
	// ... the app, and a host whose ssh asks for a key's passphrase
	a, tt := newTestApp(t)
	there := sshHosts(t)

	// when
	// ... Add Remote Host… takes its address, the passphrase is typed, and then Disconnect Host… chooses it
	pick(t, a, tt, "client.host.add", "ssh://asker", func() bool { return true })
	waitFor(t, tt, "ssh's question", func() bool { return a.prompt != nil })
	asked := *a.prompt
	tt.Type("sesame")
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" && a.err == "" })
	shown, hosts, tunnel := instance(t, a), ownHosts(t), a.tunnel.(*sshTunnel)
	pick(t, a, tt, "client.host.disconnect", "asker", func() bool { return true })
	waitFor(t, tt, "the helper to end", func() bool {
		select {
		case <-tunnel.ended:
			return true
		default:
			return false
		}
	})

	// then
	// ... the passphrase was asked hidden, in Rex's words, the host kept and its server shown
	if asked.p.Title != "Enter Passphrase" || asked.message != "asker needs the passphrase for /k." || !asked.secret {
		t.Errorf("asked %q, %q, secret %v", asked.p.Title, asked.message, asked.secret)
	}
	if hosts != "asker ssh://asker" || shown != there {
		t.Errorf("hosts %q, showing server %s, the host's %s", hosts, shown, there)
	}
}

// TestTrustSSHHost checks that a host ssh does not know is shown, as Rex's
// app shows it, with its key's fingerprint, and Trust and Connect trusts
// it.
func TestTrustSSHHost(t *testing.T) {
	// given
	// ... the app, and a host whose key ssh does not know
	a, tt := newTestApp(t)
	there := sshHosts(t)

	// when
	// ... Add Remote Host… takes its address, and Trust and Connect is chosen
	pick(t, a, tt, "client.host.add", "ssh://stranger", func() bool { return true })
	waitFor(t, tt, "ssh's question", func() bool { return a.prompt != nil })
	asked := *a.prompt
	rows := a.paletteItems()
	tt.Key(0, ui.KeyEnter)
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" && a.err == "" })

	// then
	// ... the question had Rex's title, the fingerprint, and the one row, and the host's server is shown
	if asked.p.Title != "Trust This Host?" || asked.message != "This is the first connection to stranger. ED25519 key fingerprint is SHA256:Kx3fakeFingerprintForTests." ||
		len(rows) != 1 || rows[0].title != "Trust and Connect" || instance(t, a) != there {
		t.Errorf("asked %q, %q with %d rows; showing server %s, the host's %s", asked.p.Title, asked.message, len(rows), instance(t, a), there)
	}
}

// TestSSHHostFails checks that a host ssh cannot log in to, and one whose
// question is canceled, are not added, the window saying why.
func TestSSHHostFails(t *testing.T) {
	cases := []struct {
		name, address, why string
		answer             func(tt *ui.Tester)
	}{
		{"refused", "ssh://refused", "Couldn't add ssh://refused: connecting to Rex server ssh://refused: ssh authentication failed (ssh://refused): tester@refused: Permission denied (publickey,password).", func(*ui.Tester) {}},
		{"canceled", "ssh://asker", "Couldn't add ssh://asker: Connection Canceled. You canceled a question from ssh.", func(tt *ui.Tester) { tt.Key(0, ui.KeyEscape) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... the app, and a host ssh reaches
			a, tt := newTestApp(t)
			sshHosts(t)

			// when
			// ... Add Remote Host… takes its address, and any question ssh asks is canceled
			pick(t, a, tt, "client.host.add", c.address, func() bool { return true })
			waitFor(t, tt, "a question or an error", func() bool { return a.prompt != nil || a.err != "" && a.err != "Connecting to "+c.address+"…" })
			c.answer(tt)
			waitFor(t, tt, "the error", func() bool { return a.prompt == nil && a.err != "Connecting to "+c.address+"…" })

			// then
			// ... the window says why, and the host is not kept
			if a.err != c.why || ownHosts(t) != "" || a.remote != nil {
				t.Errorf("error %q, hosts %q, showing %+v", a.err, ownHosts(t), a.remote)
			}
		})
	}
}
