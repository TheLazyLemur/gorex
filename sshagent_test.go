package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"gorex/internal/fakessh"
)

// throwawayAgent serves an agent holding keys keys at a socket in a
// directory of the test's, never one of this machine's agents.
func throwawayAgent(t *testing.T, keys int) string {
	t.Helper()
	dir := testDir(t)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ring := agent.NewKeyring()
	for range keys {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { agent.ServeAgent(ring, c); c.Close() }()
		}
	}()
	return sock
}

// TestSSHAgentStatus checks that Remote Hosts' SSH agent status says, in
// Rex's words, whether the agent its actions chose answers and how many
// keys it holds, and which saved hosts ~/.ssh/config gives an agent of
// their own.
func TestSSHAgentStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SSH agent chooses among agents at Unix sockets, as Rex's app does on macOS; Windows' ssh asks its agent at a named pipe, which GoRex does not read yet")
	}
	// given
	// ... the app and its Settings, which check the agent as it changes; the test's own agents, one with a key and one without; a socket nothing listens on, and a file
	keepPrefs(t)
	a, _ := newTestApp(t)
	openSettings(t, a)
	one, none := throwawayAgent(t, 1), throwawayAgent(t, 0)
	t.Setenv("SSH_AUTH_SOCK", throwawayAgent(t, 2))
	dead := filepath.Join(filepath.Dir(none), "dead.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: dead, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	file := filepath.Join(filepath.Dir(none), "agent.txt")
	os.WriteFile(file, nil, 0o600)
	// ... ssh's configuration giving one saved host an agent, read by the fake ssh
	bin := testDir(t)
	t.Cleanup(func() { os.RemoveAll(bin) })
	script, err := fakessh.Script(bin, filepath.Join(bin, "ssh.log"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755)
	t.Setenv("PATH", bin+":/usr/bin:/bin")
	os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".ssh"), 0o700)
	os.WriteFile(filepath.Join(os.Getenv("HOME"), ".ssh", "config"), []byte("Host keyed\n  IdentityAgent /nowhere/agent.sock\n"), 0o600)
	hosts := []hostEntry{{Label: "keyed", Endpoints: []string{"ssh://keyed"}}, {Label: "plain", Endpoints: []string{"ssh://plain"}}}
	cases := []struct {
		agent, path, want string
	}{
		{"system", "", "The macOS agent holds 2 keys."},
		{"gpg_agent", "", "gpg-agent isn’t running. Open it, then check again."},
		{"custom", "", "Enter the full path of an agent’s socket."},
		{"custom", one, "The agent holds 1 key."},
		{"custom", none, "The agent answered, but it has no keys. Add a key to it, or unlock it."},
		{"custom", dead, "The agent didn’t answer at " + dead + "."},
		{"custom", file, "That file isn’t a socket. An agent’s socket usually ends in .sock or .ssh."},
		{"custom", file + ".gone", "Nothing is at that path. Start the agent, or check the path."},
	}

	// when
	// ... each agent and path is chosen through Rex's actions, and the status read
	var got []string
	for _, c := range cases {
		run(a, "client.setting.remote_hosts.ssh.agent", map[string]any{"value": c.agent})
		run(a, "client.setting.remote_hosts.ssh.custom_path", map[string]any{"value": c.path})
		g, sock := chosenAgent()
		got = append(got, agentStatus(g, sock, nil))
	}
	g, sock := chosenAgent()
	withHosts := agentStatus(g, sock, hosts)

	// then
	// ... each status is Rex's
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s %q: status %q, want %q", c.agent, c.path, got[i], c.want)
		}
	}
	// ... and the saved host whose configuration names an agent is named
	if want := "Nothing is at that path. Start the agent, or check the path. ~/.ssh/config sets IdentityAgent for keyed, so ssh uses that agent for it."; withHosts != want {
		t.Errorf("with hosts %q, want %q", withHosts, want)
	}
}

// TestSSHAgentForHosts checks that the app's ssh to an ssh:// host asks
// the agent SSH agent chose for keys, and with System, the app's own.
func TestSSHAgentForHosts(t *testing.T) {
	// given
	// ... the app, a helper that writes down its environment, with the agent ssh would ask, and a custom agent chosen
	keepPrefs(t)
	a, _ := newTestApp(t)
	t.Setenv("SSH_AUTH_SOCK", "/the/app's/own.sock")
	out := filepath.Join(t.TempDir(), "env")
	t.Setenv("STANDIN_STEPS", "env "+out)
	was := rexCLI
	rexCLI = func() string { return standinBin }
	t.Cleanup(func() { rexCLI = was })
	run(a, "client.setting.remote_hosts.ssh.agent", map[string]any{"value": "custom"})
	run(a, "client.setting.remote_hosts.ssh.custom_path", map[string]any{"value": "~/agent.sock"})

	// when
	// ... the helper runs for a host, then again with System chosen
	first, err := a.startTunnel("h", "ssh://h")
	if err != nil {
		t.Fatal(err)
	}
	<-first.ended
	custom, _ := os.ReadFile(out)
	run(a, "client.setting.remote_hosts.ssh.agent", map[string]any{"value": "system"})
	second, err := a.startTunnel("h", "ssh://h")
	if err != nil {
		t.Fatal(err)
	}
	<-second.ended
	own, _ := os.ReadFile(out)

	// then
	// ... the first asked the custom agent, its ~ the home's, and the second the app's own
	if want := "\nSSH_AUTH_SOCK=" + filepath.Join(os.Getenv("HOME"), "agent.sock") + "\n"; !strings.Contains(string(custom), want) {
		t.Errorf("the first helper's environment lacks %q:\n%s", want, custom)
	}
	if want := "\nSSH_AUTH_SOCK=/the/app's/own.sock\n"; !strings.Contains(string(own), want) {
		t.Errorf("the second helper's environment lacks %q:\n%s", want, own)
	}
}
