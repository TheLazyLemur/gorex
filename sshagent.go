package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
	"golang.org/x/crypto/ssh/agent"
)

// The SSH agent the app's ssh asks for keys when it reaches ssh:// hosts,
// as Rex's app chooses it on Remote Hosts: the app's own, an agent of
// this machine's at the sockets Rex's app looks for it at, or a custom
// socket. The helper's ssh gets it as its SSH_AUTH_SOCK, so a host whose
// ~/.ssh/config sets IdentityAgent keeps its own.

// sshAgent is an agent SSH agent offers: its value, as the action spells
// it, its name, and where its socket may be, the first there chosen.
type sshAgent struct {
	value, label string
	sockets      []string
}

var sshAgents = []sshAgent{
	{"system", "System", nil},
	{"secretive", "Secretive", []string{"~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"}},
	{"1password", "1Password", []string{"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock", "~/.1password/agent.sock"}},
	{"bitwarden", "Bitwarden", []string{"~/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock", "~/.bitwarden-ssh-agent.sock"}},
	{"yubikey_agent", "yubikey-agent", []string{"/opt/homebrew/var/run/yubikey-agent.sock", "/usr/local/var/run/yubikey-agent.sock"}},
	{"gpg_agent", "gpg-agent", []string{"~/.gnupg/S.gpg-agent.ssh"}},
	{"custom", "Custom", nil},
}

// sshAgentSettings are Remote Hosts' SSH section, as Rex's: the agent,
// a custom agent's socket, shown while Custom is chosen, and the agent's
// status, checked again as either changes.
func sshAgentSettings() []*setting {
	var values, labels []string
	for _, g := range sshAgents {
		values, labels = append(values, g.value), append(labels, g.label)
	}
	recheck := func(s *shared) {
		if w := s.settings; w != nil {
			w.checkAgent()
		}
	}
	path := text("remoteHosts", "SSH", "SSH agent socket", "remote_hosts.ssh.custom_path", "SSH Agent Socket",
		"The path of a custom agent's socket.", "~/.ssh/agent.sock", &prefs.SSHAgentPath)
	path.shown = func() bool { g, _ := chosenAgent(); return g.value == "custom" }
	return []*setting{
		then(choice("remoteHosts", "SSH", "SSH agent", "remote_hosts.ssh.agent", "SSH Agent",
			"Where ssh finds keys for ssh:// hosts: the macOS agent, an agent on this Mac, or a custom socket.", &prefs.SSHAgent, "system", values, labels), recheck),
		then(path, recheck),
		{page: "remoteHosts", section: "SSH", title: "SSH agent status", kind: rowSetting, help: "Whether the chosen agent answers, and how many keys it holds.",
			row: (*settingsWindow).agentStatusRow},
	}
}

// checkAgent checks the agent again, for its status row.
func (w *settingsWindow) checkAgent() {
	hosts := w.hosts
	g, sock := chosenAgent()
	go func() {
		note := agentStatus(g, sock, hosts)
		w.post(func() { w.agentNote = note })
	}()
}

func (w *settingsWindow) agentStatusRow(c *ui.Context, k *colors) {
	ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Text(c, w.agentNote).FontSize(12.5).TextColor(k.textMuted).Selectable()
		if ui.Button(c, "Check Again").Clicked() {
			w.checkAgent()
		}
	})
}

// chosenAgent is the agent chosen and its socket: for System, the app's
// own SSH_AUTH_SOCK; for Custom, the path set, "" for none.
func chosenAgent() (sshAgent, string) {
	i := max(slices.IndexFunc(sshAgents, func(g sshAgent) bool { return g.value == prefs.SSHAgent }), 0)
	g := sshAgents[i]
	switch g.value {
	case "system":
		return g, os.Getenv("SSH_AUTH_SOCK")
	case "custom":
		if prefs.SSHAgentPath == "" {
			return g, ""
		}
		return g, homePath(prefs.SSHAgentPath)
	}
	for _, s := range g.sockets {
		if _, err := os.Stat(homePath(s)); err == nil {
			return g, homePath(s)
		}
	}
	return g, homePath(g.sockets[0])
}

// homePath is p with a leading ~/ the home.
func homePath(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, rest)
	}
	return p
}

// agentEnv is what the helper's environment adds for the agent chosen:
// nothing for System, which is the app's own, or a custom agent with no
// path.
func agentEnv() []string {
	g, sock := chosenAgent()
	if g.value == "system" || sock == "" {
		return nil
	}
	return []string{"SSH_AUTH_SOCK=" + sock}
}

// agentStatus is SSH agent status, in Rex's words: whether the agent
// chosen answers and how many keys it holds, and the hosts of those
// saved whose ~/.ssh/config gives them an agent of their own. It runs off
// the main thread, so the agent chosen (chosenAgent) is taken on it.
func agentStatus(g sshAgent, sock string, hosts []hostEntry) string {
	note := agentNote(g, sock)
	if ownAgent := hostsWithAgent(hosts); len(ownAgent) == 1 {
		note += " ~/.ssh/config sets IdentityAgent for " + ownAgent[0] + ", so ssh uses that agent for it."
	} else if len(ownAgent) > 1 {
		note += fmt.Sprintf(" ~/.ssh/config sets IdentityAgent for %d hosts, so ssh uses those agents for them.", len(ownAgent))
	}
	return note
}

func agentNote(g sshAgent, sock string) string {
	name := g.label
	switch g.value {
	case "system":
		n, err := agentKeys(sock)
		switch {
		case sock == "" || err != nil:
			return "The macOS agent isn’t available. ssh uses your key files."
		case n == 0:
			return "The macOS agent has no keys. ssh uses your key files."
		}
		return "The macOS agent holds " + keyCount(n) + "."
	case "custom":
		if sock == "" {
			return "Enter the full path of an agent’s socket."
		}
		name = "The agent"
	}
	fi, err := os.Stat(sock)
	switch {
	case err != nil && g.value == "custom":
		return "Nothing is at that path. Start the agent, or check the path."
	case err != nil:
		return name + " isn’t running. Open it, then check again."
	case fi.Mode().Type() != os.ModeSocket:
		return "That file isn’t a socket. An agent’s socket usually ends in .sock or .ssh."
	}
	n, err := agentKeys(sock)
	switch {
	case err != nil:
		return name + " didn’t answer at " + sock + "."
	case n == 0:
		return name + " answered, but it has no keys. Add a key to it, or unlock it."
	}
	return name + " holds " + keyCount(n) + "."
}

func keyCount(n int) string {
	if n == 1 {
		return "1 key"
	}
	return fmt.Sprintf("%d keys", n)
}

// agentKeys asks the agent at sock how many keys it holds, as ssh-add -l
// does.
func agentKeys(sock string) (int, error) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	list, err := agent.NewClient(c).List()
	return len(list), err
}

// hostsWithAgent are the saved ssh:// hosts whose ssh configuration sets
// an IdentityAgent other than SSH_AUTH_SOCK, as ssh -G reads it.
func hostsWithAgent(hosts []hostEntry) []string {
	var out []string
	for _, h := range hosts {
		i := slices.IndexFunc(h.Endpoints, func(e string) bool { return strings.HasPrefix(e, "ssh://") })
		if i < 0 {
			continue
		}
		u, err := url.Parse(h.Endpoints[i])
		if err != nil {
			continue
		}
		args := []string{"-G"}
		if u.Port() != "" {
			args = append(args, "-p", u.Port())
		}
		if u.User != nil {
			args = append(args, "-l", u.User.Username())
		}
		b, _ := exec.Command("ssh", append(args, "--", u.Hostname())...).Output()
		for line := range strings.Lines(string(b)) {
			v, ok := strings.CutPrefix(strings.TrimSpace(line), "identityagent ")
			if ok && v != "SSH_AUTH_SOCK" && v != "$SSH_AUTH_SOCK" {
				out = append(out, h.Label)
			}
		}
	}
	return out
}
