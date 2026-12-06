package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// The app reaches an ssh:// host as Rex's app does: it runs its rex's
// __internal ssh-tunnel for the host, asks ssh's questions in the palette
// as the helper hands them over, connects to the socket the helper says
// is ready, follows its state as it makes a dropped forward again, says
// why it ended by its error_kind, and stops it once the app no longer
// shows the host. The JSON lines are internal/cli/ssh_helper.go's.

// rexCLI is the rex CLI the app ships, which runs the helper; empty for
// an app built without it. Tests put a CLI they built in its place.
var rexCLI = func() string {
	if d := binDir(); d != "" {
		return filepath.Join(d, "rex")
	}
	return ""
}

// helperLine is one of the helper's lines.
type helperLine struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Socket    string `json:"socket"`
	State     string `json:"state"`
	Kind      string `json:"kind"`
	Text      string `json:"text"`
	Mode      string `json:"mode"`
	Reason    string `json:"reason"`
	ErrorKind string `json:"error_kind"`
}

// sshTunnel is the helper run for an ssh:// host, labelled label.
type sshTunnel struct {
	label string
	in    io.WriteCloser
	ready chan string   // the socket, once ready
	ended chan struct{} // closed once the helper's output ends

	mu       sync.Mutex
	exit     helperLine // the helper's exit line
	canceled bool       // the app canceled one of ssh's questions
	stopped  bool
}

// startTunnel runs the helper for an ssh:// endpoint of the host label.
func (s *shared) startTunnel(label, endpoint string) (*sshTunnel, error) {
	bin := rexCLI()
	if bin == "" {
		return nil, errors.New("this GoRex has no rex CLI to reach ssh:// hosts with")
	}
	cmd := exec.Command(bin, "__internal", "ssh-tunnel", endpoint)
	if env := agentEnv(); env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = log.Writer()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	t := &sshTunnel{label: label, in: in, ready: make(chan string, 1), ended: make(chan struct{})}
	go func() {
		s.readTunnel(t, out)
		cmd.Wait()
	}()
	return t, nil
}

// readTunnel follows the helper's lines until they end.
func (s *shared) readTunnel(t *sshTunnel, out io.Reader) {
	defer close(t.ended)
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		var m helperLine
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
			log.Printf("ssh-tunnel %s: %q: %v", t.label, lines.Bytes(), err)
			continue
		}
		switch m.Type {
		case "ready":
			select {
			case t.ready <- m.Socket:
			default:
			}
		case "prompt":
			s.askSSH(t, m)
		case "done":
			s.eachWindow(func(w *App) { w.closePrompt(t.callID(m.ID)) })
		case "state":
			s.tunnelState(t, m)
		case "exit":
			t.mu.Lock()
			t.exit = m
			t.mu.Unlock()
		}
	}
}

// connect connects to the host's server once the helper says its socket
// is ready, waiting for ssh's questions to be answered first, or fails
// as the helper ends.
func (t *sshTunnel) connect() (*rex.Client, error) {
	select {
	case sock := <-t.ready:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return rex.DialApp(ctx, rex.Endpoint(sock))
	case <-t.ended:
		return nil, t.failure()
	}
}

// failure is why the helper ended, said by its error_kind, with Rex's
// headings.
func (t *sshTunnel) failure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.exit
	switch {
	case t.canceled:
		return errors.New("Connection Canceled. You canceled a question from ssh.")
	case m.Type == "":
		return errors.New("its ssh helper ended without saying why")
	case m.ErrorKind == "host_key" && strings.Contains(m.Reason, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return errors.New("Host Key Changed. " + m.Reason)
	case m.ErrorKind == "host_key":
		return errors.New("Host Key Refused. " + m.Reason)
	}
	return errors.New(m.Reason)
}

// send writes a line to the helper.
func (t *sshTunnel) send(v map[string]string) {
	b, _ := json.Marshal(v)
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.stopped {
		t.in.Write(append(b, '\n'))
	}
}

// stop asks the helper to stop, and closes its input, which ends it too.
func (t *sshTunnel) stop() {
	t.send(map[string]string{"type": "stop"})
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.stopped {
		t.stopped = true
		t.in.Close()
	}
}

// callID names a question of the helper's as the palette's prompts are
// named.
func (t *sshTunnel) callID(id string) string {
	return fmt.Sprintf("ssh %p %s", t, id)
}

// askSSH asks one of ssh's questions in the front window's palette, and
// answers the helper; with no window to ask in, it cancels it.
func (s *shared) askSSH(t *sshTunnel, m helperLine) {
	answer := func(result map[string]any) {
		if _, ok := result["cancelled"]; ok {
			t.mu.Lock()
			t.canceled = true
			t.mu.Unlock()
			t.send(map[string]string{"type": "cancel", "id": m.ID})
			return
		}
		text, _ := result["text"].(string)
		if ids, ok := result["ids"].([]string); ok && len(ids) > 0 {
			text = ids[0]
		}
		t.send(map[string]string{"type": "answer", "id": m.ID, "text": text})
	}
	w := s.front()
	if w == nil {
		answer(map[string]any{"cancelled": true})
		return
	}
	sp := sshPrompt(t.label, m)
	sp.callID, sp.answer = t.callID(m.ID), answer
	w.update(func() { w.openPrompt(sp) })
}

// sshPrompt is how the palette asks one of ssh's questions, in Rex's
// words: a host's key to trust with its fingerprint, a key's passphrase
// or a security key's PIN, hidden, or any other question as ssh asks it.
func sshPrompt(host string, m helperLine) *shownPrompt {
	text := strings.TrimSpace(m.Text)
	sp := &shownPrompt{p: rexlua.Prompt{Kind: "input"}, chosen: map[string]bool{}, secret: m.Kind == "secret"}
	switch {
	case m.Kind == "confirm" && strings.Contains(text, "authenticity of host"):
		sp.p = rexlua.Prompt{Kind: "pick", Title: "Trust This Host?", Items: []rexlua.PromptItem{{ID: "yes", Title: "Trust and Connect"}}}
		sp.message = "This is the first connection to " + host + "."
		for _, l := range strings.Split(text, "\n") {
			if strings.Contains(l, "key fingerprint is") {
				sp.message += " " + strings.TrimSpace(l)
			}
		}
	case strings.Contains(strings.ToLower(text), "passphrase"):
		sp.p.Title = "Enter Passphrase"
		key := strings.TrimSuffix(text[strings.LastIndex(text, " for ")+len(" for "):], ":")
		sp.message = host + " needs the passphrase for " + strings.Trim(strings.TrimPrefix(key, "key "), "'") + "."
	case strings.Contains(text, "PIN"):
		sp.p.Title, sp.message = "Enter Security Key PIN", host+" needs your security key's PIN."
	default:
		sp.p.Title, sp.message = host+" Needs an Answer", text
	}
	return sp
}

// tunnelState shows what a host's helper says of its forward in the
// windows showing the host: reconnecting, and why, until it is ready
// again.
func (s *shared) tunnelState(t *sshTunnel, m helperLine) {
	if m.Reason != "" {
		log.Printf("ssh-tunnel %s: %s (%s mode): %s", t.label, m.State, m.Mode, m.Reason)
	}
	s.eachWindow(func(w *App) {
		if w.tunnel != t {
			return
		}
		switch {
		case m.State == "reconnecting":
			w.err = fmt.Sprintf("Reconnecting over SSH to %s: %s", t.label, m.Reason)
		case m.State == "ready" && strings.HasPrefix(w.err, "Reconnecting over SSH"):
			w.err = ""
		}
	})
}
