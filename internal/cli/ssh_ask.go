package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"gorex/internal/rex"
)

// ssh asks its questions (a key's passphrase, a password, a security
// key's PIN, whether to trust a host's key, a second factor) of the
// program SSH_ASKPASS names. GoRex names its own rex, which, run so, hands
// the question to the GoRex process that started ssh over the socket
// REX_SSH_ASKPASS_SOCKET names, as Rex's does: the CLI asks at its
// terminal, the app's helper asks the app.

// askSocketVar names the socket an askpass rex asks its question at.
const askSocketVar = "REX_SSH_ASKPASS_SOCKET"

// question is one of ssh's questions: its text, its kind (secret, or
// confirm, a question answered in the open), and the ssh that asks.
type question struct {
	Prompt string `json:"prompt"`
	Kind   string `json:"kind"`
	PID    int    `json:"pid"`
}

// askReply is the reply to a question; ok false when it was not answered.
type askReply struct {
	OK   bool   `json:"ok"`
	Text string `json:"text,omitempty"`
}

// asker answers questions: at a terminal, or by asking the app.
type asker interface {
	ask(q question) (string, bool)
}

// askServer takes the questions of the ssh processes one GoRex process
// starts, and answers each through its asker, answering a question it
// was answered before by another ssh at once, as ssh asks every login
// again: one answer serves the login the forward makes too.
type askServer struct {
	path string
	l    net.Listener
	who  asker

	mu   sync.Mutex
	last map[string]answered
}

type answered struct {
	text string
	pid  int
}

// askServers counts the ask servers this process made, for their names.
var askServers atomic.Int32

// newAskServer listens for questions, in GoRex's directory.
func newAskServer(who asker) (*askServer, error) {
	dir := filepath.Join(rex.Dir(), "ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("askpass-%d.sock", os.Getpid())
	if n := askServers.Add(1); n > 1 {
		name = fmt.Sprintf("askpass-%d-%d.sock", os.Getpid(), n)
	}
	path := filepath.Join(dir, name)
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	s := &askServer{path: path, l: l, who: who, last: map[string]answered{}}
	go s.serve()
	return s, nil
}

// env is what an ssh needs to ask s its questions.
func (s *askServer) env() []string {
	exe, _ := os.Executable()
	return []string{"SSH_ASKPASS=" + exe, "SSH_ASKPASS_REQUIRE=force", askSocketVar + "=" + s.path}
}

func (s *askServer) close() {
	s.l.Close()
	os.Remove(s.path)
}

func (s *askServer) serve() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *askServer) handle(c net.Conn) {
	defer c.Close()
	var q question
	if err := json.NewDecoder(c).Decode(&q); err != nil {
		return
	}
	s.mu.Lock()
	prev, ok := s.last[q.Prompt]
	delete(s.last, q.Prompt)
	s.mu.Unlock()
	// The same ssh asking again was given a wrong answer.
	if ok && q.Kind == "secret" && prev.pid != q.PID {
		s.remember(q, prev.text)
		json.NewEncoder(c).Encode(askReply{OK: true, Text: prev.text})
		return
	}
	text, done := s.who.ask(q)
	if done && q.Kind == "secret" {
		s.remember(q, text)
	}
	json.NewEncoder(c).Encode(askReply{OK: done, Text: text})
}

func (s *askServer) remember(q question, text string) {
	s.mu.Lock()
	s.last[q.Prompt] = answered{text, q.PID}
	s.mu.Unlock()
}

// askpass is rex run by ssh as its SSH_ASKPASS: it asks the GoRex process
// at sock prompt, and prints the answer for ssh, or fails when there is
// none.
func askpass(sock, prompt string) int {
	kind := "secret"
	if os.Getenv("SSH_ASKPASS_PROMPT") == "confirm" || strings.Contains(prompt, "(yes/no") {
		kind = "confirm"
	}
	c, err := net.Dial("unix", sock)
	if err == nil {
		defer c.Close()
		err = json.NewEncoder(c).Encode(question{Prompt: prompt, Kind: kind, PID: os.Getppid()})
	}
	var a askReply
	if err == nil {
		err = json.NewDecoder(c).Decode(&a)
	}
	if err != nil || !a.OK {
		fmt.Fprintln(os.Stderr, "Error: the question was canceled")
		return 1
	}
	fmt.Println(a.Text)
	return 0
}

// terminalAsker asks at this process's terminal, a secret without echo.
type terminalAsker struct{}

var terminalMu sync.Mutex

func (terminalAsker) ask(q question) (string, bool) {
	terminalMu.Lock()
	defer terminalMu.Unlock()
	fmt.Fprint(os.Stderr, q.Prompt)
	if q.Kind == "secret" {
		if stty("-echo") == nil {
			defer func() { stty("echo"); fmt.Fprintln(os.Stderr) }()
		}
	}
	line, err := readLine(os.Stdin)
	return line, err == nil
}

// stty sets this process's terminal as stty does.
func stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

// readLine reads one line, a byte at a time so that nothing after it is
// taken from r.
func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimSuffix(b.String(), "\r"), nil
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			if err == io.EOF && b.Len() > 0 {
				return b.String(), nil
			}
			return "", err
		}
	}
}
