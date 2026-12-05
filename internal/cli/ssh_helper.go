package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

// rex __internal ssh-tunnel is the app's way to a host over ssh, as Rex's
// app runs Rex's: it reaches the host's server as -S ssh:// does, keeps a
// socket here that leads to it, and speaks JSON lines with the app. On
// standard output: ready (the socket), prompt (one of ssh's questions)
// and done (its end), and exit (why it ends, with error_kind when ssh
// failed); on standard input: answer and cancel (to a prompt's id) and
// stop. It ends when its input ends.

type helperOut struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	Version      int    `json:"version,omitempty"`
	Network      string `json:"network,omitempty"`
	Socket       string `json:"socket,omitempty"`
	Kind         string `json:"kind,omitempty"`
	Text         string `json:"text,omitempty"`
	PID          int    `json:"pid,omitempty"`
	Mode         string `json:"mode,omitempty"`
	Host         string `json:"host,omitempty"`
	RemoteSocket string `json:"remote_socket,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ErrorKind    string `json:"error_kind,omitempty"`
}

type helperIn struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Text string `json:"text"`
}

// helper asks the app ssh's questions and reports to it.
type helper struct {
	mu      sync.Mutex
	out     io.Writer
	next    int
	pending map[string]chan helperIn
	stopped chan string
	once    sync.Once
}

func (h *helper) send(m helperOut) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(m)
	h.out.Write(append(b, '\n'))
}

func (h *helper) stop(reason string) {
	h.once.Do(func() {
		h.stopped <- reason
		h.mu.Lock()
		for id, ch := range h.pending {
			close(ch)
			delete(h.pending, id)
		}
		h.mu.Unlock()
	})
}

func (h *helper) ask(q question) (string, bool) {
	h.mu.Lock()
	h.next++
	id := strconv.Itoa(h.next)
	ch := make(chan helperIn, 1)
	h.pending[id] = ch
	h.mu.Unlock()
	h.send(helperOut{Type: "prompt", ID: id, Kind: q.Kind, Text: q.Prompt, PID: q.PID})
	in, ok := <-ch
	ok = ok && in.Type == "answer"
	reason := "canceled"
	if ok {
		reason = "answered"
	}
	h.send(helperOut{Type: "done", ID: id, Reason: reason})
	return in.Text, ok
}

// read takes the app's messages until its input ends.
func (h *helper) read(r io.Reader) {
	dec := json.NewDecoder(r)
	for {
		var m helperIn
		if err := dec.Decode(&m); err != nil {
			h.stop("standard input was closed")
			return
		}
		switch m.Type {
		case "answer", "cancel":
			h.mu.Lock()
			ch := h.pending[m.ID]
			delete(h.pending, m.ID)
			h.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		case "stop":
			h.stop("the app asked the helper to stop")
		}
	}
}

func sshTunnelCmd() *cobra.Command {
	var noPrompt bool
	cmd := &cobra.Command{
		Use:   "ssh-tunnel <endpoint>",
		Short: "Hold a way to a GoRex server over ssh open for GoRex's app",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			h := &helper{out: cmd.OutOrStdout(), pending: map[string]chan helperIn{}, stopped: make(chan string, 1)}
			var ask *askServer
			if !noPrompt {
				var err error
				if ask, err = newAskServer(h); err != nil {
					return err
				}
			}
			r, err := newRoute(args[0], true, ask)
			if err != nil {
				h.send(helperOut{Type: "exit", Reason: err.Error(), ErrorKind: "invalid_endpoint"})
				return nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go h.read(os.Stdin)
			ready := make(chan error, 1)
			go func() { ready <- r.hold(ctx) }()
			select {
			case reason := <-h.stopped:
				cancel()
				h.send(helperOut{Type: "exit", Reason: reason})
				return nil
			case err := <-ready:
				if err != nil {
					h.sendFailure(r, err)
					return nil
				}
			}
			mode := "forward"
			if r.stdio {
				mode = "stdio"
			}
			h.send(helperOut{Type: "ready", Version: 1, Network: "unix", Socket: r.local, Mode: mode, Host: r.dest, RemoteSocket: r.sock})
			// shortcut: a forward that drops ends the helper, where Rex's reconnects and reports state; the app starts a new helper.
			select {
			case reason := <-h.stopped:
				h.send(helperOut{Type: "exit", Reason: reason})
			case <-r.forwardDone():
				h.sendFailure(r, r.failure(r.fwdErr.String()))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noPrompt, "no-prompt", false, "let ssh ask nothing")
	return cmd
}

func (h *helper) sendFailure(r *sshRoute, err error) {
	kind, reason := "other", err.Error()
	var se *sshError
	if errors.As(err, &se) {
		kind, reason = se.kind, strings.Join(append([]string{se.msg}, se.lines...), "\n")
	}
	h.send(helperOut{Type: "exit", Reason: "connecting to Rex server " + r.dest + ": " + reason, ErrorKind: kind})
}

// hold finds the host's server and a way to it that stays open: the
// forward, or where the host refuses forwarding, a socket here that
// relays each connection through dial-stdio.
func (r *sshRoute) hold(ctx context.Context) error {
	if err := r.findServer(ctx); err != nil {
		return err
	}
	if err := r.startForward(ctx); err != nil {
		return err
	}
	c, err := rex.DialCLIVia(ctx, func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", r.local) })
	if err == nil {
		c.Close()
		return nil
	}
	if !r.refused() {
		return err
	}
	r.mu.Lock()
	fwd, done := r.forward, r.fwdDone
	r.forward = nil
	r.mu.Unlock()
	fwd.Process.Kill()
	<-done
	os.Remove(r.local)
	l, err := net.Listen("unix", r.local)
	if err != nil {
		return err
	}
	r.stdio = true
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s, err := r.dialStdio(context.Background())
				if err != nil {
					return
				}
				defer s.Close()
				relay(c, s)
			}()
		}
	}()
	return nil
}

// forwardDone is closed when the forward ends; never in stdio mode.
func (r *sshRoute) forwardDone() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.forward == nil {
		return nil
	}
	return r.fwdDone
}

// relay copies between a and b until either ends.
func relay(a, b io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}

func dialStdioCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "dial-stdio",
		Short: "Join standard input and output to the GoRex server on this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, err := g.target()
			if err != nil {
				return err
			}
			if t.sock == "" {
				return fail(exitUnreachable, "dial-stdio reaches a server on this machine's socket, not %s", t.endpoint)
			}
			c, err := net.Dial("unix", t.sock)
			if err != nil {
				return fail(exitUnreachable, "connecting to %s: %v", t.endpoint, err)
			}
			defer c.Close()
			relay(c, struct {
				io.Reader
				io.Writer
			}{os.Stdin, os.Stdout})
			return nil
		},
	}
}

func askpassCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "askpass <prompt>",
		Short: "Ask the GoRex process that started ssh one of ssh's questions",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if code := askpass(os.Getenv(askSocketVar), args[0]); code != 0 {
				return &exitError{code: code, quiet: true}
			}
			return nil
		},
	}
}
