package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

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
	State        string `json:"state,omitempty"`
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
			// The app going closes both its pipes: the helper then ends as
			// its input ends, closing its routes, and a write to its output
			// or to a dial-stdio ssh that ended only fails.
			signal.Ignore(syscall.SIGPIPE)
			h := &helper{out: cmd.OutOrStdout(), pending: map[string]chan helperIn{}, stopped: make(chan string, 1)}
			var ask *askServer
			if !noPrompt {
				var err error
				if ask, err = newAskServer(h); err != nil {
					return err
				}
			}
			r, err := newRoute(args[0], ask)
			if err != nil {
				h.send(helperOut{Type: "exit", Reason: err.Error(), ErrorKind: "invalid_endpoint"})
				return nil
			}
			r.oldest = rex.AppOldestRevision // the tunnel is the app's
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go h.read(os.Stdin)
			var stopped string
			go func() { stopped = <-h.stopped; cancel() }()
			exit := func() { h.send(helperOut{Type: "exit", Reason: stopped}) }
			if err := r.hold(ctx); ctx.Err() != nil {
				exit()
				return nil
			} else if err != nil {
				h.sendFailure(r, err)
				return nil
			}
			mode := "forward"
			if r.stdio {
				mode = "stdio"
			}
			h.send(helperOut{Type: "ready", Version: 1, Network: "unix", Socket: r.local, Mode: mode, Host: r.dest, RemoteSocket: r.sock})
			if r.stdio {
				h.send(helperOut{Type: "state", State: "ready", Mode: mode, Reason: "the host does not allow forwarding to the server's socket", ErrorKind: "forward"})
			}
			// As Rex's, a forward that drops is made again until the app
			// stops the helper, each new reason it fails for reported.
			for {
				select {
				case <-ctx.Done():
					exit()
					return nil
				case <-r.forwardDone():
				}
				err, last := r.dropped(), ""
				for err != nil {
					if kind, reason := failureOf(err); reason != last {
						h.send(helperOut{Type: "state", State: "reconnecting", Mode: mode, Reason: reason, ErrorKind: kind})
						last = reason
					}
					select {
					case <-ctx.Done():
						exit()
						return nil
					case <-time.After(time.Second):
					}
					err = r.reconnect(ctx)
				}
				h.send(helperOut{Type: "state", State: "ready", Mode: mode})
			}
		},
	}
	cmd.Flags().BoolVar(&noPrompt, "no-prompt", false, "let ssh ask nothing")
	return cmd
}

// failureOf is an error's kind and words, as the helper reports them.
func failureOf(err error) (kind, reason string) {
	var se *sshError
	if errors.As(err, &se) {
		return se.kind, strings.Join(append([]string{se.msg}, se.lines...), "\n")
	}
	return "other", err.Error()
}

func (h *helper) sendFailure(r *sshRoute, err error) {
	kind, reason := failureOf(err)
	h.send(helperOut{Type: "exit", Reason: "connecting to Rex server " + r.dest + ": " + reason, ErrorKind: kind})
}

// hold finds the host's server and a way to it that stays open: the
// forward, or where the host refuses forwarding, a socket here that
// relays each connection through dial-stdio.
func (r *sshRoute) hold(ctx context.Context) error {
	if err := r.findServer(ctx); err != nil {
		return err
	}
	switch c, refused, err := r.forwardTo(ctx); {
	case err != nil:
		return err
	case !refused:
		c.Close()
		return nil
	}
	r.mu.Lock()
	fwd, done := r.forward, r.fwdDone
	r.forward = nil
	r.mu.Unlock()
	// No forward runs when the host's refusal was remembered.
	if fwd != nil {
		fwd.Process.Kill()
		<-done
	}
	local, err := r.forwardSocket()
	if err != nil {
		return err
	}
	os.Remove(local)
	l, err := net.Listen("unix", local)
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

// dropped is why the forward ended: ssh's failure when it printed one,
// else the last line it printed, or how it ended, as Rex's words it.
func (r *sshRoute) dropped() error {
	r.mu.Lock()
	fwd, out := r.forward, r.fwdErr.String()
	r.mu.Unlock()
	e := r.failure(out)
	if e.kind != "other" {
		return e
	}
	why := strings.TrimPrefix(e.detail, "ssh: ")
	if why == "" {
		why = fwd.ProcessState.String()
	}
	return &sshError{kind: "other", msg: fmt.Sprintf("ssh tunnel failed (%s): %s", r.dest, why)}
}

// reconnect makes the dropped forward again, as Rex's does, and checks
// that it leads to the server; when it does not, it has the host start
// its server again, for the next try.
func (r *sshRoute) reconnect(ctx context.Context) error {
	if err := r.startForward(ctx); err != nil {
		return err
	}
	c, err := rex.DialCLIVia(ctx, r.oldest, func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", r.local) })
	if err == nil {
		c.Close()
		return nil
	}
	r.mu.Lock()
	fwd, done := r.forward, r.fwdDone
	r.mu.Unlock()
	fwd.Process.Kill()
	<-done
	if found := r.findServer(ctx); found != nil {
		return found
	}
	return err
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
