//go:build darwin || linux

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The tests never type into a terminal that runs the account's login
// shell. Rex starts one through /usr/bin/login, which takes HOME from the
// account database whatever HOME the test gives, so the account's own
// startup files run there, and what is typed runs as the account's own
// (on 4 December a probe typed into one and ran the real claude). Input
// reaches only terminals the test started with a command of its own,
// outside a login, with a home of the test's.

// guardWrite is checkCall in the tests: a request that carries input to a
// terminal is sent only when refuseLogins passes every terminal it may
// reach: the block it names, or each of the session's, or of every
// session's when it names none. It looks through a connection of its
// own, so that c's request ids, which client.action's ordered_after
// gives, are the test's alone.
func guardWrite(c *Client, method string, params json.RawMessage) error {
	var p struct {
		SessionID string `json:"session_id"`
		BlockID   string `json:"block_id"`
		Method    string `json:"method"`
	}
	json.Unmarshal(params, &p)
	switch {
	case method == "block.method" && (p.Method == "write" || p.Method == tm("write")):
	// A key, an action or a block event can type: an action may be the
	// configuration's own, a mouse event is input when the program
	// asks for the mouse.
	case slices.Contains([]string{tm("write"), "block.event", "client.key", "client.action"}, method):
	default:
		return nil
	}
	g, err := guardClient(c.hc)
	if err != nil {
		return err
	}
	defer leave(g)
	return refuseLogins(g, p.SessionID, p.BlockID)
}

// guardClient connects through hc as a command line does, a client
// Rex's client lists leave out, able to read every session.
func guardClient(hc *http.Client) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, err := sayHello(ctx, hc, clientInfo{Kind: "cli", Platform: platform(), Name: "rex", Version: Version})
	if err != nil {
		return nil, err
	}
	if err := g.Call("session.attach_all", map[string]any{"event_scope": "session"}, nil); err != nil {
		leave(g)
		return nil, err
	}
	return g, nil
}

// leave closes g and waits until it has.
func leave(g *Client) {
	g.Close()
	<-g.Closed()
}

// refuseLogins fails when a terminal in session, or in each session
// when session is "", only block when one is named, runs a login program
// or has a home not the test's. A session or block that is not there is
// passed over: the server refuses input there as well.
func refuseLogins(c *Client, session, block string) error {
	sessions := []string{session}
	if session == "" {
		var list struct {
			Sessions []listedSession `json:"sessions"`
		}
		if err := c.Call("session.list", map[string]any{}, &list); err != nil {
			return err
		}
		sessions = nil
		for _, s := range list.Sessions {
			sessions = append(sessions, s.SessionID)
		}
	}
	var ae *APIError
	for _, s := range sessions {
		var list struct {
			Blocks []struct {
				ID    string `json:"block_id"`
				Label string `json:"label"`
			} `json:"blocks"`
		}
		if err := c.Call("session.list_blocks", map[string]any{"session_id": s}, &list); errors.As(err, &ae) {
			continue
		} else if err != nil {
			return err
		}
		for _, b := range list.Blocks {
			if block != "" && b.ID != block {
				continue
			}
			p, err := started(c, s, b.ID)
			if errors.As(err, &ae) {
				// Not a terminal, or gone.
				continue
			} else if err != nil {
				return err
			}
			if err := p.refuse(); err != nil {
				return fmt.Errorf("refusing to type into %s, %q: %w", b.ID, b.Label, err)
			}
		}
	}
	return nil
}

// started is what the terminal block in session runs, once it has
// started its program: until then, as just after Rex makes the terminal,
// its child is a copy of the server, with no foreground. It waits 5
// seconds at most.
func started(c *Client, session, block string) (loginCheck, error) {
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var p loginCheck
		err := c.Call(tm("process"), map[string]any{"session_id": session, "block_id": block}, &p)
		if err != nil || p.Child == nil || p.Foreground != nil || time.Now().After(deadline) {
			return p, err
		}
	}
}

// loginCheck is what refuseLogins reads of a terminal's processes.
type loginCheck struct {
	Child *struct {
		Name  string `json:"name"`
		Argv0 string `json:"argv0"`
	} `json:"child"`
	Foreground any    `json:"foreground"`
	Home       string `json:"home"`
}

// refuse says why a terminal may not be typed into: it may not have
// started its program yet, or it runs a login program, under /usr/bin/login as Rex starts one on macOS or as "-sh",
// or its home is not one a test made.
func (p loginCheck) refuse() error {
	switch {
	case p.Child != nil && p.Foreground == nil:
		return errors.New("it has not started its program yet")
	case p.Child != nil && (p.Child.Name == "login" || strings.HasPrefix(p.Child.Argv0, "-")):
		return fmt.Errorf("it runs %s %q, a login program, which reads the account's own startup files", p.Child.Name, p.Child.Argv0)
	case !inTestDir(p.Home):
		return fmt.Errorf("its home %q is not one the test made", p.Home)
	}
	return nil
}

// writers are the words of a command line that can type into a terminal:
// send, send-key, block send, block send-key, block call, api call and do.
// Any argument that is one counts, so that a writer is never missed, but
// for help, which connects to nothing.
var writers = []string{"send", "send-key", "call", "do"}

// refuseLoginsAt is refuseLogins for a command line about to run against
// the server on sock: every terminal of every session. Where nothing
// listens, nothing is typed.
func refuseLoginsAt(sock string, args []string) error {
	if !slices.ContainsFunc(args, func(a string) bool { return slices.Contains(writers, a) }) || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		return nil
	}
	g, err := guardClient(socketClient(sock))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	} else if err != nil {
		return err
	}
	defer leave(g)
	return refuseLogins(g, "", "")
}

// TestWriteGuard checks that the tests' guard keeps input, from a client
// and from a command line, out of a terminal that runs a login program or
// has a home not the test's, in a throwaway Rex and in a GoRex server,
// and lets it reach one running a program of the test's.
func TestWriteGuard(t *testing.T) {
	testHome(t)
	servers := map[string]func(t *testing.T) (string, *Client){
		"rex": func(t *testing.T) (string, *Client) {
			sock := filepath.Join(startRex(t), "server.sock")
			c, err := dialSocket(sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return sock, c
		},
		"gorex": func(t *testing.T) (string, *Client) {
			dir := testDir(t)
			c, _ := serveAt(t, dir)
			t.Cleanup(func() { c.Shutdown() })
			return socketIn(dir), c
		},
	}
	for name, server := range servers {
		t.Run(name, func(t *testing.T) {
			// given
			// ... terminals running cat: as the test's own program, as a
			// login program, and with a home not the test's
			sock, c := server(t)
			no, root := false, "/"
			typed := map[string]error{}
			for kind, o := range map[string]*BlockOptions{
				"own":   {Shell: "none", Login: &no, Command: []string{"/bin/cat"}},
				"login": {Shell: "none", Command: []string{"/bin/cat"}},
				"home":  {Shell: "none", Command: []string{"/bin/cat"}, Login: &no, Env: EnvVars{"HOME": &root}},
			} {
				session, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: o}})
				must(t, c, "session.attach", map[string]any{"session_id": session}, nil)

				// when
				// ... a client types into each, and a command line is about
				// to send to the server
				typed[kind] = c.Call("block.method", map[string]any{"session_id": session, "block_id": blocks[0], "method": "write", "args": map[string]any{"data": "x"}}, nil)
			}
			sent := refuseLoginsAt(sock, []string{"send", "x"})

			// then
			// ... only the test's own program is typed into, and the
			// guard, not the server, refuses the others and the command
			var ae *APIError
			if typed["own"] != nil || typed["login"] == nil || errors.As(typed["login"], &ae) || typed["home"] == nil || errors.As(typed["home"], &ae) || sent == nil {
				t.Errorf("typed into the own, login and home terminals: %v, %v, %v; sending: %v", typed["own"], typed["login"], typed["home"], sent)
			}
		})
	}
}
