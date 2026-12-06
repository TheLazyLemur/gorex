//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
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

// The tests never start a login program either: on a throwaway Rex it
// runs under /usr/bin/login, which reads the account's own startup files
// as above. A terminal a test makes says "login": false, but on a GoRex
// server of the test's own process, which starts a login program with
// the environment the test gives, when that reaches only the test's own
// startup files.

// guardCall is CheckCall in the tests: a request that makes a terminal
// is sent only when refuseLoginBlocks passes it, and a request that
// carries input to a terminal only when refuseLogins passes every
// terminal it may reach: the block it names, or each of the session's,
// or of every session's when it names none. It looks through a
// connection of its own, so that c's request ids, which client.action's
// ordered_after gives, are the test's alone.
func guardCall(c *Client, method string, params json.RawMessage) error {
	if err := refuseLoginBlocks(c, params); err != nil {
		return err
	}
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
	g, err := guardClient(c.hc, c.base)
	if err != nil {
		return err
	}
	defer leave(g)
	return refuseLogins(g, p.SessionID, p.BlockID)
}

// guardClient connects through hc as a command line does, a client
// Rex's client lists leave out, able to read every session.
func guardClient(hc *http.Client, base string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, err := sayHello(ctx, hc, base, clientInfo{Kind: "cli", Platform: platform(), Name: "rex", Version: Version}, "")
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
			p, err := programStarted(c, s, b.ID)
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

// programStarted is what the terminal block in session runs, once it has
// started its program: until then, as just after Rex makes the terminal,
// its child is a copy of the server, with no foreground. It waits 5
// seconds at most.
func programStarted(c *Client, session, block string) (loginCheck, error) {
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

// refuseLoginBlocks fails when params make a terminal that starts a
// login program, but on a GoRex server of this process with ownStartup
// passing the terminal's environment.
func refuseLoginBlocks(c *Client, params json.RawMessage) error {
	var v any
	json.Unmarshal(params, &v)
	for _, o := range terminalOptions(v) {
		if login, ok := o["login"].(bool); ok && !login {
			continue
		}
		g, err := guardClient(c.hc, c.base)
		if err != nil {
			return err
		}
		var status struct {
			PID int `json:"pid"`
		}
		err = g.Call("server.status", map[string]any{}, &status)
		leave(g)
		if err != nil {
			return err
		}
		env, _ := o["env"].(map[string]any)
		if status.PID != os.Getpid() {
			err = errors.New(`it says no "login": false`)
		} else {
			err = ownStartup(env)
		}
		if err != nil {
			return fmt.Errorf("refusing to start a login program, %v: %w", o["command"], err)
		}
	}
	return nil
}

// terminalOptions are the options of each terminal v makes, as a
// layout's block or session.new_block's arguments name one: an object
// with the shell flavor.
func terminalOptions(v any) []map[string]any {
	var out []map[string]any
	switch v := v.(type) {
	case map[string]any:
		if v["flavor"] == ShellFlavor {
			o, _ := v["options"].(map[string]any)
			out = append(out, o)
		}
		for _, e := range v {
			out = append(out, terminalOptions(e)...)
		}
	case []any:
		for _, e := range v {
			out = append(out, terminalOptions(e)...)
		}
	}
	return out
}

// startupVariables name where shells find their startup files.
var startupVariables = []string{"HOME", "ZDOTDIR", "ENV", "BASH_ENV", "XDG_CONFIG_HOME"}

// ownStartup fails unless a program started with this process's
// environment, env's variables over it (a null removing one), finds only
// startup files of the test's: HOME is a directory the test made, and
// startupVariables' others are unset or one too.
func ownStartup(env map[string]any) error {
	for _, name := range startupVariables {
		value := os.Getenv(name)
		if v, ok := env[name]; ok {
			value, _ = v.(string)
		}
		if (name == "HOME" || value != "") && !inTestDir(value) {
			return fmt.Errorf("%s is %q, not a directory the test made", name, value)
		}
	}
	return nil
}

// terminalMakers are the commands that make a terminal: new, run, split
// and window new.
var terminalMakers = []string{"new", "run", "split", "window new"}

// refuseLoginArgs fails when a command line would make a terminal that
// starts a login program: one of terminalMakers not given --shell=none, or
// api call with arguments refuseLoginBlocks refuses on any server.
func refuseLoginArgs(args []string) error {
	before := args
	if i := slices.Index(args, "--"); i >= 0 {
		before = args[:i]
	}
	if slices.Contains(before, "--help") || slices.Contains(before, "-h") {
		return nil
	}
	shell := ""
	for i, a := range before {
		if v, ok := strings.CutPrefix(a, "--shell="); ok {
			shell = v
		} else if a == "--shell" && i+1 < len(before) {
			shell = before[i+1]
		}
	}
	// The command is the first words that are no flags: a test gives no
	// global flag before it.
	var words []string
	for _, a := range before {
		if !strings.HasPrefix(a, "-") {
			words = append(words, a)
		}
	}
	command := strings.Join(words[:min(len(words), 2)], " ")
	if (slices.Contains(terminalMakers, command) || len(words) > 0 && slices.Contains(terminalMakers, words[0])) && shell != "none" {
		return errors.New("a terminal it makes would start a login program: give --shell=none")
	}
	if slices.Contains(before, "api") && slices.Contains(before, "call") {
		for _, a := range before {
			var v any
			if json.Unmarshal([]byte(a), &v) != nil {
				continue
			}
			for _, o := range terminalOptions(v) {
				if login, ok := o["login"].(bool); !ok || login {
					return errors.New(`a terminal it makes says no "login": false`)
				}
			}
		}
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
	g, err := guardClient(socketClient(sock), socketBase)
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
// and lets it reach one running a program of the test's. A login program
// runs in GoRex alone: the guard starts none in Rex.
func TestWriteGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no login program, and HOME moves no terminal's home there, its profile")
	}
	testHome(t)
	no, root := false, "/"
	own := &BlockOptions{Shell: "none", Login: &no, Command: catCmd}
	home := &BlockOptions{Shell: "none", Command: catCmd, Login: &no, Env: EnvVars{"HOME": &root}}
	login := &BlockOptions{Shell: "none", Command: catCmd}
	servers := map[string]struct {
		start func(t *testing.T) (string, *Client)
		kinds map[string]*BlockOptions
	}{
		"rex": {func(t *testing.T) (string, *Client) {
			sock := socketIn(startRex(t))
			c, err := dialSocket(sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return sock, c
		}, map[string]*BlockOptions{"own": own, "home": home}},
		"gorex": {func(t *testing.T) (string, *Client) {
			dir := testDir(t)
			c, _ := serveAt(t, dir)
			t.Cleanup(func() { c.Shutdown() })
			return socketIn(dir), c
		}, map[string]*BlockOptions{"own": own, "home": home, "login": login}},
	}
	for name, server := range servers {
		t.Run(name, func(t *testing.T) {
			// given
			// ... terminals running cat: as the test's own program, with a
			// home not the test's, and in GoRex as a login program
			sock, c := server.start(t)
			typed := map[string]error{}
			for kind, o := range server.kinds {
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
			for kind, err := range typed {
				if refused := err != nil && !errors.As(err, &ae); refused == (kind == "own") {
					t.Errorf("typing into the %s terminal: %v", kind, err)
				}
			}
			if sent == nil {
				t.Error("the command line was let send")
			}
		})
	}
}

// TestLoginGuard checks that the tests' guard refuses a request or a
// command line that would make a terminal starting a login program,
// unless the terminal says "login": false or, in a GoRex server of the
// test's process, its startup files are the test's. Each request names a
// session that is not there, so that what the guard lets through the
// server refuses, and nothing starts.
func TestLoginGuard(t *testing.T) {
	// given
	// ... a throwaway Rex, a GoRex server of the test's, and terminals
	// whose login is false, left out or true, some with a home or a
	// startup directory not the test's
	testHome(t)
	rex, err := dialSocket(socketIn(startRex(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer rex.Close()
	gorex, _ := serveAt(t, testDir(t))
	defer gorex.Shutdown()
	no, yes, root := false, true, "/"
	cat := func(login *bool, env EnvVars) map[string]any {
		return map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000", "layout": &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
			Options: &BlockOptions{Shell: "none", Login: login, Command: catCmd, Env: env}}}}
	}
	requests := []struct {
		name    string
		c       *Client
		params  map[string]any
		refused bool
	}{
		{"rex, login false", rex, cat(&no, nil), false},
		{"rex, login left out", rex, cat(nil, nil), true},
		{"rex, login true", rex, cat(&yes, nil), true},
		{"gorex, login left out", gorex, cat(nil, nil), false},
		{"gorex, no home", gorex, cat(nil, EnvVars{"HOME": nil}), true},
		{"gorex, ZDOTDIR elsewhere", gorex, cat(nil, EnvVars{"ZDOTDIR": &root}), true},
	}
	lines := []struct {
		args    []string
		refused bool
	}{
		{append([]string{"new", "--shell=none", "--"}, catCmd...), false},
		{append([]string{"new", "--"}, catCmd...), true},
		{append([]string{"run", "--shell", "/bin/sh", "--"}, catCmd...), true},
		{[]string{"window", "new", "--shell=none", "--shell=/bin/sh"}, true},
		{[]string{"split", "--help"}, false},
		{[]string{"api", "call", "session.new_block", `{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","command":` + standinJSON("cat") + `}}`}, true},
		{[]string{"api", "call", "session.new_block", `{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON("cat") + `}}`}, false},
	}

	// when
	// ... each makes its terminal, and each command line is checked
	var ae *APIError
	var got, want []string
	for _, r := range requests {
		err := r.c.Call("session.new_window", r.params, nil)
		got = append(got, fmt.Sprintf("%s: refused %v (%v)", r.name, err != nil && !errors.As(err, &ae), err))
		want = append(want, fmt.Sprintf("%s: refused %v", r.name, r.refused))
	}
	for _, l := range lines {
		err := refuseLoginArgs(l.args)
		got = append(got, fmt.Sprintf("%q: refused %v (%v)", l.args, err != nil, err))
		want = append(want, fmt.Sprintf("%q: refused %v", l.args, l.refused))
	}

	// then
	// ... the guard refuses exactly those that would start a login
	// program reading startup files not the test's
	for i := range got {
		if !strings.HasPrefix(got[i], want[i]+" ") {
			t.Errorf("%s, want %s", got[i], want[i])
		}
	}
}
