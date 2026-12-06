//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// forwardTarget is a loopback server, the test binary's, that answers
// what each connection sends, once it ends, with "got " and it: the
// target of the forward cases, which name its address; forwardAgent is
// one on a Unix socket, the SSH agent rex forward ssh-agent lends.
var (
	forwardTarget = sync.OnceValue(func() string { return answering("tcp", "127.0.0.1:0") })
	forwardAgent  = sync.OnceValue(func() string { return answering("unix", filepath.Join(sshDir, "agent.sock")) })
)

// answering listens on an address, answering each connection with
// "got " and what it sent, and returns the address.
func answering(network, addr string) string {
	ln, err := net.Listen(network, addr)
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				c.Write([]byte("got " + string(b)))
			}()
		}
	}()
	return ln.Addr().String()
}

// tunnelsIn lists a session's tunnel blocks, what info says of each with
// its ID.
func tunnelsIn(t *testing.T, c *Client, session string) []map[string]any {
	var blocks struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
			Creator string `json:"creator_name"`
		} `json:"blocks"`
	}
	must(t, c, "session.list_blocks", map[string]any{"session_id": session}, &blocks)
	var out []map[string]any
	for _, b := range blocks.Blocks {
		if b.Creator == TunnelCreator {
			var info map[string]any
			must(t, c, "block.method", map[string]any{"session_id": session, "block_id": b.BlockID, "method": "info"}, &info)
			info["block_id"] = b.BlockID
			out = append(out, info)
		}
	}
	return out
}

// forwardCases are unit 6.2's rex forward (story 114): forwards that
// open, listen here or on the server and carry a connection to a
// loopback port, until interrupted; and those a session holds, listed
// and closed.
func forwardCases() []cliCase {
	target, agent := forwardTarget(), forwardAgent()
	_, port, _ := net.SplitHostPort(target)
	var w struct {
		session string
		block   string // its terminal
		mu      sync.Mutex
		heard   string
	}
	tunnels := func(t *testing.T, c *Client) []map[string]any { return tunnelsIn(t, c, w.session) }
	hear := func(network, addr string) {
		conn, err := net.DialTimeout(network, addr, 5*time.Second)
		heard := fmt.Sprint(err)
		if err == nil {
			heard = talk(conn, "ping")
		}
		w.mu.Lock()
		w.heard = heard
		w.mu.Unlock()
	}
	// through talks to the forward's end here, or on the server, as the
	// forward runs.
	through := func(field string) func(t *testing.T, c *Client) {
		return func(t *testing.T, c *Client) {
			ts := tunnels(t, c)
			if len(ts) != 1 {
				t.Errorf("%d tunnels as the forward runs", len(ts))
				return
			}
			address := ts[0][field].(string)
			network := "tcp"
			if strings.HasPrefix(address, "/") {
				network = "unix"
			}
			hear(network, address)
		}
	}
	// throughTerminal talks to the SSH agent of the session's terminal,
	// its SSH_AUTH_SOCK, which is t- and the end of its block's ID beside
	// the forward's socket, as rex forward ssh-agent runs.
	throughTerminal := func(t *testing.T, c *Client) {
		ts := tunnels(t, c)
		if len(ts) != 1 {
			t.Errorf("%d tunnels as the forward runs", len(ts))
			return
		}
		hear("unix", filepath.Join(filepath.Dir(ts[0]["address"].(string)), "t-"+w.block[len(w.block)-12:]))
	}
	// left is what came through, and the tunnels left as the command
	// ended.
	left := func(t *testing.T, c *Client) string {
		w.mu.Lock()
		defer w.mu.Unlock()
		out := fmt.Sprintf("heard %s; %d tunnels left", w.heard, len(tunnels(t, c)))
		w.heard = ""
		return out
	}
	session := func(t *testing.T, c *Client) {
		w.session, w.block = catSession(t, c, "w")
		must(t, c, "session.attach", map[string]any{"session_id": w.session}, nil)
	}
	// held makes tunnels, as a forward that was killed leaves them: one
	// owned by the test's client, one of each flavor with no owner.
	held := func(t *testing.T, c *Client) {
		var a, b, d struct {
			BlockID string `json:"block_id"`
		}
		must(t, c, "session.new_block", map[string]any{"session_id": w.session, "flavor": DialFlavor, "label": "fwd held", "options": map[string]any{"host": "localhost", "port": json.Number(port), "client_address": "127.0.0.1:1"}}, &a)
		must(t, c, "session.new_block", map[string]any{"session_id": w.session, "flavor": ListenFlavor, "options": map[string]any{"client_target": "web:80"}}, &b)
		must(t, c, "session.new_block", map[string]any{"session_id": w.session, "flavor": DialFlavor, "options": map[string]any{"host": "localhost", "port": 1}}, &d)
		must(t, c, "session.disown_block", map[string]any{"session_id": w.session, "block_ids": []string{b.BlockID, d.BlockID}}, nil)
	}
	// stale leaves a socket nothing listens on beside the server's, as a
	// killed forward does.
	stale := func(t *testing.T, c *Client) {
		var st statusOut
		must(t, c, "server.status", map[string]any{}, &st)
		ln, err := net.Listen("unix", filepath.Join(socketDir(st.Listeners[0].Addresses[0]), "stale.sock"))
		if err != nil {
			t.Fatal(err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		ln.Close()
	}
	// carried is how many of the session's tunnels a client carries.
	carried := func(t *testing.T, c *Client) int {
		var blocks struct {
			Blocks []struct {
				Creator string `json:"creator_name"`
				Owner   string `json:"owner"`
			} `json:"blocks"`
		}
		must(t, c, "session.list_blocks", map[string]any{"session_id": w.session}, &blocks)
		n := 0
		for _, b := range blocks.Blocks {
			if b.Creator == TunnelCreator && b.Owner != "" {
				n++
			}
		}
		return n
	}
	// killed leaves blocks as killed forwards do, made by a client that
	// has gone: a -L forward's from <dir>/take.sock to the target, a -R
	// forward's on <dir>/rtake.sock to it, and one no forward here makes.
	killed := func(t *testing.T, c *Client) {
		var st statusOut
		must(t, c, "server.status", map[string]any{}, &st)
		sock := st.Listeners[0].Addresses[0]
		dir := filepath.Dir(sock)
		gone, err := dialSocket(sock)
		if err != nil {
			t.Fatal(err)
		}
		must(t, gone, "session.attach", map[string]any{"session_id": w.session}, nil)
		must(t, gone, "session.new_block", map[string]any{"session_id": w.session, "flavor": DialFlavor, "label": "fwd -L take", "options": map[string]any{"host": "127.0.0.1", "port": json.Number(port), "client_address": filepath.Join(dir, "take.sock")}}, nil)
		must(t, gone, "session.new_block", map[string]any{"session_id": w.session, "flavor": ListenFlavor, "label": "fwd -R take", "options": map[string]any{"path": filepath.Join(dir, "rtake.sock"), "client_target": target}}, nil)
		must(t, gone, "session.new_block", map[string]any{"session_id": w.session, "flavor": DialFlavor, "label": "lonely", "options": map[string]any{"host": "127.0.0.1", "port": 1}}, nil)
		gone.Close()
		for deadline := time.Now().Add(5 * time.Second); carried(t, c) != 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
	}
	// counted tells how many tunnels a client carries, of how many, as the
	// forward runs.
	counted := func(t *testing.T, c *Client) {
		heard := fmt.Sprintf("%d of %d tunnels carried", carried(t, c), len(tunnels(t, c)))
		w.mu.Lock()
		w.heard = heard
		w.mu.Unlock()
	}
	// listening opens a window whose block, label, runs a Python script,
	// and waits until ports lists want of its addresses and ports.
	listening := func(label, script string, want int) func(t *testing.T, c *Client) {
		return func(t *testing.T, c *Client) {
			var out struct {
				BlockIDs []string `json:"block_ids"`
			}
			// Windows has no sh; its Python is python there.
			command := []string{"/bin/sh", "-c", `exec python3 -I -c "$0"`, script}
			if runtime.GOOS == "windows" {
				command = []string{"python", "-I", "-c", script}
			}
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: label, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: command}}}
			must(t, c, "session.new_window", map[string]any{"session_id": w.session, "layout": layout}, &out)
			var ports struct {
				Ports []struct {
					Port int `json:"port"`
				} `json:"ports"`
			}
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				must(t, c, "block.method", map[string]any{"session_id": w.session, "block_id": out.BlockIDs[0], "method": "ports"}, &ports)
				if len(ports.Ports) == want {
					return
				}
			}
			t.Fatalf("%s listens at %d addresses and ports, not %d", label, len(ports.Ports), want)
		}
	}
	// leftAgent makes the session's SSH agent forward, as one that was
	// killed leaves it: with no client to carry it.
	leftAgent := func(t *testing.T, c *Client) {
		var a struct {
			BlockID string `json:"block_id"`
		}
		must(t, c, "session.new_block", map[string]any{"session_id": w.session, "flavor": ListenFlavor, "label": "fwd -R ssh-agent:" + agent, "options": map[string]any{"ssh_agent": true, "client_target": agent}}, &a)
		must(t, c, "session.disown_block", map[string]any{"session_id": w.session, "block_ids": []string{a.BlockID}}, nil)
	}
	running := func(cc cliCase, during func(*testing.T, *Client), until string) cliCase {
		cc.interrupted, cc.during, cc.until, cc.check = true, during, until, left
		return cc
	}
	// Each server picks its own free port for a listen tunnel.
	ports := regexp.MustCompile(`(127\.0\.0\.1|localhost|\[::1\]):\d{5}\b`)
	cases := []cliCase{
		// no session yet
		{args: []string{"forward", "ls"}},
		{args: []string{"forward", "open", "--url-only", port}},
		{args: []string{"forward", "ls"}, setup: session},
		{args: []string{"forward", "ls", "--json"}},
		{args: []string{"forward"}, exitOnly: true},
		{args: []string{"fwd", "ls", "-A"}},
		// forwards that run until interrupted
		running(cliCase{args: []string{"forward", "open", "--url-only", port}}, through("client_address"), "http://"),
		running(cliCase{args: []string{"forward", "open", "--url-only", "http://localhost:" + port + "/app?x=1#top"}}, through("client_address"), "http://"),
		running(cliCase{args: []string{"forward", "open", "--url-only", "127.0.0.1:" + port}}, through("client_address"), "http://"),
		running(cliCase{args: []string{"forward", "new", "-L", "0:" + target}}, through("client_address"), ""),
		running(cliCase{args: []string{"forward", "new", "-R", "0:" + target}}, through("address"), ""),
		running(cliCase{args: []string{"forward", "share", port}}, through("address"), ":"),
		running(cliCase{args: []string{"forward", "share", "http://localhost:" + port + "/x"}}, through("address"), ":"),
		running(cliCase{args: []string{"forward", "share", "--bind", "::1", port}}, through("address"), ":"),
		running(cliCase{args: []string{"forward", "share", "--bind", "*", port}}, through("address"), ":"),
		running(cliCase{args: []string{"forward", "open", "--url-only", "--bind", "::1", port}}, through("client_address"), "http://"),
	}
	sockets := []cliCase{
		running(cliCase{args: []string{"forward", "new", "-L", "<dir>/stale.sock:" + target}, setup: stale}, through("client_address"), ""),
		// the same forwards again take over the blocks killed ones left,
		// and the others left are warned of
		running(cliCase{args: []string{"forward", "new", "-L", "<dir>/take.sock:" + target}, setup: killed}, counted, ""),
		running(cliCase{args: []string{"forward", "new", "-R", "<dir>/rtake.sock:" + target}}, counted, ""),
	}
	agents := []cliCase{
		running(cliCase{args: []string{"forward", "ssh-agent", "--agent", agent}}, throughTerminal, ""),
		running(cliCase{args: []string{"forward", "ssh-agent", "--agent", agent}, setup: leftAgent}, throughTerminal, ""),
	}
	if runtime.GOOS == "windows" {
		// Rex refuses a Unix socket at either end of a forward on Windows,
		// and an SSH agent's forward: the refusals are compared instead.
		sockets = []cliCase{
			{args: []string{"forward", "new", "-L", "<dir>/stale.sock:" + target}},
			{args: []string{"forward", "new", "-L", "/tmp/take.sock:" + target}},
			{args: []string{"forward", "new", "-R", "<dir>/rtake.sock:" + target}},
			{args: []string{"forward", "new", "-R", "/tmp/rtake.sock:" + target}},
			{args: []string{"forward", "new", "-L", "0:/tmp/target.sock"}},
			{args: []string{"forward", "new", "-R", "0:/tmp/here.sock"}},
		}
		agents = []cliCase{{args: []string{"forward", "ssh-agent", "--agent", agent}}}
	}
	cases = slices.Concat(cases, sockets, []cliCase{
		{args: []string{"forward", "close", "--orphaned"}},
		// forwards to the port a terminal's program listens on, the first
		// of its addresses
		running(cliCase{args: []string{"forward", "open", "--url-only", "web"}, setup: listening("web", webScript, 2)}, through("client_address"), "http://"),
		{args: []string{"forward", "open", "--url-only", "webs"}, setup: listening("webs", websScript, 2)},
		{args: []string{"forward", "open", "--url-only", "quiet"}, setup: listening("quiet", "import time; time.sleep(600)", 0)},
		{args: []string{"forward", "open", "--url-only", "70000"}},
		{args: []string{"forward", "open", "--url-only", "nosuch"}},
	}, agents, []cliCase{
		// forwards refused
		{args: []string{"forward", "new"}},
		{args: []string{"forward", "new", "-L", "bogus"}},
		{args: []string{"forward", "new", "-L", "0:localhost"}},
		{args: []string{"forward", "open", "--url-only", "nope:xx"}},
		{args: []string{"forward", "open", "--url-only"}},
		{args: []string{"forward", "open", "--url-only", "-s", "nosuch", port}},
		{args: []string{"forward", "ssh-agent"}},
		// forwards a session holds
		{args: []string{"forward", "ls"}, setup: held},
		{args: []string{"forward", "ls", "--json"}},
		{args: []string{"forward", "ls", "-q"}},
		{args: []string{"forward", "ls", "--short=false"}},
		{args: []string{"forward", "list", "-s", "w"}},
		{args: []string{"forward", "close", "nosuch"}},
		{args: []string{"forward", "close"}},
		{args: []string{"forward", "close", "--orphaned"}},
		{args: []string{"forward", "ls"}},
		{args: []string{"forward", "close", "--all"}},
		{args: []string{"forward", "ls"}},
	})
	for i := range cases {
		cases[i].prose = func(out string) string { return ports.ReplaceAllString(out, "${1}:<port>") }
	}
	return cases
}

// webScript listens on one port of 127.0.0.1 and ::1, and answers "web"
// on 127.0.0.1's.
const webScript = `import socket
a = socket.create_server(("127.0.0.1", 0))
b = socket.create_server(("::1", a.getsockname()[1]), family=socket.AF_INET6)
while True:
    c, _ = a.accept(); c.recv(64); c.sendall(b"web"); c.close()`

// websScript listens on a port of 127.0.0.1 and a higher one of every
// IPv6 interface.
const websScript = `import socket, time
a = socket.create_server(("127.0.0.1", 0))
for p in range(a.getsockname()[1] + 1, 65536):
    try: b = socket.create_server(("::", p), family=socket.AF_INET6); break
    except OSError: pass
time.sleep(600)`

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"forward", forwardCases})
}

// TestForwardBetweenServers checks rex forward and rex open between two
// GoRex servers of this machine, as between a Mac and a remote host: an
// app connected to one, the remote, opens the URLs rex open asks it to
// there; and rex forward open, pointed at the remote, carries
// connections to a loopback port of the other server, whose API answers
// through it.
func TestForwardBetweenServers(t *testing.T) {
	// given
	// ... a GoRex server listening on a loopback port besides its socket, another, the remote, and an app connected to the remote that owns a block there and keeps what it is asked to open
	dir := testDir(t)
	o := DefaultOptions(dir)
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Extra = append(o.Extra, l)
	other, _ := serveWith(t, o)
	defer other.Shutdown()
	apiPort := tcpAddress(t, other)
	remoteDir := testDir(t)
	app, _ := serveAt(t, remoteDir)
	defer app.Shutdown()
	session, block := catSession(t, app, "w")
	must(t, app, "session.attach", map[string]any{"session_id": session}, nil)
	must(t, app, "session.own_block", map[string]any{"session_id": session, "block_ids": []string{block}}, nil)
	asked := make(chan string, 1)
	app.OnEvent(func(e Event) {
		var v struct {
			CallID string          `json:"call_id"`
			Args   json.RawMessage `json:"args"`
		}
		if e.Type == "client_perform_requested" && json.Unmarshal(e.Payload, &v) == nil {
			asked <- string(v.Args)
			go app.Call("client.reply", map[string]any{"call_id": v.CallID, "result": nil}, nil)
		}
	})

	// when
	// ... rex open runs in the remote's block, and rex forward open, pointed at the remote, forwards the other server's port while a client asks that server for its help through the forward
	_, openErr, err := gorexCLI(t, socketIn(remoteDir), []string{"REX_BLOCK=" + block}, "", "open", "https://example.com/login")
	if err != nil {
		t.Fatalf("rex open: %v\n%s", err, openErr)
	}
	var help string
	stdout, stderr, err := whileCLI(t, gorexCLIBin(t), socketIn(remoteDir), nil, app, func(t *testing.T, c *Client) {
		var blocks struct {
			Blocks []struct {
				BlockID string `json:"block_id"`
				Creator string `json:"creator_name"`
			} `json:"blocks"`
		}
		must(t, c, "session.list_blocks", map[string]any{"session_id": session}, &blocks)
		var info struct {
			ClientAddress string `json:"client_address"`
		}
		for _, b := range blocks.Blocks {
			if b.Creator == TunnelCreator {
				must(t, c, "block.method", map[string]any{"session_id": session, "block_id": b.BlockID, "method": "info"}, &info)
			}
		}
		resp, err := http.Get("http://" + info.ClientAddress + "/api/help")
		if err != nil {
			help = err.Error()
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		help = fmt.Sprintf("%d %t", resp.StatusCode, strings.Contains(string(b), `"session.create"`))
	}, true, "http://", "forward", "open", "--url-only", apiPort)

	// then
	// ... the app was asked to open the URL, and the other server's help came through the forward, whose URL was printed
	if got := <-asked; got != `{"url":"https://example.com/login"}` {
		t.Errorf("the app was asked to open %s", got)
	}
	if err != nil || help != "200 true" || !strings.HasPrefix(stdout, "http://localhost:") {
		t.Errorf("forward open printed %q, %q, %v; through it the help gave %q", stdout, stderr, err, help)
	}
}

// TestForwardAfterTheServerRestarts checks that rex forward new, once the
// server it reached stops and starts again, keeping its sessions,
// reconnects and carries on with the same blocks, as Rex's does: the
// tunnels start again with their session, a -R one on port 0 on a new
// port.
func TestForwardAfterTheServerRestarts(t *testing.T) {
	// given
	// ... a GoRex server that keeps its sessions, and a rex forward new of a -L and a -R forward to a loopback target in its session
	dir := testDir(t)
	c, done := serveAt(t, dir)
	session, _ := catSession(t, c, "w")
	must(t, c, "session.attach", map[string]any{"session_id": session}, nil)
	target := forwardTarget()
	var before, after []map[string]any
	var heard []string

	// when
	// ... the server stops and starts again as the forwards run, and once they are carried again, a connection is made to each
	_, stderr, err := whileCLI(t, gorexCLIBin(t), socketIn(dir), nil, c, func(t *testing.T, c *Client) {
		before = tunnelsIn(t, c, session)
		c.Shutdown()
		<-done
		again, _ := serveAt(t, dir)
		t.Cleanup(func() { again.Shutdown() })
		must(t, again, "session.attach", map[string]any{"session_id": session}, nil)
		// Started again, a tunnel has had no owner until one takes it.
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if after = tunnelsIn(t, again, session); len(after) == 2 && after[0]["last_owner"] != nil && after[1]["last_owner"] != nil {
				break
			}
		}
		// Not carried again in time: the check below says so, where
		// indexing them would panic and end the whole run.
		if len(after) != 2 {
			return
		}
		for _, address := range []any{after[0]["client_address"], after[1]["address"]} {
			conn, err := net.DialTimeout("tcp", fmt.Sprint(address), 5*time.Second)
			if err != nil {
				heard = append(heard, err.Error())
				continue
			}
			heard = append(heard, talk(conn, "ping"))
		}
	}, true, "", "forward", "new", "-s", "w", "-L", "0:"+target, "-R", "0:"+target)

	// then
	// ... the same two blocks are the forwards', each carried by the command's new client, and each carries its connection
	ids := func(ts []map[string]any) string { return fmt.Sprint(ts[0]["block_id"], ts[1]["block_id"]) }
	if err != nil || len(before) != 2 || len(after) != 2 || ids(after) != ids(before) || !slices.Equal(heard, []string{`"got ping" <nil>`, `"got ping" <nil>`}) {
		t.Errorf("before %v, after %v; heard %q; ended %v, %q", before, after, heard, err, stderr)
	}
}
