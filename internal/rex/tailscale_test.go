//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tsnet"

	"gorex/internal/tailnettest"
)

// headscaleURL is the control server of the tests that sign Tailscale
// nodes in (tailnettest).
const headscaleURL = tailnettest.ControlURL

// headscaleKey returns a file holding a new auth key of Headscale's user
// user, and the key, as tailnettest.Key makes it.
func headscaleKey(t *testing.T, user string) (string, string) {
	t.Helper()
	key := tailnettest.Key(t, user)
	path := filepath.Join(testDir(t), "authkey")
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, key
}

// nodeName is a name of the test's own for a node.
var nodeName = tailnettest.Name

// tailscaleEvents keeps the tailscale_status_changed events c hears.
type tailscaleEvents struct {
	mu   sync.Mutex
	seen []tailscaleStatus
}

func watchTailscale(t *testing.T, c *Client) *tailscaleEvents {
	t.Helper()
	e := &tailscaleEvents{}
	c.OnEvent(func(ev Event) {
		var st tailscaleStatus
		if ev.Type == "tailscale_status_changed" && json.Unmarshal(ev.Payload, &st) == nil {
			e.mu.Lock()
			e.seen = append(e.seen, st)
			e.mu.Unlock()
		}
	})
	must(t, c, "session.attach_all", map[string]any{"event_scope": "session"}, nil)
	return e
}

// until waits up to 30 s for an event that ok accepts, and returns the
// events heard so far.
func (e *tailscaleEvents) until(t *testing.T, ok func(tailscaleStatus) bool) []tailscaleStatus {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		e.mu.Lock()
		seen := slices.Clone(e.seen)
		e.mu.Unlock()
		if slices.ContainsFunc(seen, ok) {
			return seen
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t.Fatalf("no such tailscale_status_changed; heard %+v", e.seen)
	return nil
}

// TestTailscaleLikeRex checks built-in Tailscale against a throwaway
// Rex's, both signing in with the tests' Headscale: what each method
// answers, and the statuses tailscale_status_changed reports as each node
// starts, runs and turns off, the HTTPS listener failing as Headscale
// issues no certificates.
func TestTailscaleLikeRex(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, each with Headscale its control server, and a key of Headscale's
	_, key := headscaleKey(t, "gorex-test")
	gorexCLIBin(t)
	rexSock := filepath.Join(startRex(t, "--tailscale-control-url", headscaleURL), "server.sock")
	rc, err := dialSocket(rexSock)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	o := DefaultOptions(testDir(t))
	o.Tailscale.ControlURL = headscaleURL
	gc, _ := serveWith(t, o)
	defer gc.Shutdown()
	type step struct {
		method string
		args   map[string]any
	}
	steps := []step{
		{"server.tailscale.login", nil},
		{"server.tailscale.rename", map[string]any{"hostname": "studio"}},
		{"server.tailscale.logout", nil},
		{"server.tailscale.disable", nil},
		{"server.tailscale.enable", map[string]any{"allow_tailnet_members": false, "advertise_tags": []string{"tag:rex"}, "auth_key": key}},
		{"server.tailscale.enable", map[string]any{"allow_tailnet_members": true, "advertise_tags": []string{"rex"}, "auth_key": key}},
		{"server.tailscale.enable", map[string]any{"allow_tailnet_members": false, "hostname": "bad_name", "auth_key": key}},
		{"server.tailscale.rename", map[string]any{"hostname": "bad_name"}},
	}

	// when
	// ... each server takes the steps, then waits for its node to turn off
	run := func(c *Client) ([]string, []tailscaleStatus) {
		events := watchTailscale(t, c)
		var answers []string
		for _, s := range steps {
			var out json.RawMessage
			err := c.Call(s.method, s.args, &out)
			var api *APIError
			if errors.As(err, &api) {
				answers = append(answers, s.method+": "+api.Code)
				continue
			}
			answers = append(answers, s.method+": "+string(out))
		}
		return answers, events.until(t, func(st tailscaleStatus) bool { return st.Error != "" })
	}
	rexAnswers, rexEvents := run(rc)
	answers, events := run(gc)

	// then
	// ... each answers each step alike, and reports the same statuses, each node's name aside
	if !slices.Equal(rexAnswers, answers) {
		t.Errorf("the servers answer\n%s\nRex's\n%s", strings.Join(answers, "\n"), strings.Join(rexAnswers, "\n"))
	}
	if a, b := shownStatuses(rexEvents), shownStatuses(events); !slices.Equal(a, b) {
		t.Errorf("GoRex reports\n%s\nRex\n%s", strings.Join(b, "\n"), strings.Join(a, "\n"))
	}
}

// shownStatuses are statuses as JSON, a node's DNS name, an error's
// mention of the server and a repeat left out.
func shownStatuses(seen []tailscaleStatus) []string {
	var out []string
	for _, st := range seen {
		if st.DNSName != "" {
			st.DNSName = "<name>"
		}
		st.Error = strings.ReplaceAll(st.Error, "GoRex", "Rex")
		b, _ := json.Marshal(st)
		if len(out) == 0 || out[len(out)-1] != string(b) {
			out = append(out, string(b))
		}
	}
	return out
}

// selfSigned stands in for the certificate Headscale cannot issue: the
// node's HTTPS listener serves one of the test's own for its DNS name.
func selfSigned(t *testing.T) {
	t.Helper()
	before := TailnetCertificate
	t.Cleanup(func() { TailnetCertificate = before })
	TailnetCertificate = tailnettest.SelfSigned
}

// tailnetDevice is a device of user's on the tests' tailnet, and a
// client of the server whose HTTPS address is url through it.
func tailnetDevice(t *testing.T, user, url string) (*Client, error) {
	t.Helper()
	return clientVia(newDevice(t, user), url)
}

// newDevice is a device of user's on the tests' tailnet, signed in.
func newDevice(t *testing.T, user string) *tsnet.Server {
	t.Helper()
	return tailnettest.Device(t, user, testDir(t))
}

// clientVia is a client, through the device ts, of the server whose
// HTTPS address is url.
func clientVia(ts *tsnet.Server, url string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	host := strings.TrimPrefix(url, "https://")
	return DialCLIVia(ctx, func(ctx context.Context) (net.Conn, error) {
		raw, err := ts.Dial(ctx, "tcp", host+":443")
		if err != nil {
			return nil, err
		}
		return tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true}), nil
	})
}

// TestTailscaleServes checks that built-in Tailscale serves the API on
// the tailnet: to the Tailscale user who signed the device in, known as
// such, with no local-only method; to another user only with
// allow_tailnet_members; renamed while on; that a dial tunnel reaches a
// device of the tailnet through it, by its MagicDNS name; and that
// turning it off drops the tailnet's clients.
func TestTailscaleServes(t *testing.T) {
	// given
	// ... a GoRex server whose built-in Tailscale signs in with the tests' Headscale and serves a certificate of the test's own, and its events
	selfSigned(t)
	_, key := headscaleKey(t, "gorex-test")
	o := DefaultOptions(testDir(t))
	o.Tailscale.ControlURL = headscaleURL
	c, _ := serveWith(t, o)
	defer c.Shutdown()
	events := watchTailscale(t, c)

	// when
	// ... it turns Tailscale on, a device of the same user connects over the tailnet, and one of another user tries to
	must(t, c, "server.tailscale.enable", map[string]any{"allow_tailnet_members": false, "auth_key": key, "hostname": nodeName("gxs")}, nil)
	seen := events.until(t, func(st tailscaleStatus) bool { return st.HTTPS.State == "available" })
	url := seen[len(seen)-1].HTTPS.URL
	device := newDevice(t, "gorex-test")
	owner, err := clientVia(device, url)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ln, err := device.Listen("tcp", ":7000")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := ln.Accept()
		if err == nil {
			b, _ := io.ReadAll(c)
			c.Write([]byte("got " + string(b)))
			c.Close()
		}
	}()
	st, err := device.Up(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	session, _ := catSession(t, c, "tunnels")
	must(t, c, "session.attach", map[string]any{"session_id": session}, nil)
	var tunnel struct {
		BlockID string `json:"block_id"`
	}
	must(t, c, "session.new_block", map[string]any{"session_id": session, "flavor": DialFlavor, "options": map[string]any{"host": strings.TrimSuffix(st.Self.DNSName, "."), "port": 7000}}, &tunnel)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, err := c.OpenBytes(ctx, session, tunnel.BlockID, ConnRef())
	if err != nil {
		t.Fatal(err)
	}
	through := streamTalk(ws, "ping")
	var who whoamiOut
	whoErr := owner.Call("server.whoami", map[string]any{}, &who)
	localErr := owner.Call("server.tailscale.disable", map[string]any{}, nil)
	_, otherErr := tailnetDevice(t, "gorex-other", url)
	must(t, c, "server.tailscale.enable", map[string]any{"allow_tailnet_members": true}, nil)
	other, allowedErr := tailnetDevice(t, "gorex-other", url)
	must(t, c, "server.tailscale.rename", map[string]any{"hostname": nodeName("gxr")}, nil)
	renamed := events.until(t, func(st tailscaleStatus) bool {
		return st.DNSName != "" && st.DNSName != strings.TrimPrefix(url, "https://")
	})
	must(t, c, "server.tailscale.disable", map[string]any{}, nil)

	// then
	// ... the owner is a tailscale client with its login, may not call a local method, the other user is let in only once members are, the device keeps its sign-in as it is renamed, and turning off drops them
	p := who.Principal
	if whoErr != nil || p.Kind != "tailscale" || p.Transport != "tailscale" || p.LoginName != "gorex-test" || p.Display != "gorex-test" || !slices.Equal(p.Path, []string{"tailscale"}) || p.Node == "" {
		t.Errorf("the owner is %+v (%v)", p, whoErr)
	}
	if through != `"got ping" ended true, closed 1000 ""` {
		t.Errorf("through a dial tunnel to a device of the tailnet: %q", through)
	}
	var api *APIError
	if !errors.As(localErr, &api) || api.Status != 403 {
		t.Errorf("a local method over the tailnet: %v", localErr)
	}
	if otherErr == nil || !strings.Contains(otherErr.Error(), "403") {
		t.Errorf("another user's device before members are let in: %v", otherErr)
	}
	if allowedErr != nil {
		t.Errorf("another user's device once members are let in: %v", allowedErr)
	}
	if last := renamed[len(renamed)-1]; last.State != "running" || last.Account.LoginName != "gorex-test" {
		t.Errorf("renamed, the node reports %+v", last)
	}
	for _, cl := range []*Client{owner, other} {
		select {
		case <-cl.Closed():
		case <-time.After(10 * time.Second):
			t.Errorf("a tailnet client still connected once Tailscale is off")
		}
	}
}

// TestDialRoutesLikeRex checks GET /api/tailnet/dial and
// /api/pairing/dial against a throwaway Rex's, with built-in Tailscale
// off and a host on the tailnet in each server's list: the requests each
// refuses, over the socket and over TCP, and why.
func TestDialRoutesLikeRex(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, each also on a TCP address, and each listing a host on the tailnet
	testHome(t)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rexTCP := free.Addr().String()
	free.Close()
	rexSock := filepath.Join(startRex(t, "--extra-listen", "http://"+rexTCP, "--allow-anonymous"), "server.sock")
	rc, err := dialSocket(rexSock)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	o := DefaultOptions(testDir(t))
	extra, err := ParseListen("extra-listen", "127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	o.Extra = append(o.Extra, extra)
	gc, _ := serveWith(t, o)
	defer gc.Shutdown()
	var st statusOut
	must(t, gc, "server.status", map[string]any{}, &st)
	host := map[string]any{"host": map[string]any{"label": "studio", "endpoints": []string{"studio.tail1.ts.net", "http://100.64.0.7:7000"}}}
	must(t, rc, "hosts.put", host, nil)
	must(t, gc, "hosts.put", host, nil)
	requests := []struct {
		path    string
		upgrade string
		tcp     bool
	}{
		{"/api/tailnet/dial", "", false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=0", dialProtocol, false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=+443", dialProtocol, false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=443", "", false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=443", "rex.tailnet.tcp.v1", false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=443", "websocket, rex.bytes.v1", false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=443", dialProtocol, true},
		{"/api/tailnet/dial?host=example.com&port=443", dialProtocol, false},
		{"/api/tailnet/dial?host=100.63.0.1&port=443", dialProtocol, false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=80", dialProtocol, false},
		{"/api/tailnet/dial?host=other.tail1.ts.net&port=443", dialProtocol, false},
		{"/api/tailnet/dial?host=fd7a:115c:a1e0::1&port=443", dialProtocol, false},
		{"/api/tailnet/dial?host=studio.tail1.ts.net&port=443", dialProtocol, false},
		{"/api/tailnet/dial?host=STUDIO.tail1.ts.net.&port=0443&tls=1", "REX.BYTES.V1", false},
		{"/api/tailnet/dial?host=100.64.0.7&port=7000", dialProtocol, false},
		{"/api/tailnet/dial?host=100.64.0.7&port=80", dialProtocol, false},
		{"/api/pairing/dial", dialProtocol, false},
		{"/api/pairing/dial?server=0123456789abcdef0123456789abcdef", "", false},
		{"/api/pairing/dial?server=0123456789abcdef0123456789abcdef", dialProtocol, true},
		{"/api/pairing/dial?server=x", dialProtocol, false},
		{"/api/pairing/dial?server=0123456789ABCDEF0123456789ABCDEF", dialProtocol, false},
		{"/api/pairing/dial?server=0123456789abcdef0123456789abcdef", dialProtocol, false},
	}

	// when
	// ... each request goes to each server
	ask := func(sock, tcp string) []string {
		var out []string
		for _, q := range requests {
			hc, base := socketClient(sock), "http://rex"
			if q.tcp {
				hc, base = http.DefaultClient, "http://"+tcp
			}
			req, _ := http.NewRequest(http.MethodGet, base+q.path, nil)
			if q.upgrade != "" {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", q.upgrade)
			}
			res, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			out = append(out, fmt.Sprintf("%s %q tcp=%v: %d %s", q.path, q.upgrade, q.tcp, res.StatusCode, strings.TrimSpace(string(body))))
		}
		return out
	}
	theirs := ask(rexSock, rexTCP)
	ours := ask(socketIn(o.Dir), st.Listeners[1].Addresses[0])

	// then
	// ... each server answers each request alike
	for i := range theirs {
		if theirs[i] != ours[i] {
			t.Errorf("differs:\n  Rex:   %s\n  GoRex: %s", theirs[i], ours[i])
		}
	}
}
