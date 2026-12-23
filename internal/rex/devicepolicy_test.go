//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gorex/internal/devicepolicy"

	"github.com/coder/websocket"
)

// policyOf is a device policy of text, as a file at Rex's Linux path
// would hold it.
func policyOf(text string) func() *devicepolicy.Policy {
	return func() *devicepolicy.Policy {
		return devicepolicy.Parse([]byte(text), "/etc/rex/device-policy.jsonc", Version)
	}
}

func TestDevicePolicyLeavesOutListeners(t *testing.T) {
	// As Rex 1.0.2-preview.2's server, which leaves out the endpoints the
	// policy turns off and serves the rest.
	for _, c := range []struct {
		policy string
		want   []string
	}{
		{`{"version": 1}`, []string{localTransport, "tcp"}},
		{`{"version": 1, "allow_tailscale": false}`, []string{localTransport, "tcp"}},
		{`{"version": 1, "allow_anonymous": false}`, []string{localTransport}},
		{`{"version": 1, "allow_remote_access": false}`, []string{localTransport}},
		{`{"version": 2}`, []string{localTransport}},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a server asked for a TCP endpoint too, under the policy
			o := DefaultOptions(testDir(t))
			l, err := ParseListen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			o.Extra, o.DevicePolicy = []Listen{l}, policyOf(c.policy)
			cl, _ := serveWith(t, o)
			defer cl.Shutdown()

			// when
			// ... its status is asked for
			var st statusOut
			err = cl.Call("server.status", map[string]any{}, &st)

			// then
			// ... it serves the endpoints the policy allows
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range st.Listeners {
				got = append(got, l.Transport)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("listeners %v, want %v", got, c.want)
			}
		})
	}
}

func TestDevicePolicyTurnsOffTailscale(t *testing.T) {
	const at = "/etc/rex/device-policy.jsonc"
	for _, c := range []struct{ policy, reason string }{
		{`{"version": 1, "allow_tailscale": false}`, "allow_tailscale is false in the device policy at " + at},
		{`{"version": 1, "allow_remote_access": false}`, "allow_remote_access is false in the device policy at " + at},
		{`{"version": 2}`, "the device policy at " + at + " cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a server started with --tailscale, under a policy that
			// turns Tailscale off
			o := DefaultOptions(testDir(t))
			o.Tailscale, o.DevicePolicy = TailscaleOptions{On: true, Hostname: "rex"}, policyOf(c.policy)
			cl, _ := serveWith(t, o)
			defer cl.Shutdown()

			// when
			// ... Tailscale is asked to turn on, and to sign in
			enable := cl.Call("server.tailscale.enable", map[string]any{}, nil)
			login := cl.Call("server.tailscale.login", map[string]any{}, nil)
			var st statusOut
			if err := cl.Call("server.status", map[string]any{}, &st); err != nil {
				t.Fatal(err)
			}

			// then
			// ... it stays off, and each call is refused as Rex's
			want := &APIError{Code: CodeBlockedByDevicePolicy, Msg: "Tailscale is turned off by this machine's device policy: " + c.reason, Status: 403}
			for _, err := range []error{enable, login} {
				var api *APIError
				if !errors.As(err, &api) || *api != *want {
					t.Errorf("got %#v, want %#v", err, want)
				}
			}
			if st.Tailscale.State != "disabled" {
				t.Errorf("tailscale %q, want disabled", st.Tailscale.State)
			}
		})
	}
}

func TestDevicePolicyRefusesTCPPrimary(t *testing.T) {
	// given
	// ... a server asked to listen on TCP alone, under a policy that turns
	// TCP listeners off
	o := DefaultOptions(testDir(t))
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Socket, o.Primary, o.DevicePolicy = "", l, policyOf(`{"version": 1, "allow_anonymous": false}`)

	// when
	// ... it starts
	err = ServeWith(o)

	// then
	// ... it refuses to, as Rex's
	want := "refusing to serve: --listen 127.0.0.1:0 is a TCP endpoint, and the device policy turns off TCP listeners (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint"
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %s", err, want)
	}
}

// policyStatus is the device_policy member of server.status as c gets
// it, indented, null when it is left out.
func policyStatus(t *testing.T, c *Client) string {
	t.Helper()
	var st map[string]json.RawMessage
	if err := c.Call("server.status", map[string]any{}, &st); err != nil {
		t.Fatal(err)
	}
	return indent(jsonValue(st["device_policy"]))
}

// The device_policy members below are Rex 1.1.0-preview.3's, run as root
// in a Linux container with each policy at /etc/rex/device-policy.jsonc,
// less network_plugins, which came with API revision 57, and with a
// minimum_version this test build's version, 0.1.0, meets.
const policyAt = "/etc/rex/device-policy.jsonc"

func TestDevicePolicyStatusLikeRex(t *testing.T) {
	untrusted := "the device policy at " + policyAt + " cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"
	noAnonymous := `"cause":"key","key":"allow_anonymous","store":"` + policyAt + `","reason":"allow_anonymous is false in the device policy at ` + policyAt + `"`
	for _, c := range []struct {
		name   string
		policy func() *devicepolicy.Policy
		want   string
	}{
		{"no policy", func() *devicepolicy.Policy { return devicepolicy.Parse(nil, policyAt, Version) }, ""},
		{"no anonymous listeners", policyOf(`{"version": 1, "allow_anonymous": false}`), `{"managed":true,
			"remote_access":{"allowed":true},"tailscale":{"allowed":true},"anonymous":{"allowed":false,` + noAnonymous + `},"pairing":{"allowed":true},
			"websocket_origins":{"any":true},"stores":[{"kind":"file","location":"` + policyAt + `","state":"valid"}],
			"disabled":[{"setting":"allow_anonymous","name":"--allow-anonymous","source":"--allow-anonymous",` + noAnonymous + `},
				{"setting":"allow_anonymous","name":"127.0.0.1:0","source":"--extra-listen",` + noAnonymous + `}]}`},
		{"untrusted", policyOf(`{"version": 2}`), `{"managed":true,"untrusted":true,
			"remote_access":{"allowed":false,"cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
			"tailscale":{"allowed":false,"cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
			"anonymous":{"allowed":false,"cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
			"pairing":{"allowed":false,"cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
			"websocket_origins":{"any":false,"patterns":[],"cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
			"stores":[{"kind":"file","location":"` + policyAt + `","state":"untrusted","error":"version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"}],
			"disabled":[{"setting":"allow_anonymous","name":"--allow-anonymous","source":"--allow-anonymous","cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"},
				{"setting":"allow_anonymous","name":"127.0.0.1:0","source":"--extra-listen","cause":"untrusted","store":"` + policyAt + `","reason":"` + untrusted + `"}]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a server asked for an anonymous TCP endpoint, under the
			// policy
			o := DefaultOptions(testDir(t))
			l, err := ParseListen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			o.Extra, o.AllowAnonymous, o.DevicePolicy = []Listen{l}, true, c.policy
			cl, _ := serveWith(t, o)
			defer cl.Shutdown()

			// when
			// ... a client of its socket asks for its status
			got := policyStatus(t, cl)

			// then
			// ... it reports the policy, and what it turned off, as Rex's
			if want := indent(jsonValue([]byte(c.want))); got != want {
				t.Errorf("device_policy %s, want %s", got, want)
			}
		})
	}
}

func TestDevicePolicyStatusOverTCPLikeRex(t *testing.T) {
	const origins = `"websocket_origins":{"any":false,"patterns":["https://*.example.com"],"cause":"key","reason":"websocket_origins limits browser origins in the device policy"}`
	const unknown = `"warnings":["the device policy in the file store has the key \"bogus\", which this version of Rex does not know and ignores (the policy may be written for a newer Rex)"]`
	const untrusted = `"cause":"untrusted","reason":"the device policy on the server's machine cannot be trusted, so every remote feature is off"`
	tooOld := `"cause":"minimum_version","reason":"the device policy requires Rex 9.0.0 or newer, and the server's Rex is ` + Version + `"`
	for _, c := range []struct{ name, then, want string }{
		{"keys a caller may not see", `{"version": 1, "allow_pairing": false, "minimum_version": "0.1.0", "websocket_origins": ["https://*.example.com"], "bogus": 1}`,
			`{"managed":true,"minimum_version":"0.1.0","remote_access":{"allowed":true},"tailscale":{"allowed":true},"anonymous":{"allowed":true},
				"pairing":{"allowed":false,"cause":"key","key":"allow_pairing","reason":"allow_pairing is false in the device policy"},
				` + origins + `,"stores":[{"kind":"file","state":"valid"}],` + unknown + `}`},
		{"untrusted since the server started", `{"version": 2}`,
			`{"managed":true,"untrusted":true,"remote_access":{"allowed":false,` + untrusted + `},"tailscale":{"allowed":false,` + untrusted + `},
				"anonymous":{"allowed":false,` + untrusted + `},"pairing":{"allowed":false,` + untrusted + `},
				"websocket_origins":{"any":false,"patterns":[],` + untrusted + `},"stores":[{"kind":"file","state":"untrusted"}],
				"restart_required":[{"setting":"allow_anonymous","name":"127.0.0.1:0","source":"--listen",` + untrusted + `}]}`},
		{"asking for a newer Rex since the server started", `{"version": 1, "minimum_version": "9.0.0"}`,
			`{"managed":true,"minimum_version":"9.0.0","remote_access":{"allowed":false,` + tooOld + `},"tailscale":{"allowed":false,` + tooOld + `},
				"anonymous":{"allowed":false,` + tooOld + `},"pairing":{"allowed":false,` + tooOld + `},
				"websocket_origins":{"any":false,"patterns":[],` + tooOld + `},"stores":[{"kind":"file","state":"valid"}],
				"restart_required":[{"setting":"allow_anonymous","name":"127.0.0.1:0","source":"--listen",` + tooOld + `}]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a server whose primary endpoint is anonymous TCP, with a
			// socket too, started under a policy that allows it, which then
			// changes, a check of the policy passing since
			quickPolicyChecks(t)
			var text atomic.Pointer[string]
			allowed := `{"version": 1}`
			text.Store(&allowed)
			o := DefaultOptions(testDir(t))
			primary, err := ParseListen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			extra, err := ParseListen(Endpoint(socketIn(o.Dir)))
			if err != nil {
				t.Fatal(err)
			}
			o.Socket, o.Primary, o.Extra, o.AllowAnonymous = "", primary, []Listen{extra}, true
			o.DevicePolicy = func() *devicepolicy.Policy { return devicepolicy.Parse([]byte(*text.Load()), policyAt, Version) }
			viaSock, _ := serveWith(t, o)
			defer viaSock.Shutdown()
			var st statusOut
			if err := viaSock.Call("server.status", map[string]any{}, &st); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			viaTCP, err := DialURL(ctx, "http://"+st.Listeners[0].Addresses[0], "")
			if err != nil {
				t.Fatal(err)
			}
			defer viaTCP.Close()
			text.Store(&c.then)
			time.Sleep(2 * (policyEvery + policyRecheck))

			// when
			// ... a TCP client asks for its status
			got := policyStatus(t, viaTCP)

			// then
			// ... the server still serves it, as the policy turned it off
			// by no key, and it gets no store, and reasons and warnings
			// worded without them, as Rex's
			if want := indent(jsonValue([]byte(c.want))); got != want {
				t.Errorf("device_policy %s, want %s", got, want)
			}
		})
	}
}

// changingPolicy is a device policy of text until set changes it, read
// as a file at Rex's Linux path would be.
func changingPolicy(text string) (set func(string), read func() *devicepolicy.Policy) {
	var p atomic.Pointer[string]
	p.Store(&text)
	return func(s string) { p.Store(&s) },
		func() *devicepolicy.Policy { return devicepolicy.Parse([]byte(*p.Load()), policyAt, Version) }
}

// quickPolicyChecks has the servers the test starts read the policy
// every 200 ms, and again 50 ms after a read that turns something off,
// in place of Rex's minute and second.
func quickPolicyChecks(t *testing.T) {
	every, recheck := policyEvery, policyRecheck
	policyEvery, policyRecheck = 200*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { policyEvery, policyRecheck = every, recheck })
}

// tcpControl opens a control connection to the server at addr, past its
// hello.
func tcpControl(t *testing.T, addr string) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), "ws://"+addr+"/api/control", &websocket.DialOptions{Subprotocols: []string{controlProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	send(t, ws, `{"type": "hello"}`)
	return ws
}

func TestDevicePolicyClosesExtraListener(t *testing.T) {
	// given
	// ... a server with a socket and an anonymous TCP listener, a client
	// on the TCP one, under a policy that allows it
	quickPolicyChecks(t)
	set, read := changingPolicy(`{"version": 1}`)
	o := DefaultOptions(testDir(t))
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Extra, o.AllowAnonymous, o.DevicePolicy = []Listen{l}, true, read
	viaSock, _ := serveWith(t, o)
	defer viaSock.Shutdown()
	var before statusOut
	must(t, viaSock, "server.status", map[string]any{}, &before)
	addr := before.Listeners[1].Addresses[0]
	viaTCP := tcpControl(t, addr)

	// when
	// ... the policy turns anonymous listeners off
	changed := time.Now()
	set(`{"version": 1, "allow_anonymous": false}`)
	closed := closeOf(t, viaTCP)
	took := time.Since(changed)

	// then
	// ... within a check and its second read, the TCP client's
	// connection ends with Rex's status and reason, the listener is gone
	// from listeners and refuses connections, and nothing is left for a
	// restart
	want := websocket.CloseError{Code: websocket.StatusPolicyViolation, Reason: "the device policy no longer allows this connection"}
	if closed != want || took < policyRecheck || took > policyEvery+policyRecheck+time.Second {
		t.Errorf("closed with %v after %v, want %v within %v", closed, took, want, policyEvery+policyRecheck)
	}
	var after statusOut
	must(t, viaSock, "server.status", map[string]any{}, &after)
	if len(after.Listeners) != 1 || after.Listeners[0].Transport != localTransport {
		t.Errorf("listeners %+v, want the socket alone", after.Listeners)
	}
	if c, err := net.Dial("tcp", addr); err == nil {
		c.Close()
		t.Errorf("%s still takes connections", addr)
	}
	if got := policyStatus(t, viaSock); strings.Contains(got, "restart_required") {
		t.Errorf("device_policy %s lists something for a restart", got)
	}
}

func TestDevicePolicyDoesNotWaitForASilentClient(t *testing.T) {
	// given
	// ... a server with an anonymous TCP listener, which accepted a client
	// that never reads, and so never answers a close, and a dial tunnel's
	// open connection, under a policy that allows it
	quickPolicyChecks(t)
	set, read := changingPolicy(`{"version": 1}`)
	o := DefaultOptions(testDir(t))
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Extra, o.AllowAnonymous, o.DevicePolicy = []Listen{l}, true, read
	viaSock, _ := serveWith(t, o)
	defer viaSock.Shutdown()
	var st statusOut
	must(t, viaSock, "server.status", map[string]any{}, &st)
	addr := st.Listeners[1].Addresses[0]
	tcpControl(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	viaTCP, err := DialURL(ctx, "http://"+addr, "")
	if err != nil {
		t.Fatal(err)
	}
	defer viaTCP.Close()
	var sid struct {
		ID string `json:"session_id"`
	}
	must(t, viaTCP, "session.create", map[string]any{"label": "fwd"}, &sid)
	must(t, viaTCP, "session.attach", map[string]any{"session_id": sid.ID}, nil)
	host, port, _ := net.SplitHostPort(answerAll(t))
	var tunnel struct {
		BlockID string `json:"block_id"`
	}
	must(t, viaTCP, "session.new_block", map[string]any{"session_id": sid.ID, "flavor": TunnelCreator + ".dial", "options": map[string]any{"host": host, "port": json.Number(port)}}, &tunnel)
	stream, err := viaTCP.OpenBytes(ctx, sid.ID, tunnel.BlockID, ConnRef())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.CloseNow()

	// when
	// ... the policy turns anonymous listeners off
	changed := time.Now()
	set(`{"version": 1, "allow_anonymous": false}`)
	_, _, err = stream.Read(ctx)
	took := time.Since(changed)

	// then
	// ... the tunnel's connection ends within a check, its second read and
	// the second a client has to read its close, whatever the silent
	// client does
	if limit := policyEvery + policyRecheck + policyCloseWait + time.Second; ctx.Err() != nil || took > limit {
		t.Errorf("the tunnel ended with %v after %v, want within %v", err, took, limit)
	}
}

func TestDevicePolicyStopsForTCPPrimary(t *testing.T) {
	// given
	// ... a server whose primary endpoint is anonymous TCP, with a socket
	// too, under a policy that allows it
	quickPolicyChecks(t)
	set, read := changingPolicy(`{"version": 1}`)
	o := DefaultOptions(testDir(t))
	primary, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	extra, err := ParseListen(Endpoint(socketIn(o.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	o.Socket, o.Primary, o.Extra, o.AllowAnonymous, o.DevicePolicy = "", primary, []Listen{extra}, true, read
	viaSock, done := serveWith(t, o)
	defer viaSock.Shutdown()

	// when
	// ... the policy turns anonymous listeners off
	set(`{"version": 1, "allow_anonymous": false}`)

	// then
	// ... the server stops within a check and its second read, saying
	// why as Rex's
	want := "stopped serving: the device policy now turns off --listen 127.0.0.1:0 (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint"
	select {
	case err := <-done:
		if err == nil || err.Error() != want {
			t.Errorf("the server stopped with %v, want %s", err, want)
		}
	case <-time.After(policyEvery + policyRecheck + 5*time.Second):
		t.Error("the server still runs")
	}
}

func TestDevicePolicyTurnsOffRunningTailscale(t *testing.T) {
	// given
	// ... a server whose built-in Tailscale was turned on and signed in
	// with the tests' Headscale, under a policy that allows it
	quickPolicyChecks(t)
	set, read := changingPolicy(`{"version": 1}`)
	_, key := headscaleKey(t, "gorex-test")
	o := DefaultOptions(testDir(t))
	o.Tailscale.ControlURL, o.DevicePolicy = headscaleURL, read
	c, _ := serveWith(t, o)
	defer c.Shutdown()
	events := watchTailscale(t, c)
	must(t, c, "server.tailscale.enable", map[string]any{"allow_tailnet_members": false, "auth_key": key, "hostname": nodeName("gxp")}, nil)
	events.until(t, func(st tailscaleStatus) bool { return st.State == "running" })

	// when
	// ... the policy turns Tailscale off
	changed := time.Now()
	set(`{"version": 1, "allow_tailscale": false}`)
	events.until(t, func(st tailscaleStatus) bool { return st.State == "disabled" })
	took := time.Since(changed)

	// then
	// ... it turns off within a check and its second read, and stays off
	var st statusOut
	must(t, c, "server.status", map[string]any{}, &st)
	if st.Tailscale.State != "disabled" || took > policyEvery+policyRecheck+5*time.Second {
		t.Errorf("tailscale %q after %v, want disabled within %v", st.Tailscale.State, took, policyEvery+policyRecheck)
	}
}
