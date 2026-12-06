//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

// TestSystemdSocket checks that a server systemd started, as gorex.socket
// starts it, serves on the socket systemd passed it, tells systemd it is
// ready, and leaves that socket for systemd to remove when it stops.
func TestSystemdSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd passes its socket as a descriptor, which Windows cannot")
	}
	// given
	// ... the socket systemd listens on, as descriptor 3, and the one it waits on for the server's readiness
	dir := testDir(t)
	sock := filepath.Join(dir, "server.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	passed, _ := ln.File()
	ln.Close()
	notifyPath := filepath.Join(dir, "notify.sock")
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifyPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer notify.Close()
	// systemd sets LISTEN_PID to the server's pid, which exec keeps.
	cmd := exec.Command("/bin/sh", "-c", `LISTEN_PID=$$ exec "$0" server run --listen "unix://$1"`, gorexCLIBin(t), sock)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "GOREX_DIR=" + dir, "LISTEN_FDS=1", "LISTEN_FDNAMES=gorex.socket", "NOTIFY_SOCKET=" + notifyPath}
	cmd.ExtraFiles = []*os.File{passed}

	// when
	// ... the server starts, is asked for its status, and is stopped
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	passed.Close()
	notify.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	n, _ := notify.Read(buf)
	var st struct {
		PID int `json:"pid"`
	}
	c, dialErr := DialCLI(context.Background(), sock)
	callErr := c.Call("server.status", map[string]any{}, &st)
	c.Call("server.stop", map[string]any{}, nil)
	c.Close()
	waitErr := cmd.Wait()
	_, statErr := os.Stat(sock)

	// then
	// ... it said it was ready, answered on systemd's socket, and left the socket in place
	if got := string(buf[:n]); got != "READY=1" || dialErr != nil || callErr != nil || st.PID != cmd.Process.Pid || waitErr != nil || statErr != nil {
		t.Errorf("notified %q; dial %v, status %v (pid %d, want %d); exit %v; socket %v", got, dialErr, callErr, st.PID, cmd.Process.Pid, waitErr, statErr)
	}
}

// TestExtraListeners checks that a server listens on its extra
// endpoints, as Rex's --extra-listen: a socket whose clients it names, and
// a TCP address whose clients it lets in anonymously, without what only a
// client on the server's own machine may call, and lists both after its
// socket.
func TestExtraListeners(t *testing.T) {
	// given
	// ... a server listening on a socket, or on Windows a named pipe, and
	// a TCP address besides its own
	dir, extra := testDir(t), socketIn(testDir(t))
	o := DefaultOptions(dir)
	for _, e := range []string{Endpoint(extra), "127.0.0.1:0"} {
		l, err := ParseListen(e)
		if err != nil {
			t.Fatal(err)
		}
		o.Extra = append(o.Extra, l)
	}
	c, _ := serveWith(t, o)
	defer c.Shutdown()
	var st statusOut
	if err := c.Call("server.status", map[string]any{}, &st); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// when
	// ... a client connects to each extra endpoint and asks who it is,
	// and the TCP one calls a method only a local client may
	viaSocket, err := DialCLI(ctx, extra)
	if err != nil {
		t.Fatal(err)
	}
	defer viaSocket.Close()
	viaTCP, err := DialURL(ctx, "http://"+st.Listeners[2].Addresses[0], "")
	if err != nil {
		t.Fatal(err)
	}
	defer viaTCP.Close()
	var socketWho, tcpWho whoamiOut
	viaSocket.Call("server.whoami", map[string]any{}, &socketWho)
	viaTCP.Call("server.whoami", map[string]any{}, &tcpWho)
	localErr := viaTCP.Call("server.stop", map[string]any{}, nil)

	// then
	// ... the server lists its socket, the extra socket and the TCP
	// address, which names no one, and refuses the TCP client the local call
	listed := []listener{st.Listeners[0], st.Listeners[1], {Endpoint: st.Listeners[2].Endpoint, Transport: st.Listeners[2].Transport, Admission: st.Listeners[2].Admission}}
	want := []listener{
		{Endpoint: Endpoint(socketIn(dir)), Addresses: []string{socketIn(dir)}, Transport: localTransport, Admission: "peer_credentials", Primary: true},
		{Endpoint: Endpoint(extra), Addresses: []string{extra}, Transport: localTransport, Admission: "peer_credentials"},
		{Endpoint: "127.0.0.1:0", Transport: "tcp", Admission: "anonymous"},
	}
	if len(st.Listeners) != 3 || indent(listed) != indent(want) {
		t.Errorf("listeners %s, want %s", indent(st.Listeners), indent(want))
	}
	if socketWho.Principal.Kind != localPeer || tcpWho.Principal.Kind != "anonymous" || tcpWho.Principal.Transport != "tcp" || tcpWho.Principal.Display != "anonymous" || tcpWho.Principal.RemoteAddr == "" {
		t.Errorf("principals %s and %s", indent(socketWho.Principal), indent(tcpWho.Principal))
	}
	if localErr == nil {
		t.Error("a TCP client stopped the server")
	}
}

// TestDifferentialPrimaryTCP checks that a server whose --listen is a TCP
// address, with --allow-anonymous, listens there alone, as Rex's does:
// it lists it as its primary endpoint, lets its callers in anonymously,
// and gives its terminals no REX_SERVER, as they have no socket to reach.
func TestDifferentialPrimaryTCP(t *testing.T) {
	// given
	// ... Rex's CLI and GoRex's, and for each a free loopback port
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	bins := map[string][]string{"Rex": {rexBin, "--no-fs"}, "GoRex": {gorexCLIBin(t)}}

	// when
	// ... each runs a server listening on its port alone, which is asked
	// who it is and how it listens, and a terminal there that runs no
	// shell writes the names of its Rex variables to a file
	got := map[string]string{}
	for name, bin := range bins {
		dir := testDir(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		cmd := exec.Command(bin[0], append([]string{"server", "run", "--listen", addr, "--allow-anonymous", "--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", filepath.Join(dir, "init.lua")}, bin[1:]...)...)
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "REX_") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			// Windows has no SIGTERM to send.
			if cmd.Process.Signal(syscall.SIGTERM) != nil {
				cmd.Process.Kill()
			}
			cmd.Wait()
		})
		var c *Client
		for deadline := time.Now().Add(10 * time.Second); c == nil && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			c, _ = DialURL(context.Background(), "http://"+addr, "")
		}
		if c == nil {
			t.Fatalf("%s's server did not listen on %s", name, addr)
		}
		defer c.Close()
		var st statusOut
		var who whoamiOut
		must(t, c, "server.status", map[string]any{}, &st)
		must(t, c, "server.whoami", map[string]any{}, &who)
		out := filepath.Join(dir, "env")
		newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool),
			Command: standin("env", out, "sleep", "600"), Dir: testWork}}})
		var vars []string
		for _, kv := range envWritten(out) {
			if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "REX_") {
				vars = append(vars, k)
			}
		}
		got[name] = strings.NewReplacer(addr, "<addr>").Replace(indent(st.Listeners) + "\n" + who.Principal.Kind + " " + who.Principal.Transport + "\n" + strings.Join(vars, " "))
	}

	// then
	// ... both list the address as their primary endpoint alone, let the
	// caller in anonymously over TCP, and give the terminal no REX_SERVER
	if got["GoRex"] != got["Rex"] {
		t.Errorf("GoRex's server:\n%s\nRex's:\n%s", got["GoRex"], got["Rex"])
	}
	if !strings.Contains(got["Rex"], `"primary": true`) || !strings.Contains(got["Rex"], "REX_BLOCK") || strings.Contains(got["Rex"], "REX_SERVER") {
		t.Errorf("Rex's server:\n%s", got["Rex"])
	}
}

// TestUserspaceTailnetLikeRex checks that a server whose tailscaled uses
// userspace networking refuses a tailnet:// listener outside Linux, in
// Rex's words: only Linux says which user opened a loopback connection,
// which is how such a listener would know tailscaled opened it. The
// tailscaled is a fake LocalAPI that reports no TUN device, never the
// machine's own.
func TestUserspaceTailnetLikeRex(t *testing.T) {
	// given
	// ... Rex's CLI and GoRex's, and a LocalAPI socket whose tailscaled uses userspace networking
	if runtime.GOOS == "linux" {
		t.Skip("Rex listens through a userspace tailscaled on Linux")
	}
	if runtime.GOOS == "windows" {
		t.Skip("TestTailnetOnWindowsLikeRex checks Windows, whose tailscaled is reached through a pipe")
	}
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	bins := map[string][]string{"Rex": {rexBin, "--no-fs"}, "GoRex": {gorexCLIBin(t)}}
	sock := filepath.Join(testDir(t), "ts.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"Version":"1.80.0","TUN":false,"BackendState":"Running","TailscaleIPs":["100.64.0.9"],"Self":{"ID":"n1","HostName":"h","DNSName":"h.gorex-test.ts.net.","UserID":1,"TailscaleIPs":["100.64.0.9"],"Online":true}}`)
	}))

	// when
	// ... each runs a server with an extra listener on every tailnet address, then on one
	got := map[string]string{}
	for name, bin := range bins {
		for _, e := range []string{"tailnet://:0", "tailnet://127.0.0.1:0"} {
			dir := testDir(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin[0], append([]string{"server", "run", "--listen", "unix://" + filepath.Join(dir, "server.sock"), "--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", filepath.Join(dir, "init.lua"), "--tailscaled-socket", sock, "--extra-listen", e}, bin[1:]...)...)
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "REX_") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			out, err := cmd.CombinedOutput()
			got[name] += fmt.Sprintf("%s: %v %s", e, err, strings.ReplaceAll(string(out), "GoRex", "Rex"))
		}
	}

	// then
	// ... GoRex's refuses each as Rex's does
	if got["GoRex"] != got["Rex"] {
		t.Errorf("GoRex's server:\n%s\nRex's:\n%s", got["GoRex"], got["Rex"])
	}
}

// TestParseTailnetListen checks the tailnet endpoints ParseListen takes
// and refuses, in the words Rex 1.0.2's server run used for each on a
// Linux test host: a tailnet://host:port with an IP or no host, and a
// tailnet-serve:// socket's absolute path, with no user information,
// query or fragment; on Windows, where /run is no absolute path, Rex
// refused that socket.
func TestParseTailnetListen(t *testing.T) {
	// given
	// ... endpoints, and what Rex made of each, as the Listen parsed and
	// the error
	cases := []struct{ endpoint, want string }{
		{"tailnet://:7297", "{tailnet://:7297 tailnet :7297}<nil>"},
		{"tailnet://100.64.1.4:7297", "{tailnet://100.64.1.4:7297 tailnet 100.64.1.4:7297}<nil>"},
		{"tailnet://[fd7a:115c:a1e0::1]:7297", "{tailnet://[fd7a:115c:a1e0::1]:7297 tailnet [fd7a:115c:a1e0::1]:7297}<nil>"},
		{"tailnet-serve:///run/rex.sock", map[bool]string{
			false: "{tailnet-serve:///run/rex.sock tailnet-serve /run/rex.sock}<nil>",
			true:  `{  }tailnet-serve endpoint "tailnet-serve:///run/rex.sock" must contain an absolute path and no host`,
		}[runtime.GOOS == "windows"]},
		{"tailnet://u@:7297", `{  }listen endpoint "tailnet://u@:7297" must not include user information, a query, or a fragment`},
		{"tailnet://:7297?x=1", `{  }listen endpoint "tailnet://:7297?x=1" must not include user information, a query, or a fragment`},
		{"tailnet://:7297?", `{  }listen endpoint "tailnet://:7297?" must not include user information, a query, or a fragment`},
		{"tailnet://:7297#", `{  }listen endpoint "tailnet://:7297#" must not include user information, a query, or a fragment`},
		{"tailnet-serve:///rex?q", `{  }listen endpoint "tailnet-serve:///rex?q" must not include user information, a query, or a fragment`},
		{"tailnet://:7297/p", `{  }tailnet endpoint "tailnet://:7297/p" must not include a path`},
		{"tailnet://", `{  }tailnet endpoint "tailnet://" requires a host:port (host may be empty)`},
		{"tailnet://:", `{  }tailnet endpoint "tailnet://:" requires a host:port (host may be empty)`},
		{"tailnet://100.64.1.4", `{  }tailnet endpoint "tailnet://100.64.1.4" requires a host:port (host may be empty)`},
		{"tailnet://foo:7297", `{  }tailnet endpoint "tailnet://foo:7297" requires an IP literal host`},
		{"tailnet://:abc", `{  }parsing listen endpoint "tailnet://:abc": parse "tailnet://:abc": invalid port ":abc" after host`},
		{"tailnet-serve://", `{  }tailnet-serve endpoint "tailnet-serve://" must contain an absolute path and no host`},
		{"tailnet-serve://host/rex", `{  }tailnet-serve endpoint "tailnet-serve://host/rex" must contain an absolute path and no host`},
		{"tailnet:7297", `{  }listen endpoint "tailnet:7297" requires tailnet:// syntax`},
		{"tailnet-serve:rex", `{  }listen endpoint "tailnet-serve:rex" requires tailnet-serve:// syntax`},
	}

	// when
	// ... each is parsed
	var got []string
	for _, c := range cases {
		l, err := ParseListen(c.endpoint)
		got = append(got, fmt.Sprint(l)+fmt.Sprint(err))
	}

	// then
	// ... each is taken or refused as Rex's was
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: got %s, want %s", c.endpoint, got[i], c.want)
		}
	}
}

// TestTailnetListenersLikeRex checks a server's tailnet:// and
// tailnet-serve:// listeners against a throwaway Rex's. Both go through
// the test tailscaled whose LocalAPI socket GOREX_TEST_TAILSCALED names,
// never the machine's own: a node of Headscale's user gorex-test in
// userspace networking, whose Tailscale Serve forwards a path to each
// server's socket. It compares how each lists its listeners, who each
// says a device of the owner and one of another user are, and which
// each lets in, with only the host's owner admitted and then everyone
// tailscaled identifies. The test runs on Linux, where the tailscaled
// and both servers share a test container with Headscale.
func TestTailnetListenersLikeRex(t *testing.T) {
	// given
	// ... the test tailscaled, its Serve configuration put back as the test ends, devices of its owner and of another user, and the flags of each admission
	sock := os.Getenv("GOREX_TEST_TAILSCALED")
	if sock == "" {
		t.Skip("GOREX_TEST_TAILSCALED names no test tailscaled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	lc := &local.Client{Socket: sock, UseSocketOnly: true}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	host, hostIP := strings.TrimSuffix(st.Self.DNSName, "."), st.TailscaleIPs[0].String()
	kept, err := lc.GetServeConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lc.SetServeConfig(context.Background(), kept) })
	devices := map[string]*tsnet.Server{"owner": newDevice(t, "gorex-test"), "other": newDevice(t, "gorex-other")}
	modes := []string{"--tailnet-allow-identified=false", "--tailnet-allow-identified=true"}
	servers := map[string]func(mode, serveSock string) *Client{
		"rex": func(mode, serveSock string) *Client {
			c, err := dialSocket(filepath.Join(startRex(t, mode, "--tailscaled-socket", sock, "--extra-listen", "tailnet://:0", "--extra-listen", "tailnet-serve://"+serveSock), "server.sock"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c
		},
		"gorex": func(mode, serveSock string) *Client {
			o := DefaultOptions(testDir(t))
			o.Tailscaled, o.TailnetAllowIdentified = sock, strings.HasSuffix(mode, "true")
			for _, e := range []string{"tailnet://:0", "tailnet-serve://" + serveSock} {
				l, err := ParseListen(e)
				if err != nil {
					t.Fatal(err)
				}
				o.Extra = append(o.Extra, l)
			}
			c, _ := serveWith(t, o)
			t.Cleanup(func() { c.Shutdown() })
			return c
		},
	}

	// when
	// ... in each admission, each server listens on a tailnet port and a socket Serve forwards /<server> to, and each device asks, through each, who it is, and for the API's help
	got := map[string]string{}
	for _, mode := range modes {
		serve := &ipn.ServeConfig{TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}}, Web: map[ipn.HostPort]*ipn.WebServerConfig{ipn.HostPort(host + ":80"): {Handlers: map[string]*ipn.HTTPHandler{}}}}
		for name, start := range servers {
			dir := testDir(t)
			c := start(mode, filepath.Join(dir, "serve.sock"))
			serve.Web[ipn.HostPort(host+":80")].Handlers["/"+name] = &ipn.HTTPHandler{Proxy: "unix:" + filepath.Join(dir, "serve.sock")}
			if err := lc.SetServeConfig(ctx, serve); err != nil {
				t.Fatal(err)
			}
			var status statusOut
			must(t, c, "server.status", map[string]any{}, &status)
			_, port, _ := net.SplitHostPort(status.Listeners[1].Addresses[0])
			// A kernel tailscaled's host has a port of its own on each tailnet address.
			seen := []string{regexp.MustCompile(`:\d+"`).ReplaceAllString(indent(status.Listeners[1:]), `:<port>"`)}
			for _, who := range []string{"owner", "other"} {
				for _, base := range []string{"http://" + net.JoinHostPort(hostIP, port), "http://" + host + "/" + name} {
					hc := devices[who].HTTPClient()
					var answer whoamiOut
					cl, err := sayHello(ctx, hc, base, cliInfo(), "")
					if err == nil {
						err = cl.Call("server.whoami", map[string]any{}, &answer)
						cl.Close()
					}
					res, helpErr := hc.Get(base + "/api/help")
					if helpErr != nil {
						t.Fatal(helpErr)
					}
					body, _ := io.ReadAll(res.Body)
					res.Body.Close()
					p := answer.Principal
					p.RemoteAddr, _, _ = strings.Cut(p.RemoteAddr, ":")
					seen = append(seen, fmt.Sprintf("%s via %s: %s, %v; help %d %s", who, strings.TrimPrefix(base, "http://"+host), indent(p), err != nil, res.StatusCode, body[:min(len(body), 160)]))
				}
			}
			got[mode+" "+name] = strings.NewReplacer(dir, "<dir>", port, "<port>", "/"+name, "/<server>", devices["owner"].Hostname, "<owner>", devices["other"].Hostname, "<other>").Replace(strings.Join(seen, "\n"))
		}
	}

	// then
	// ... in each admission, GoRex lists its listeners, names each device and lets each in as Rex does
	for _, mode := range modes {
		if got[mode+" gorex"] != got[mode+" rex"] {
			t.Errorf("%s: GoRex's server:\n%s\nRex's:\n%s", mode, got[mode+" gorex"], got[mode+" rex"])
		}
	}
}
