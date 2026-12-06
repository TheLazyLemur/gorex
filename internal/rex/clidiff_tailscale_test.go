//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tailscaleCases are rex server tailscale's commands while built-in
// Tailscale is off, and the command lines they refuse (story 83).
func tailscaleCases() []cliCase {
	return []cliCase{
		{args: []string{"server", "tailscale", "login"}},
		{args: []string{"server", "tailscale", "login", "--json"}},
		{args: []string{"server", "tailscale", "rename", "studio"}},
		{args: []string{"server", "tailscale", "rename"}},
		{args: []string{"server", "tailscale", "pair"}},
		{args: []string{"server", "tailscale", "pair", "--json"}},
		{args: []string{"server", "tailscale", "off"}},
		{args: []string{"server", "tailscale", "off", "--json"}},
		{args: []string{"server", "tailscale", "logout"}},
		{args: []string{"server", "tailscale", "logout", "--json"}},
		{args: []string{"server", "tailscale", "on", "--advertise-tag", "tag:rex"}},
		{args: []string{"server", "tailscale", "on", "x"}},
		{args: []string{"server", "tailscale", "on", "--auth-key-file", "<dir>/none"}},
		{args: []string{"server", "status"}, shape: true},
	}
}

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"tailscale", tailscaleCases})
}

// TestTailscaleCLILikeRex checks rex server tailscale's commands while
// built-in Tailscale starts, through Rex's CLI and GoRex's, against a
// throwaway Rex and a GoRex server each signing in with the tests'
// Headscale.
func TestTailscaleCLILikeRex(t *testing.T) {
	// given
	// ... a key of Headscale's, and for each CLI a throwaway Rex, then a GoRex server, with Headscale their control server
	testHome(t)
	_, key := headscaleKey(t, "gorex-test")
	gorexCLIBin(t)
	cases := func() []cliCase {
		return []cliCase{
			{args: []string{"server", "tailscale", "on", "--auth-key-file", "<dir>/authkey", "--hostname", nodeName("gxl"), "--control-url", headscaleURL, "--outbound"}, files: map[string]string{"authkey": key + "\n"}},
			{args: []string{"server", "tailscale", "rename", "bad_name"}},
			{args: []string{"server", "tailscale", "pair"}},
			{args: []string{"server", "tailscale", "off", "--json"}},
		}
	}
	rexServer := func(t *testing.T) (string, *Client) {
		sock := filepath.Join(startRex(t, "--tailscale-control-url", headscaleURL), "server.sock")
		c, err := dialSocket(sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return sock, c
	}
	gorexServer := func(t *testing.T) (string, *Client) {
		dir := testDir(t)
		o := DefaultOptions(dir)
		o.Tailscale.ControlURL = headscaleURL
		c, _ := serveWith(t, o)
		t.Cleanup(func() { c.Shutdown() })
		return socketIn(dir), c
	}

	// when
	// ... each CLI runs the command lines against each server
	// then
	// ... each ends the same
	differCLI(t, rexServer, cases)
	differCLI(t, gorexServer, cases)
}

// TestTailnetCLILikeRex checks the rex command line's -S to a server on
// the tailnet, through Rex's CLI and GoRex's: each reaches it through GET
// /api/tailnet/dial of this machine's server, a GoRex server whose
// built-in Tailscale, outbound on, is the only way there.
func TestTailnetCLILikeRex(t *testing.T) {
	// given
	// ... a server that a device of the tests' tailnet passes on at its port 7297, and for each CLI a GoRex server signed in to the tailnet with a certificate of the test's own, outbound on, listing it as a host
	testHome(t)
	selfSigned(t)
	_, key := headscaleKey(t, "gorex-test")
	gorexCLIBin(t)
	remoteDir := testDir(t)
	remote, _ := serveWith(t, DefaultOptions(remoteDir))
	defer remote.Shutdown()
	device := newDevice(t, "gorex-test")
	ln, err := device.Listen("tcp", ":7297")
	if err != nil {
		t.Fatal(err)
	}
	go passOn(ln, socketIn(remoteDir))
	up, err := device.Up(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSuffix(up.Self.DNSName, ".") + ":7297"
	testAddrs.Store(addr, true)
	server := func(t *testing.T) (string, *Client) {
		dir := testDir(t)
		o := DefaultOptions(dir)
		o.Tailscale.ControlURL = headscaleURL
		c, _ := serveWith(t, o)
		t.Cleanup(func() { c.Shutdown() })
		events := watchTailscale(t, c)
		must(t, c, "server.tailscale.enable", map[string]any{"allow_tailnet_members": false, "auth_key": key, "hostname": nodeName("gxo"), "outbound": true}, nil)
		events.until(t, func(st tailscaleStatus) bool { return st.HTTPS.State == "available" })
		must(t, c, "hosts.put", map[string]any{"host": map[string]any{"label": "tailbox", "endpoints": []string{"http://" + addr}}}, nil)
		// A CLI falls back to this machine's own network when the route
		// refuses, which must never carry a test's tailnet name.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		host, port, _ := net.SplitHostPort(addr)
		conn, err := DialTailnet(ctx, socketIn(dir), host, port)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		return socketIn(dir), c
	}
	cases := func() []cliCase {
		return []cliCase{{args: []string{"-S", "http://" + addr, "session", "new", "--json"}, shape: true}}
	}

	// when
	// ... each CLI makes a session, -S naming the server by its tailnet name
	differCLI(t, server, cases)

	// then
	// ... each ended the same, and each made its session on the server on the tailnet
	var st statusOut
	must(t, remote, "server.status", map[string]any{}, &st)
	if st.SessionCount != 2 {
		t.Errorf("the server on the tailnet has %d sessions, want one from each CLI", st.SessionCount)
	}
}

// passOn passes each connection ln takes on to the server at sock.
func passOn(ln net.Listener, sock string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			s, err := net.Dial("unix", sock)
			if err != nil {
				return
			}
			defer s.Close()
			go io.Copy(s, c)
			io.Copy(c, s)
		}()
	}
}
