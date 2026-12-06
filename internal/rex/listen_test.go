//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSystemdSocket checks that a server systemd started, as gorex.socket
// starts it, serves on the socket systemd passed it, tells systemd it is
// ready, and leaves that socket for systemd to remove when it stops.
func TestSystemdSocket(t *testing.T) {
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
	// ... a server listening on a socket and a TCP address besides its own
	dir := testDir(t)
	o := DefaultOptions(dir)
	for _, e := range []string{"unix://" + filepath.Join(dir, "extra.sock"), "127.0.0.1:0"} {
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
	viaSocket, err := DialCLI(ctx, filepath.Join(dir, "extra.sock"))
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
		{Endpoint: Endpoint(socketIn(dir)), Addresses: []string{socketIn(dir)}, Transport: "unix", Admission: "peer_credentials", Primary: true},
		{Endpoint: "unix://" + filepath.Join(dir, "extra.sock"), Addresses: []string{filepath.Join(dir, "extra.sock")}, Transport: "unix", Admission: "peer_credentials"},
		{Endpoint: "127.0.0.1:0", Transport: "tcp", Admission: "anonymous"},
	}
	if len(st.Listeners) != 3 || indent(listed) != indent(want) {
		t.Errorf("listeners %s, want %s", indent(st.Listeners), indent(want))
	}
	if socketWho.Principal.Kind != "peer" || tcpWho.Principal.Kind != "anonymous" || tcpWho.Principal.Transport != "tcp" || tcpWho.Principal.Display != "anonymous" || tcpWho.Principal.RemoteAddr == "" {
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
			cmd.Process.Signal(syscall.SIGTERM)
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
			Command: []string{"/bin/sh", "-c", `env | grep '^REX_' | cut -d= -f1 | sort > "$0.tmp"; mv "$0.tmp" "$0"; sleep 600`, out}, Dir: testWork}}})
		var vars []byte
		for deadline := time.Now().Add(10 * time.Second); vars == nil && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			vars, _ = os.ReadFile(out)
		}
		got[name] = strings.NewReplacer(addr, "<addr>").Replace(indent(st.Listeners) + "\n" + who.Principal.Kind + " " + who.Principal.Transport + "\n" + strings.Join(strings.Fields(string(vars)), " "))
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
