//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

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
		l, err := ParseListen("extra-listen", e, true)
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
	viaTCP, err := DialURL(ctx, "http://"+st.Listeners[2].Addresses[0])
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
