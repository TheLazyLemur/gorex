package main

import (
	"encoding/json"
	"net"
	"net/http"
	"runtime"
	"testing"

	"github.com/coder/websocket"

	"gorex/internal/rex"
)

// TestOwnConnectionsTakeAnOlderServer checks that the connections the app
// makes to this machine's server beside its own, for the hosts and for
// built-in Tailscale, take a server as old as the app's own does.
func TestOwnConnectionsTakeAnOlderServer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the older server's stand-in listens on a socket, where Windows has a pipe")
	}
	// given
	// ... a server that speaks the app's oldest revision alone, answering each call with nothing
	serverDir(t)
	ln, err := net.Listen("unix", rex.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"rex.control.v1"}})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		var m struct {
			ID  string `json:"id"`
			Min int    `json:"api_min_revision"`
		}
		_, b, err := ws.Read(r.Context())
		if err != nil || json.Unmarshal(b, &m) != nil || m.Min > rex.AppOldestRevision {
			ws.Close(websocket.StatusPolicyViolation, "no common API revision")
			return
		}
		reply := `{"type":"welcome","protocol":"rex.control.v1","client":{"id":"client:old","reconnect_token":"t"}}`
		for err == nil {
			ws.Write(r.Context(), websocket.MessageText, []byte(reply))
			_, b, err = ws.Read(r.Context())
			json.Unmarshal(b, &m)
			reply = `{"type":"response","id":"` + m.ID + `","payload":{}}`
		}
	}))
	s := &shared{}

	// when
	// ... the app reads the hosts, and follows built-in Tailscale
	_, hostsErr := listHosts()
	c, tailnetErr := s.followTailnet()

	// then
	// ... neither was refused
	if hostsErr != nil || tailnetErr != nil {
		t.Errorf("listing the hosts: %v; following Tailscale: %v", hostsErr, tailnetErr)
	}
	if c != nil {
		c.Close()
	}
}
