//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// olderServer is olderServerAt API revision 31.
func olderServer(t *testing.T) (string, chan struct{}) {
	t.Helper()
	sock := socketIn(testDir(t))
	return sock, olderServerAt(t, sock, 31)
}

// olderServerAt listens on sock as a server of an older build that speaks
// API revision rev alone: it refuses a hello that needs a newer one, with
// that build's reason, and stops once asked to. It returns a channel
// closed once it has stopped.
func olderServerAt(t *testing.T, sock string, rev int) chan struct{} {
	t.Helper()
	ln, err := listenLocal(sock)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{controlProtocol}})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		var h hello
		if _, b, err := ws.Read(r.Context()); err != nil || json.Unmarshal(b, &h) != nil {
			return
		}
		if int(h.APIMinRevision) > rev {
			ws.Close(websocket.StatusPolicyViolation, fmt.Sprintf("no common API revision: server speaks %d to %d, client needs %d to %d; update the server", rev, rev, h.APIMinRevision, h.APIRevision))
			return
		}
		welcome, _ := json.Marshal(welcomeMsg{Type: "welcome", Protocol: controlProtocol, Client: &welcomeClient{ID: "client:old", ReconnectToken: "t"}, APIRevision: rev, APIServerRevision: rev})
		ws.Write(r.Context(), websocket.MessageText, welcome)
		for {
			_, b, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var req request
			json.Unmarshal(b, &req)
			reply, _ := json.Marshal(response{Type: "response", ID: req.ID, Payload: json.RawMessage(`{}`)})
			ws.Write(r.Context(), websocket.MessageText, reply)
			if req.Method == "server.stop" {
				ln.Close()
				close(stopped)
				return
			}
		}
	}))
	return stopped
}

// TestCLINamesAnOlderServersRevisions checks that a command reaching a
// server of an older build, which refuses its hello, says so with both
// revisions, rather than that no server runs.
func TestCLINamesAnOlderServersRevisions(t *testing.T) {
	// given
	// ... a server that speaks API revision 31 alone
	sock, _ := olderServer(t)

	// when
	// ... GoRex's CLI asks its status
	_, stderr, err := gorexCLI(t, sock, nil, "", "server", "status")

	// then
	// ... it fails naming the server's revisions and its own
	want := fmt.Sprintf("refused this rex: no common API revision: server speaks 31 to 31, client needs %d to %d", apiRevision, apiRevision)
	if err == nil || !strings.Contains(stderr, want) || strings.Contains(stderr, "not running") {
		t.Errorf("rex server status: %v, said %q; want %q", err, stderr, want)
	}
}

// TestServerStopStopsAnOlderServer checks that rex server stop stops a
// server of an older build that refuses its hello.
func TestServerStopStopsAnOlderServer(t *testing.T) {
	// given
	// ... a server that speaks API revision 31 alone
	sock, stopped := olderServer(t)

	// when
	// ... GoRex's CLI stops it
	stdout, stderr, err := gorexCLI(t, sock, nil, "", "server", "stop")

	// then
	// ... it was asked to stop, and the CLI says it stopped once its socket went
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("the server was never asked to stop")
	}
	if err != nil || stdout != "Rex server stopped.\n" {
		t.Errorf("rex server stop: %v, said %q and %q", err, stdout, stderr)
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
}

// TestServerStartReportsAnOlderServer checks that rex server start, with
// a server of an older build running, says that one runs at once instead
// of starting another that fails on its lock and waiting it out.
func TestServerStartReportsAnOlderServer(t *testing.T) {
	// given
	// ... a server that speaks API revision 31 alone
	sock, _ := olderServer(t)

	// when
	// ... GoRex's CLI starts one there
	began := time.Now()
	_, stderr, err := gorexCLI(t, sock, nil, "", "server", "start")
	took := time.Since(began)

	// then
	// ... it fails at once, naming the server that runs and how to stop it
	if err == nil || !strings.Contains(stderr, "the server at "+Endpoint(sock)+" refused this rex: no common API revision") || !strings.Contains(stderr, "rex server stop") {
		t.Errorf("rex server start: %v, said %q", err, stderr)
	}
	if took > 5*time.Second {
		t.Errorf("rex server start took %s", took)
	}
}

// TestAppTakesAnOlderServer checks that GoRex's app connects, and
// connects again, to a server as old as Rex 1.0.2's, as after an update
// that left the previous build's server running, and that one older still
// refuses it with both revisions.
func TestAppTakesAnOlderServer(t *testing.T) {
	// given
	// ... a server at Rex 1.0.2's API revision, and an older one
	sock, older := socketIn(testDir(t)), socketIn(testDir(t))
	olderServerAt(t, sock, 37)
	olderServerAt(t, older, 36)

	// when
	// ... the app connects to each, and to the first again
	c, err := DialApp(t.Context(), Endpoint(sock))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	again, err := c.Resume(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	_, err = DialApp(t.Context(), Endpoint(older))

	// then
	// ... only the older one refused it
	var refused *RevisionError
	if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "server speaks 36 to 36, client needs 37 to ") {
		t.Errorf("connecting to a server at 36: %v", err)
	}
}
