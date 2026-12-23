//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// echoHello is a line that prints hello, without its echo showing it.
var echoHello = func() string {
	if runtime.GOOS == "windows" {
		return "echo he^llo\r"
	}
	return "echo he''llo\n"
}()

// rawControl opens a control connection without the client, for the
// tests that look at its messages.
func rawControl(t *testing.T) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), "ws://gorex/api/control", &websocket.DialOptions{HTTPClient: httpClient, Subprotocols: []string{controlProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(2 * maxMessageBytes)
	t.Cleanup(func() { ws.CloseNow() })
	return ws
}

func send(t *testing.T, ws *websocket.Conn, msg string) {
	t.Helper()
	if err := ws.Write(context.Background(), websocket.MessageText, []byte(msg)); err != nil {
		t.Fatal(err)
	}
}

// readMsg reads the next message of a control connection.
func readMsg(t *testing.T, ws *websocket.Conn) map[string]json.RawMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	return m
}

// TestHandshake checks the welcome, and that the server closes a
// connection whose first message breaks the protocol with Rex's status.
func TestHandshake(t *testing.T) {
	// given
	// ... a server, a client of it, and the welcome, version and status a client gets
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	raw := rawControl(t)
	send(t, raw, `{"type":"hello","api_revision":31}`)
	welcome := readMsg(t, raw)
	older := rawControl(t)
	send(t, older, `{"type":"hello","api_revision":30}`)
	olderWelcome := readMsg(t, older)
	var version, status map[string]any
	if err := c.Call("server.version", map[string]any{}, &version); err != nil {
		t.Fatal(err)
	}
	if err := c.Call("server.status", map[string]any{}, &status); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, first string
		status      websocket.StatusCode
		reason      string
	}{
		{"a newer revision only", `{"type":"hello","api_revision":51,"api_min_revision":49}`, websocket.StatusPolicyViolation, "no common API revision: server speaks 0 to 48, client needs 49 to 51; update the server"},
		{"no hello", `{"type":"request","id":"1","method":"session.list"}`, websocket.StatusProtocolError, "protocol error"},
		{"text that is not UTF-8", "{\"type\":\"hello\",\"api_revision\":31,\"x\":\"\xff\"}", websocket.StatusInvalidFramePayloadData, "protocol error"},
		{"too large a message", `{"type":"hello","pad":"` + strings.Repeat("x", maxMessageBytes) + `"}`, websocket.StatusMessageTooBig, "read limited at"},
	}

	// when
	// ... each first message is sent on a connection of its own
	var got []string
	for _, tc := range cases {
		ws := rawControl(t)
		ws.Write(context.Background(), websocket.MessageText, []byte(tc.first))
		_, _, err := ws.Read(context.Background())
		var ce websocket.CloseError
		errors.As(err, &ce)
		got = append(got, fmt.Sprintf("%s: %d %q", tc.name, ce.Code, ce.Reason))
	}

	// then
	// ... the client was welcomed with its ID, and each connection closed with the status and reason Rex gives
	if !strings.HasPrefix(c.ID, "client:") {
		t.Errorf("client ID %q", c.ID)
	}
	// ... a client of an older revision at its own, the server naming its newest
	if string(olderWelcome["api_revision"]) != "30" || string(olderWelcome["api_server_revision"]) != fmt.Sprint(apiRevision) {
		t.Errorf("an older client's welcome has api_revision %s and api_server_revision %s", olderWelcome["api_revision"], olderWelcome["api_server_revision"])
	}
	// ... with no api_min_revision, which Rex leaves out
	if welcome["api_min_revision"] != nil || version["api_min_revision"] != nil || status["api_min_revision"] != nil {
		t.Errorf("api_min_revision in the welcome %s, version %v or status %v", welcome["api_min_revision"], version, status)
	}
	for i, tc := range cases {
		if want := fmt.Sprintf("%s: %d", tc.name, tc.status); !strings.HasPrefix(got[i], want) || !strings.Contains(got[i], tc.reason) {
			t.Errorf("%s, want %s %q", got[i], want, tc.reason)
		}
	}
}

// TestRequestWithNoMethod checks that the server closes a connection
// whose request names no method, as Rex does, where it answered
// method_not_found.
func TestRequestWithNoMethod(t *testing.T) {
	// given
	// ... a server and a connection it welcomed
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	ws := rawControl(t)
	send(t, ws, `{"type":"hello","api_revision":31}`)
	readMsg(t, ws)

	// when
	// ... a request with an empty method is sent
	send(t, ws, `{"type":"request","id":"1","method":"","payload":{}}`)
	_, _, err := ws.Read(context.Background())

	// then
	// ... the connection closed with Rex's status and reason
	if ce := (websocket.CloseError{}); !errors.As(err, &ce) || ce.Code != websocket.StatusProtocolError || ce.Reason != "protocol error" {
		t.Errorf("the connection ended with %v", err)
	}
}

// TestSeq checks that events are numbered from 1 without gaps, that a
// response's seq is the last event queued before its request ran, and
// that a message of a type the server does not know is skipped. An event
// queued while a request runs, such as a new block's process_changed,
// may arrive before its response with a higher seq, as Rex documents.
// Each request waits for the one before it, which Rex may run alongside.
func TestSeq(t *testing.T) {
	// given
	// ... a connection attached to a session
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	ws := rawControl(t)
	send(t, ws, `{"type":"hello","api_revision":31}`)
	readMsg(t, ws)
	var events []uint64
	seqOf, eventsBefore := map[string]uint64{}, map[string]int{}
	// request sends a request and reads until its response.
	request := func(id, method string, payload any) {
		p, _ := json.Marshal(payload)
		send(t, ws, fmt.Sprintf(`{"type":"request","id":%q,"method":%q,"payload":%s}`, id, method, p))
		for {
			m := readMsg(t, ws)
			var typ, got string
			var seq uint64
			json.Unmarshal(m["type"], &typ)
			json.Unmarshal(m["id"], &got)
			json.Unmarshal(m["seq"], &seq)
			if typ == "event" {
				events = append(events, seq)
				continue
			}
			seqOf[got], eventsBefore[got] = seq, len(events)
			if got == id {
				return
			}
		}
	}
	request("a", "session.attach", map[string]any{"session_id": sess.ID})

	// when
	// ... a window opens, a message of an unknown type is sent, and the view is asked for
	request("b", "session.new_window", map[string]any{"session_id": sess.ID, "layout": shellBlock()})
	send(t, ws, `{"type":"mystery","id":"c"}`)
	request("d", "session.view", map[string]any{"session_id": sess.ID})

	// then
	// ... the events count from 1 without a gap, the window's response follows only the attach's client_connected, and the view's counts every event queued before the window's response and none it was not sent after
	want := make([]uint64, len(events))
	for i := range want {
		want[i] = uint64(i + 1)
	}
	if len(events) < 4 || !slices.Equal(events, want) {
		t.Errorf("event seqs %v", events)
	}
	if seqOf["a"] != 0 || seqOf["b"] != 1 || seqOf["d"] < uint64(eventsBefore["b"]) || seqOf["d"] > uint64(len(events)) {
		t.Errorf("response seqs %v, %d events, %d before the window's response", seqOf, len(events), eventsBefore["b"])
	}
}

// readUntil reads a data connection until what it streamed holds want.
func readUntil(t *testing.T, ws *websocket.Conn, got *[]byte, want []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for !bytes.Contains(*got, want) {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for %q in %q: %v", want, *got, err)
		}
		*got = append(*got, b...)
	}
}

// TestData streams a terminal: a ticket opens a data connection, which
// starts with libghostty's snapshot of the screen and the size, carries what typing makes the
// shell print, and resumes from the exact byte counted after it drops.
func TestData(t *testing.T) {
	// given
	// ... a shell in a window of a session the client attached to, and a ticket for it
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	if err := c.Call("session.create", map[string]any{"initial_windows": []map[string]any{{"layout": shellBlock()}}}, &sess); err != nil {
		t.Fatal(err)
	}
	block := sess.Windows[0].BlockIDs[0]
	if err := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil); err != nil {
		t.Fatal(err)
	}
	ticket := func() []byte {
		var tk struct {
			Ticket      string `json:"ticket"`
			ExpiresInMS int    `json:"expires_in_ms"`
		}
		if err := c.Call("data.connect", map[string]any{"session_id": sess.ID, "block_id": block, "data_ref_id": "terminal", "subprotocol": terminalProtocol}, &tk); err != nil || tk.ExpiresInMS != 60000 {
			t.Fatalf("data.connect %+v %v", tk, err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
		return append([]byte{msgHello}, raw...)
	}
	hello := ticket()
	if err := c.Call(TerminalCreator+".resize", map[string]any{"session_id": sess.ID, "block_id": block, "args": map[string]int{"columns": 100, "rows": 30}}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the ticket opens a data connection, and a line is typed through block.method
	ws, token, nonce, err := c.dialData(hello)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	readUntil(t, ws, &got, fmt.Appendf(nil, "\x1b_rex1;%d;{\"type\":\"resize\",\"cols\":100,\"rows\":30,\"cell_width_px\":8,\"cell_height_px\":16,\"owner\":null}\x1b\\", nonce))
	var wrote struct {
		BytesWritten int `json:"bytes_written"`
	}
	err = c.Call("block.method", map[string]any{"session_id": sess.ID, "block_id": block, "method": "write", "args": map[string]any{"data": echoHello, "extra": 1}}, &wrote)
	readUntil(t, ws, &got, []byte("hello"))
	_, _, reused, reusedErr := c.dialData(hello)

	// then
	// ... the stream started with libghostty's snapshot, the write queued every byte, the output came, and the used ticket is refused with reason 0x01
	var rej *rejectError
	if !bytes.HasPrefix(got, []byte("GHOSTSNP\x01\x00")) {
		t.Errorf("the stream starts %q, not with a GHOSTSNP snapshot", got[:min(len(got), 10)])
	}
	if err != nil || wrote.BytesWritten != len(echoHello) || reused != 0 || !errors.As(reusedErr, &rej) || rej.reason != rejectUnknown {
		t.Errorf("write %+v %v; second HELLO %v", wrote, err, reusedErr)
	}

	// when
	// ... the connection drops, and a RESUME counts five bytes fewer than were received
	ws.CloseNow()
	count := uint64(len(got)) - 5
	resumed, newToken, sameNonce, err := c.dialData(binary.LittleEndian.AppendUint64(append([]byte{msgResume}, token...), count))
	if err != nil {
		t.Fatal(err)
	}
	var again []byte
	readUntil(t, resumed, &again, got[count:])

	// then
	// ... the stream goes on from the byte counted, with the same nonce
	if sameNonce != nonce || !bytes.HasPrefix(again, got[count:]) {
		t.Errorf("resumed with nonce %d (was %d), stream %q, want it to start %q", sameNonce, nonce, again, got[count:])
	}

	// when
	// ... the stream is resumed with the old token, then with the new one and a count past what the server sent
	resumed.CloseNow()
	_, _, _, oldErr := c.dialData(binary.LittleEndian.AppendUint64(append([]byte{msgResume}, token...), count))
	_, _, _, pastErr := c.dialData(binary.LittleEndian.AppendUint64(append([]byte{msgResume}, newToken...), 1<<40))

	// then
	// ... the replaced token is refused as unknown, and the count past the end as malformed
	var old, past *rejectError
	if !errors.As(oldErr, &old) || old.reason != rejectUnknown || !errors.As(pastErr, &past) || past.reason != rejectMalformed {
		t.Errorf("resume with the old token: %v; past the end: %v", oldErr, pastErr)
	}
}

// TestStop checks server.stop: with if_idle, a server in use refuses and
// says why; without, it stops.
func TestStop(t *testing.T) {
	// given
	// ... a server with a session
	c, done := serve(t, testDir(t))
	if err := c.Call("session.create", map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... it is asked to stop if idle, then to stop
	idleErr := c.Call("server.stop", map[string]any{"if_idle": true}, nil)
	stopErr := c.Shutdown()
	var served error
	select {
	case served = <-done:
	case <-time.After(5 * time.Second):
		served = errors.New("the server still runs")
	}
	_, dialErr := Dial()

	// then
	// ... it refused with conflict, naming the session, then stopped and took its socket away
	var ae *APIError
	if !errors.As(idleErr, &ae) || ae.Code != CodeConflict || !strings.Contains(ae.Msg, "1 session") {
		t.Errorf("stop if idle: %v", idleErr)
	}
	if stopErr != nil || served != nil || dialErr == nil {
		t.Errorf("stop %v, served %v, dial after %v", stopErr, served, dialErr)
	}
}

// TestReconnect checks that a client whose connection dropped is kept,
// and continued by a hello with its reconnect token.
func TestReconnect(t *testing.T) {
	// given
	// ... a client attached to a session, whose connection drops without a close
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &sess); err != nil {
		t.Fatal(err)
	}
	ws := rawControl(t)
	send(t, ws, `{"type":"hello","api_revision":31,"client":{"kind":"cli","name":"probe"}}`)
	var first welcomeMsg
	b, _ := json.Marshal(readMsg(t, ws))
	json.Unmarshal(b, &first)
	send(t, ws, fmt.Sprintf(`{"type":"request","id":"1","method":"session.attach","payload":{"session_id":%q}}`, sess.ID))
	readMsg(t, ws)
	ws.CloseNow()
	type listed struct {
		Clients []struct {
			ID    string     `json:"client_id"`
			State string     `json:"connection_state"`
			Info  clientInfo `json:"info"`
		} `json:"clients"`
	}
	var lost listed
	isLost := func() bool {
		c.Call("client.list", map[string]any{"kinds": []string{"cli"}, "session_id": sess.ID}, &lost)
		return len(lost.Clients) == 1 && lost.Clients[0].State == "lost"
	}
	for deadline := time.Now().Add(5 * time.Second); !isLost() && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}

	// when
	// ... a new connection says hello with the token
	again := rawControl(t)
	send(t, again, fmt.Sprintf(`{"type":"hello","api_revision":31,"reconnect_token":%q}`, first.Client.ReconnectToken))
	var second welcomeMsg
	b, _ = json.Marshal(readMsg(t, again))
	json.Unmarshal(b, &second)
	var back listed
	c.Call("client.list", map[string]any{"kinds": []string{"cli"}}, &back)

	// then
	// ... the client was kept while lost, and continues with its ID, its kind and a new token
	if len(lost.Clients) != 1 || lost.Clients[0].ID != first.Client.ID || lost.Clients[0].State != "lost" || lost.Clients[0].Info.Name != "probe" {
		t.Errorf("while lost %+v", lost)
	}
	if !second.Client.Resumed || second.Client.ID != first.Client.ID || second.Client.ReconnectToken == first.Client.ReconnectToken {
		t.Errorf("welcome %+v after %+v", second.Client, first.Client)
	}
	if len(back.Clients) != 1 || back.Clients[0].ID != first.Client.ID || back.Clients[0].State != "connected" {
		t.Errorf("after reconnecting %+v", back)
	}
}

// TestDroppedConnectionsClose has a client end its half of a control and a
// data connection without a close frame, as one that dies does. The server
// closes its own at once, not when the garbage collector finds it: until then
// it is a file less, and on Windows the server's pipe cannot be opened anew.
func TestDroppedConnectionsClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a named pipe has no half to end")
	}
	// given
	// ... a terminal's stream, and a control connection that was welcomed
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	t.Cleanup(func() { c.Shutdown() })
	var last net.Conn
	hc := clientThrough(func(ctx context.Context) (net.Conn, error) {
		nc, err := dialPath(ctx, socketIn(dir))
		last = nc
		return nc, err
	})
	own, err := sayHello(t.Context(), hc, socketBase, cliInfo(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	session, blocks := newSession(t, own, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: catCmd, Dir: testWork}}})
	if err := own.Call("session.attach", map[string]any{"session_id": session}, nil); err != nil {
		t.Fatal(err)
	}
	openData(t, own, session, blocks[0], "terminal")
	data := last
	ws, _, err := websocket.Dial(t.Context(), "ws://gorex/api/control", &websocket.DialOptions{HTTPClient: hc, Subprotocols: []string{controlProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	send(t, ws, `{"type":"hello"}`)
	readMsg(t, ws)

	// when
	// ... the client's half of each ends
	for name, nc := range map[string]net.Conn{"control": last, "data": data} {
		nc.(*net.UnixConn).CloseWrite()

		// then
		// ... the server's does too
		nc.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.Copy(io.Discard, nc); err != nil {
			t.Errorf("the %s connection is still open: %v", name, err)
		}
	}
}
