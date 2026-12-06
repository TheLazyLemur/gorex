//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// TestDataCompressed streams a terminal to a client that asks for
// permessage-deflate, as Rex compresses terminal data for one that does.
func TestDataCompressed(t *testing.T) {
	// given
	// ... a shell a client attached to, and a ticket for its terminal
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
	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Call("data.connect", map[string]any{"session_id": sess.ID, "block_id": block, "data_ref_id": "terminal", "subprotocol": terminalProtocol}, &tk); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)

	// when
	// ... a data connection asking for compression opens with the ticket, and a line is typed
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, "ws://gorex/api/data", &websocket.DialOptions{
		HTTPClient: c.hc, Subprotocols: []string{terminalProtocol}, CompressionMode: websocket.CompressionNoContextTakeover,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err := ws.Write(ctx, websocket.MessageBinary, append([]byte{msgHello}, raw...)); err != nil {
		t.Fatal(err)
	}
	_, welcome, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Call("block.method", map[string]any{"session_id": sess.ID, "block_id": block, "method": "write", "args": map[string]any{"data": echoHello}}, nil); err != nil {
		t.Fatal(err)
	}
	var got []byte
	readUntil(t, ws, &got, []byte("hello"))

	// then
	// ... the server took compression without context takeover, welcomed the client, and streamed what the shell printed
	if ext := resp.Header.Get("Sec-WebSocket-Extensions"); !strings.HasPrefix(ext, "permessage-deflate") {
		t.Errorf("Sec-WebSocket-Extensions %q, want permessage-deflate", ext)
	}
	if len(welcome) != welcomeSize || welcome[0] != msgWelcome {
		t.Errorf("welcome % x", welcome)
	}
}
