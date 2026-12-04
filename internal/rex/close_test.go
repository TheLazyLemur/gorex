//go:build darwin || linux

package rex

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// closeOf reads ws until it ends, and returns how it closed.
func closeOf(t *testing.T, ws *websocket.Conn) websocket.CloseError {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		_, _, err := ws.Read(ctx)
		if err == nil {
			continue
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) {
			t.Fatalf("the connection ended with %v, not a close", err)
		}
		return ce
	}
}

// openData opens a data connection with a ticket for block's data_ref,
// after the WELCOME.
func openData(t *testing.T, c *Client, session, block, ref string) *websocket.Conn {
	t.Helper()
	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := c.Call("data.connect", map[string]any{"session_id": session, "block_id": block, "data_ref_id": ref, "subprotocol": terminalProtocol}, &tk); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
	ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	return ws
}

// waitForeground waits until the program in a block's foreground is name.
func waitForeground(t *testing.T, c *Client, session, block, name string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var p struct {
			Foreground *struct {
				Name string `json:"name"`
			} `json:"foreground"`
		}
		if err := c.Call(TerminalCreator+".process", map[string]any{"session_id": session, "block_id": block}, &p); err != nil || time.Now().After(deadline) {
			t.Fatalf("no %s in the foreground: %v", name, err)
		}
		if p.Foreground != nil && p.Foreground.Name == name {
			return
		}
	}
}

// TestKeepaliveTimeout checks that the server closes a control connection
// whose client stops answering pings, with Rex's status and reason.
func TestKeepaliveTimeout(t *testing.T) {
	// given
	// ... a server that pings every 50 ms and waits 50 ms for each answer,
	// and a client that says hello, then reads nothing, so answers no ping
	interval, timeout := pingInterval, pingTimeout
	pingInterval, pingTimeout = 50*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { pingInterval, pingTimeout = interval, timeout })
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	ws := rawControl(t)
	send(t, ws, `{"type":"hello","api_revision":31,"client":{"kind":"cli","name":"probe"}}`)
	readMsg(t, ws)

	// when
	// ... three pings in a row go unanswered, then the client reads
	time.Sleep(time.Duration(pingMisses+2) * (pingInterval + pingTimeout))
	ce := closeOf(t, ws)

	// then
	// ... the server closed it with 1001 keepalive timeout
	if ce.Code != websocket.StatusGoingAway || ce.Reason != "keepalive timeout" {
		t.Errorf("closed with %v", ce)
	}
}

// TestDataReconnectRequired checks that a data stream whose client falls
// more than 16 MiB behind closes with 1013, so that the client starts over.
func TestDataReconnectRequired(t *testing.T) {
	// given
	// ... a block that prints 24 MiB, then sleeps, and a data connection to
	// it that reads nothing
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	session := attachedTo(t, c, `head -c 25165824 /dev/zero | tr '\0' x; exec sleep 600`)
	blocks, err := c.Blocks(session)
	if err != nil {
		t.Fatal(err)
	}
	ws := openData(t, c, session, blocks[0].ID, terminalDataRef)

	// when
	// ... the block has printed it all, its program sleeping, and the
	// client reads
	waitForeground(t, c, session, blocks[0].ID, "sleep")
	ce := closeOf(t, ws)

	// then
	// ... the stream closed with 1013 data reconnect required
	if ce.Code != websocket.StatusTryAgainLater || ce.Reason != "data reconnect required" {
		t.Errorf("closed with %v", ce)
	}
}

// TestDataProviderUnavailable checks that a data connection to a source
// the block lacks is welcomed, then closed with 1008, as Rex does.
func TestDataProviderUnavailable(t *testing.T) {
	// given
	// ... a terminal block
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	session := attachedTo(t, c, `sleep 600`)
	blocks, err := c.Blocks(session)
	if err != nil {
		t.Fatal(err)
	}

	// when
	// ... a client opens a data connection to a source it lacks
	ws := openData(t, c, session, blocks[0].ID, "bogus")
	ce := closeOf(t, ws)

	// then
	// ... it closes with 1008 data provider unavailable
	if ce.Code != websocket.StatusPolicyViolation || ce.Reason != "data provider unavailable" {
		t.Errorf("closed with %v", ce)
	}
}

// TestUndoLapses checks that a close kept to undo ends once the server
// stops keeping it: block_closed comes then, and nothing is left to undo.
func TestUndoLapses(t *testing.T) {
	// given
	// ... a server that keeps an undoable close for 50 ms, and a client attached to a session of two blocks
	saved := holdFor
	holdFor = 50 * time.Millisecond
	t.Cleanup(func() { holdFor = saved })
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var split newSplitOut
	must(t, c, "session.new_split", map[string]any{"session_id": sid, "anchor_id": blocks[0], "direction": "horizontal", "side": "after", "layout": shellBlock()}, &split)
	events := listen(c)

	// when
	// ... the client closes the new block so that it can be undone, and waits past the hold
	must(t, c, "block.close", map[string]any{"session_id": sid, "block_id": split.BlockIDs[0], "undoable": true}, nil)
	var closed struct {
		BlockID string `json:"block_id"`
	}
	events.next(t, "block_closed", &closed)

	// then
	// ... the block closed, and undo finds nothing
	if closed.BlockID != string(split.BlockIDs[0]) {
		t.Errorf("block_closed for %s, want %s", closed.BlockID, split.BlockIDs[0])
	}
	var ae *APIError
	if err := c.Call("client.undo_close", map[string]any{}, nil); !errors.As(err, &ae) || ae.Code != CodeNotFound {
		t.Errorf("client.undo_close gave %v, want not_found", err)
	}
}
