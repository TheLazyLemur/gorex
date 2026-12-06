//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

// openWindow attaches a client to a new session and opens a window of
// one shell in it, returning the session and the block.
func openWindow(t *testing.T, c *Client) (string, string) {
	t.Helper()
	var sess struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{}, &sess)
	must(t, c, "session.attach", map[string]any{"session_id": sess.ID}, nil)
	var w newWindowOut
	must(t, c, "session.new_window", map[string]any{"session_id": sess.ID, "layout": shellBlock()}, &w)
	return sess.ID, string(w.BlockIDs[0])
}

// TestOwnership checks how blocks change owner: the client that starts a
// block owns it, request waits behind an owner, take takes it, and a
// block given up passes to the next client in line.
func TestOwnership(t *testing.T) {
	// given
	// ... a block a client started, and another client attached to its session
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, block := openWindow(t, c)
	var me attachOut
	must(t, c, "session.attach", map[string]any{"session_id": sid}, &me)
	events := listen(c)
	other := dial(t)
	var them attachOut
	must(t, other, "session.attach", map[string]any{"session_id": sid}, &them)

	// when
	// ... the other requests it, then takes it, then gives it up
	var requested, taken, given ownersOut
	must(t, other, "session.own_block", map[string]any{"session_id": sid, "block_ids": []string{block, block}, "mode": "request"}, &requested)
	must(t, other, "session.own_block", map[string]any{"session_id": sid}, &taken)
	var take ownerChanged
	events.next(t, "block_owner_changed", &take)
	var v SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &v)
	must(t, other, "session.disown_block", map[string]any{"session_id": sid, "block_ids": []string{block}}, &given)
	var disown ownerChanged
	events.next(t, "block_owner_changed", &disown)

	// then
	// ... the request left the starter the owner, the take made the other one, the view showed it, and giving it up gave it back
	if len(requested.Blocks) != 1 || requested.Blocks[0].Owner != ID(me.ClientID) || len(taken.Blocks) != 1 || taken.Blocks[0].Owner != ID(them.ClientID) {
		t.Errorf("requested %+v, taken %+v", requested, taken)
	}
	if take != (ownerChanged{BlockID: block, Owner: them.ClientID, Previous: me.ClientID, Reason: "take"}) || v.Windows[0].Layers[0].Blocks[0].Owner != ID(them.ClientID) {
		t.Errorf("take sent %+v, view %+v", take, v.Windows[0].Layers[0].Blocks[0])
	}
	if given.Blocks[0].Owner != ID(me.ClientID) || disown != (ownerChanged{BlockID: block, Owner: me.ClientID, Previous: them.ClientID, Reason: "disown"}) {
		t.Errorf("given %+v, sent %+v", given, disown)
	}
}

// TestOwnerSize checks that a terminal takes its owner's size: another
// client's request waits until that client owns the block.
func TestOwnerSize(t *testing.T) {
	// given
	// ... a block a client owns, a stream of it, and another client attached
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, block := openWindow(t, c)
	var me attachOut
	must(t, c, "session.attach", map[string]any{"session_id": sid}, &me)
	other := dial(t)
	var them attachOut
	must(t, other, "session.attach", map[string]any{"session_id": sid}, &them)
	resize := func(c *Client, cols, rows int) {
		must(t, c, TerminalCreator+".resize", map[string]any{"session_id": sid, "block_id": block, "args": map[string]int{"columns": cols, "rows": rows}}, nil)
	}
	var tk dataConnectOut
	must(t, c, "data.connect", map[string]any{"session_id": sid, "block_id": block, "data_ref_id": "terminal"}, &tk)
	raw, _ := base64.RawURLEncoding.DecodeString(tk.Ticket)
	ws, _, nonce, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	sized := func(cols, rows int, owner string) []byte {
		return fmt.Appendf(nil, "\x1b_rex1;%d;{\"type\":\"resize\",\"cols\":%d,\"rows\":%d,\"cell_width_px\":8,\"cell_height_px\":16,\"owner\":%q}\x1b\\", nonce, cols, rows, owner)
	}

	// when
	// ... the other asks for one size and the owner for another, then the other takes the block
	resize(other, 50, 10)
	resize(c, 100, 30)
	var got []byte
	readUntil(t, ws, &got, sized(100, 30, me.ClientID))
	must(t, other, "session.own_block", map[string]any{"session_id": sid, "mode": "take"}, nil)

	// then
	// ... the terminal took the owner's size, then the other's once it owned it
	readUntil(t, ws, &got, sized(50, 10, them.ClientID))
}

// TestOwnerLost checks that a block whose owner's connection drops
// passes to the next client in line, and back when the owner reconnects.
func TestOwnerLost(t *testing.T) {
	// given
	// ... a block a client started over a connection that drops, and another client in line for it
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{}, &sess)
	must(t, c, "session.attach", map[string]any{"session_id": sess.ID}, nil)
	events := listen(c)
	ws := rawControl(t)
	send(t, ws, `{"type":"hello","api_revision":31}`)
	var welcome welcomeMsg
	b, _ := json.Marshal(readMsg(t, ws))
	json.Unmarshal(b, &welcome)
	window, _ := json.Marshal(map[string]any{"session_id": sess.ID, "layout": shellBlock()})
	send(t, ws, fmt.Sprintf(`{"type":"request","id":"1","method":"session.attach","payload":{"session_id":%q}}`, sess.ID))
	// Only ordered methods keep their order: the window waits for the attach.
	for m := readMsg(t, ws); string(m["type"]) != `"response"` || string(m["id"]) != `"1"`; m = readMsg(t, ws) {
	}
	send(t, ws, fmt.Sprintf(`{"type":"request","id":"2","method":"session.new_window","payload":%s}`, window))
	var created ownerChanged
	events.next(t, "block_owner_changed", &created)
	must(t, c, "session.own_block", map[string]any{"session_id": sess.ID, "mode": "request"}, nil)

	// when
	// ... the connection drops, and a new one says hello with its token
	ws.CloseNow()
	var lostConn clientEvent
	events.next(t, "client_connection_changed", &lostConn)
	var lost ownerChanged
	events.next(t, "block_owner_changed", &lost)
	again := rawControl(t)
	send(t, again, fmt.Sprintf(`{"type":"hello","api_revision":31,"reconnect_token":%q}`, welcome.Client.ReconnectToken))
	var backConn clientEvent
	events.next(t, "client_connection_changed", &backConn)
	var restored ownerChanged
	events.next(t, "block_owner_changed", &restored)

	// then
	// ... the block passed to the client in line as the owner was lost, and back to the owner as it reconnected
	owner, next := welcome.Client.ID, lost.Owner
	if created.Owner != owner || created.Reason != "create" || lost != (ownerChanged{BlockID: created.BlockID, Owner: next, Previous: owner, Reason: "lost"}) || next == "" {
		t.Errorf("created %+v, lost %+v", created, lost)
	}
	if restored != (ownerChanged{BlockID: created.BlockID, Owner: owner, Previous: next, Reason: "restore"}) {
		t.Errorf("restored %+v", restored)
	}
	if lostConn.ClientID != owner || lostConn.ConnectionState != "lost" || lostConn.ConnectionLostAt == nil || backConn.ConnectionState != "connected" {
		t.Errorf("connection lost %+v, back %+v", lostConn, backConn)
	}
}
