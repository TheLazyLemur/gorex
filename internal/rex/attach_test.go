//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// must calls a method, failing the test when it fails.
func must(t testing.TB, c *Client, method string, params map[string]any, out any) {
	t.Helper()
	if err := c.Call(method, params, out); err != nil {
		t.Fatalf("%s %v: %v", method, params, err)
	}
}

// codeOf returns the code of a call's failure, empty when it succeeds.
func codeOf(c *Client, method string, params map[string]any) string {
	var ae *APIError
	err := c.Call(method, params, nil)
	if errors.As(err, &ae) {
		return ae.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

// eventLog keeps the session events a client hears.
type eventLog struct{ ch chan SessionEvent }

func listen(c *Client) *eventLog {
	l := &eventLog{ch: make(chan SessionEvent, 1024)}
	c.OnEvent(func(e Event) {
		var se SessionEvent
		if e.Type == "session_event" && json.Unmarshal(e.Payload, &se) == nil {
			l.ch <- se
		}
	})
	return l
}

// next returns the next event of a type, skipping the others, decoding
// its payload into out; the test fails when none comes.
func (l *eventLog) next(t *testing.T, typ string, out any) SessionEvent {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case se := <-l.ch:
			if se.Event.Type == typ {
				if out != nil {
					json.Unmarshal(se.Event.Payload, out)
				}
				return se
			}
		case <-timeout:
			t.Fatalf("no %s event", typ)
		}
	}
}

// newSession creates a session with a window of a layout, returning it
// and the window's blocks.
func newSession(t testing.TB, c *Client, layout *LayoutNode) (string, []string) {
	t.Helper()
	var created struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	must(t, c, "session.create", map[string]any{"initial_windows": []map[string]any{{"layout": layout}}}, &created)
	return created.ID, created.Windows[0].BlockIDs
}

func dial(t *testing.T) *Client {
	t.Helper()
	c, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestAttachRule checks that a request naming a session the connection
// has not attached to is refused, but for the methods whose session_id
// names none to act on, and that session.attach_all lets it use any.
func TestAttachRule(t *testing.T) {
	// given
	// ... a session, and a connection attached to nothing
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, _ := newSession(t, c, shellBlock())

	// when
	// ... it names the session, one that does not exist, and the session to client.list and session.detach
	unattached := codeOf(c, "session.view", map[string]any{"session_id": sid})
	missing := codeOf(c, "session.view", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000"})
	listed := codeOf(c, "client.list", map[string]any{"session_id": sid})
	detached := codeOf(c, "session.detach", map[string]any{"session_id": "session:00000000-0000-0000-0000-000000000000"})
	must(t, c, "session.attach_all", map[string]any{"event_scope": "session"}, nil)
	all := codeOf(c, "session.view", map[string]any{"session_id": sid})
	connect := codeOf(c, "data.connect", map[string]any{"session_id": sid, "block_id": "block:00000000-0000-0000-0000-000000000000", "data_ref_id": "terminal"})
	scope := codeOf(c, "session.attach_all", map[string]any{"event_scope": "everything"})

	// then
	// ... the session is refused with conflict, the missing one with session_not_found, the others pass; attach_all opens every session but not data.connect
	got := []string{unattached, missing, listed, detached, all, connect, scope}
	want := []string{CodeConflict, CodeSessionNotFound, "", "", "", CodeConflict, CodeBadRequest}
	if !slices.Equal(got, want) {
		t.Errorf("codes %q, want %q", got, want)
	}
}

// TestSessionClients checks that attaching joins the client to the
// session and detaching takes it out, as session.list_clients and the
// events tell the session's other clients.
func TestSessionClients(t *testing.T) {
	// given
	// ... a session a watcher attached to, and another client that only called session.attach_all
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, _ := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	events := listen(c)
	other := dial(t)
	must(t, other, "session.attach_all", map[string]any{"event_scope": "session"}, nil)

	// when
	// ... the other client attaches, is listed, and detaches
	var attached attachOut
	must(t, other, "session.attach", map[string]any{"session_id": sid}, &attached)
	var connected clientEvent
	events.next(t, "client_connected", &connected)
	var during listClientsOut
	must(t, c, "session.list_clients", map[string]any{"session_id": sid}, &during)
	must(t, other, "session.detach", map[string]any{"session_id": sid}, nil)
	var disconnected clientEvent
	events.next(t, "client_disconnected", &disconnected)
	var after listClientsOut
	must(t, c, "session.list_clients", map[string]any{"session_id": sid}, &after)

	// then
	// ... the watcher heard it join and leave, and the list had both clients in the order they attached, then the watcher alone
	if connected.ClientID != attached.ClientID || connected.ConnectedAt == nil || connected.Principal.Kind != localPeer || disconnected.ClientID != attached.ClientID {
		t.Errorf("connected %+v, disconnected %+v, client %s", connected, disconnected, attached.ClientID)
	}
	if len(during.Clients) != 2 || during.Clients[1].ClientID != ID(attached.ClientID) || !during.Clients[1].ConnectedAt.Equal(*connected.ConnectedAt) || len(after.Clients) != 1 || after.Clients[0].ClientID == ID(attached.ClientID) {
		t.Errorf("clients while attached %+v, after %+v", during, after)
	}
}

// TestBootstrap checks session.bootstrap: it attaches the preferred
// session, or those named, and issues tickets for their blocks.
func TestBootstrap(t *testing.T) {
	// given
	// ... two sessions with a block each
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	newSession(t, c, shellBlock())
	sid, blocks := newSession(t, c, shellBlock())

	// when
	// ... one connection bootstraps preferring the second, asking for terminal tickets, and another names no session
	first := dial(t)
	var picked bootstrapOut
	must(t, first, "session.bootstrap", map[string]any{"event_scope": "session", "preferred_session_id": sid,
		"data_tickets": []map[string]any{{"creator_name": TerminalCreator, "data_ref_id": "terminal"}}}, &picked)
	connect := codeOf(first, "data.connect", map[string]any{"session_id": sid, "block_id": blocks[0], "data_ref_id": "terminal"})
	second := dial(t)
	var none bootstrapOut
	must(t, second, "session.bootstrap", map[string]any{"event_scope": "all", "attach_session_ids": []string{}}, &none)

	// then
	// ... the first is attached to the second session, with its view and a ticket for its block; the other attached none
	if picked.SelectedSession == nil || picked.SelectedSession.Session.SessionID != sid || picked.SelectedSession.View.SessionID != ID(sid) ||
		len(picked.AttachAll.Sessions) != 2 || picked.ServerStatus.SessionCount != 2 || connect != "" {
		t.Fatalf("bootstrap %+v, data.connect %q", picked, connect)
	}
	if len(picked.DataTickets) != 1 || picked.DataTickets[0].BlockID != blocks[0] || picked.DataTickets[0].Ticket == "" {
		t.Errorf("tickets %+v", picked.DataTickets)
	}
	if none.SelectedSession != nil || len(none.AttachedSessions) != 0 || none.ClientID == "" {
		t.Errorf("bootstrap naming no session %+v", none)
	}
}
