//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// attachedTo makes a session with a block running script, its client
// attached first, and returns the session.
func attachedTo(t *testing.T, c *Client, script string) string {
	t.Helper()
	var s struct {
		ID string `json:"session_id"`
	}
	if err := c.Call("session.create", map[string]any{}, &s); err != nil {
		t.Fatal(err)
	}
	if err := c.Call("session.attach", map[string]any{"session_id": s.ID}, nil); err != nil {
		t.Fatal(err)
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}}}}
	if err := c.Call("session.new_window", map[string]any{"session_id": s.ID, "layout": layout}, nil); err != nil {
		t.Fatal(err)
	}
	return s.ID
}

// TestEventDropped checks that an event larger than a message may be
// reaches a client as event_dropped, which says what it was.
func TestEventDropped(t *testing.T) {
	// given
	// ... a server whose events may be at most 2 KiB, and a client
	// attached to a session, collecting the event_dropped of notifications
	maxEvent = 2 << 10
	t.Cleanup(func() { maxEvent = maxMessageBytes })
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	dropped := make(chan map[string]any, 16)
	c.OnEvent(func(e Event) {
		var p map[string]any
		if e.Type == "event_dropped" && json.Unmarshal(e.Payload, &p) == nil && p["block_event_name"] == "desktop_notification" {
			dropped <- p
		}
	})

	// when
	// ... a program in the session asks for a notification of 2,000 bytes
	session := attachedTo(t, c, `printf '\033]9;%s\007' "$(printf '%02000d' 0)"; sleep 600`)

	// then
	// ... the client gets an event_dropped in its place, naming the block's event
	var got map[string]any
	select {
	case got = <-dropped:
	case <-time.After(5 * time.Second):
		t.Fatal("no event_dropped came")
	}
	blocks, _ := c.Blocks(session)
	want := map[string]any{"event_type": "block_event", "session_id": session, "block_id": blocks[0].ID,
		"creator_name": TerminalCreator, "block_event_name": "desktop_notification", "size": got["size"]}
	if diffs := differences("", want, got); len(diffs) > 0 || got["size"].(float64) <= 2<<10 {
		t.Errorf("event_dropped is %v:\n%s", got, strings.Join(diffs, "\n"))
	}
}

// TestEventBacklog checks that the server closes a connection whose
// client falls more than 8 MiB of events behind, with Rex's status and
// reason, and keeps the others.
func TestEventBacklog(t *testing.T) {
	// given
	// ... a server, a client attached to a session that reads no events
	// until told, and another client attached to it, counting notifications
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	slow, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	session := attachedTo(t, slow, `sleep 600`)
	var once sync.Once
	stuck := make(chan struct{})
	slow.OnEvent(func(Event) { <-stuck })
	t.Cleanup(func() { once.Do(func() { close(stuck) }) })
	heard := make(chan struct{}, 10000)
	c.OnEvent(func(e Event) {
		if strings.Contains(string(e.Payload), `"desktop_notification"`) {
			heard <- struct{}{}
		}
	})
	if err := c.Call("session.attach", map[string]any{"session_id": session}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... a program in the session asks for 10,000 notifications of 1,000
	// bytes, and once the other client has heard 9,000, over 9 MiB, the
	// slow one reads again
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c",
		`b=$(printf '%01000d' 0); i=0; while [ $i -lt 10000 ]; do printf '\033]9;%s\007' "$b"; i=$((i+1)); done; sleep 600`}}}}
	if err := c.Call("session.new_window", map[string]any{"session_id": session, "layout": layout}, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(20 * time.Second)
	for range 9000 {
		select {
		case <-heard:
		case <-deadline:
			t.Fatal("the other client heard too few notifications")
		}
	}
	once.Do(func() { close(stuck) })
	select {
	case <-slow.Closed():
	case <-time.After(10 * time.Second):
	}

	// then
	// ... the slow client's connection closed with 1008 and the reason
	// event backlog exceeded, and the other still works
	var ce websocket.CloseError
	slow.mu.Lock()
	closed := slow.err
	slow.mu.Unlock()
	if !errors.As(closed, &ce) || ce.Code != websocket.StatusPolicyViolation || ce.Reason != "event backlog exceeded" {
		t.Errorf("the slow client's connection ended with %v", closed)
	}
	if err := c.Call("session.list", map[string]any{}, nil); err != nil {
		t.Errorf("the other client: %v", err)
	}
}
