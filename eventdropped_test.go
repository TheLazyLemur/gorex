package main

import (
	"encoding/json"
	"strings"
	"testing"

	"gorex/internal/rex"
)

// dropped is the event_dropped the server sends in place of an event of
// type eventType too large to send, for the block of the session.
func dropped(t testing.TB, eventType, session, block string) rex.Event {
	t.Helper()
	p, err := json.Marshal(map[string]any{"event_type": eventType, "session_id": session, "block_id": block, "size": 2 << 20})
	if err != nil {
		t.Fatal(err)
	}
	return rex.Event{Type: "event_dropped", Payload: p}
}

// TestEventDroppedViewRefetched checks that an event_dropped for a
// session's view makes the app read the view again, for its window and
// for the sidebar, which the dropped event would have done.
func TestEventDroppedViewRefetched(t *testing.T) {
	// given
	// ... the app, deaf to the server's events as a dropped one leaves it,
	// and another client that names the session's tab
	a, tt := newTestApp(t)
	a.client.OnEvent(func(rex.Event) {})
	other := dial(t)
	defer other.Close()
	if err := other.Call("session.attach", map[string]any{"session_id": a.session}, nil); err != nil {
		t.Fatal(err)
	}
	if err := other.Call("session.set_window_label", map[string]any{"session_id": a.session, "window_id": a.tabs[0].WID, "label": "renamed"}, nil); err != nil {
		t.Fatal(err)
	}

	// when
	// ... the server says it dropped the session's view change
	a.shared.onEvent(a.hostConn, dropped(t, "session_view_changed", a.session, ""))

	// then
	// ... the window's tab and the sidebar's view of the session have the name
	waitFor(t, tt, "the tab's name", func() bool {
		a.world.mu.Lock()
		defer a.world.mu.Unlock()
		return a.tabs[0].Name == "renamed" && a.world.views[a.session].Windows[0].Label == "renamed"
	})
}

// TestEventDroppedBlockRefetched checks that an event_dropped for a
// block's title_changed makes the app read the block's title again, for
// its pane and for the sidebar.
func TestEventDroppedBlockRefetched(t *testing.T) {
	// given
	// ... the app with its shell ready, deaf to the server's events, whose
	// shell sets its title
	a, tt := newTestApp(t)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	a.client.OnEvent(func(rex.Event) {})
	p.term.Send([]byte(standinLine(hexStep("\033]2;dropped title\a")) + "\r"))
	waitFor(t, tt, "the server's title", func() bool {
		var title struct {
			Title string `json:"title"`
		}
		a.client.Call(rex.TerminalCreator+".title", map[string]any{"session_id": a.session, "block_id": p.Block}, &title)
		return title.Title == "dropped title"
	})

	// when
	// ... the server says it dropped the block's title_changed
	a.shared.onEvent(a.hostConn, dropped(t, "block_event", a.session, p.Block))

	// then
	// ... the pane and the sidebar have the title
	waitFor(t, tt, "the title", func() bool {
		a.world.mu.Lock()
		defer a.world.mu.Unlock()
		return p.title == "dropped title" && a.world.titles[p.Block] == "dropped title"
	})
}
