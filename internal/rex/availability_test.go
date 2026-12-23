//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// heard is the session events a connection's calls skipped, a line each
// of type and payload, block IDs and the like as X.
func heard(c *revConn) string {
	var out []string
	for _, e := range c.sessionEvents() {
		out = append(out, e.Type+" "+anyID.ReplaceAllString(string(e.Payload), "$1:X"))
	}
	return strings.Join(out, "\n")
}

// TestBlockAvailability checks a block's availability as Rex's API
// revision 42 has it: in the view, in block_availability_changed with a
// new view revision, and in block_unavailable for a call to the block,
// all hidden from a connection at an older revision, which gets conflict.
func TestBlockAvailability(t *testing.T) {
	// given
	// ... a GoRex server, a session with a shell, and connections at
	// revisions 47 and 41 attached to it
	testHome(t)
	dir := testDir(t)
	started := make(chan *Server, 1)
	serving = func(s *Server) {
		if s.dir == dir {
			started <- s
		}
	}
	t.Cleanup(func() { serving = nil })
	c, _ := serveAt(t, dir)
	c.Close()
	defer func() {
		if sc, err := dialSocket(socketIn(dir)); err == nil {
			sc.Shutdown()
		}
	}()
	srv := <-started
	now, _ := dialRevision(t, socketIn(dir), `{"type":"hello","api_revision":47}`)
	old, _ := dialRevision(t, socketIn(dir), `{"type":"hello","api_revision":41}`)
	res, _ := now.call(t, "session.create", `{"initial_windows":[{"layout":`+sh+`}]}`)
	var created struct {
		SessionID      string `json:"session_id"`
		InitialWindows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	json.Unmarshal(res, &created)
	sid, block := created.SessionID, created.InitialWindows[0].BlockIDs[0]
	in := `{"session_id":"` + sid + `","block_id":"` + block + `","args":{}}`
	now.call(t, "session.attach", `{"session_id":"`+sid+`"}`)
	old.call(t, "session.attach", `{"session_id":"`+sid+`"}`)
	now.call(t, "session.list", `{}`) // hears old's attaching
	now.events, old.events = nil, nil

	// when
	// ... the block's plugin crashes, and each connection calls it and
	// reads the view
	srv.mu.Lock()
	rs, _ := srv.rsession(sid)
	srv.setAvailability(rs, srv.blocks[block], &Availability{State: "unavailable", Reason: "plugin_crashed", Message: "the plugin crashed"})
	srv.mu.Unlock()
	_, nowErr := now.call(t, tm("modes"), in)
	_, oldErr := old.call(t, tm("modes"), in)
	nowView, _ := now.call(t, "session.view", `{"session_id":"`+sid+`"}`)
	oldView, _ := old.call(t, "session.view", `{"session_id":"`+sid+`"}`)
	nowHeard, oldHeard := heard(now), heard(old)

	// then
	// ... the newer connection hears why and the call fails with
	// block_unavailable; the older one hears only the view change, and
	// the call fails with conflict
	if got, want := fmt.Sprint(nowErr.Code, ": ", nowErr.Message, " ", nowErr.Status), "block_unavailable: block "+block+" is unavailable: the plugin crashed 409"; got != want {
		t.Errorf("revision 47's call: %s, want %s", got, want)
	}
	if got, want := fmt.Sprint(oldErr.Code, " ", oldErr.Status), "conflict 409"; got != want {
		t.Errorf("revision 41's call: %s, want %s", got, want)
	}
	var view struct {
		Windows []struct {
			Layers []struct {
				Blocks []struct {
					Availability *Availability `json:"availability"`
				} `json:"blocks"`
			} `json:"layers"`
		} `json:"windows"`
	}
	json.Unmarshal(nowView, &view)
	if got, want := fmt.Sprintf("%+v", view.Windows[0].Layers[0].Blocks[0].Availability), fmt.Sprintf("%+v", &Availability{State: "unavailable", Reason: "plugin_crashed", Message: "the plugin crashed"}); got != want {
		t.Errorf("revision 47's view has availability %s, want %s: %s", got, want, nowView)
	}
	if strings.Contains(string(oldView), "availability") {
		t.Errorf("revision 41's view shows availability: %s", oldView)
	}
	if got, want := nowHeard, `block_availability_changed {"block_id":"block:X","availability":{"state":"unavailable","reason":"plugin_crashed","message":"the plugin crashed"}}
session_view_changed {"revision":2}`; got != want {
		t.Errorf("revision 47 heard:\n%s\nwant:\n%s", got, want)
	}
	if got, want := oldHeard, `session_view_changed {"revision":2}`; got != want {
		t.Errorf("revision 41 heard:\n%s\nwant:\n%s", got, want)
	}

	// when
	// ... the plugin is back
	srv.mu.Lock()
	srv.setAvailability(rs, srv.blocks[block], nil)
	srv.mu.Unlock()
	_, nowErr = now.call(t, tm("modes"), in)

	// then
	// ... the block's availability goes, and calls work again
	if nowErr != nil {
		t.Errorf("revision 47's call once available: %s", nowErr.Message)
	}
	if got, want := heard(now), `block_availability_changed {"block_id":"block:X"}
session_view_changed {"revision":3}`; got != want {
		t.Errorf("revision 47 heard:\n%s\nwant:\n%s", got, want)
	}
}
