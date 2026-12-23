//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"slices"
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

// creatorOut is what TestCreatorAvailability reads of a listed creator.
type creatorOut struct {
	Name         string        `json:"name"`
	Plugin       string        `json:"plugin"`
	Availability *Availability `json:"availability"`
}

// TestCreatorAvailability checks a plugin's creators as Rex's API
// revision 43 has them: listed with plugin, availability and the list's
// generation, a burst of changes told as one block_creators_changed to
// every connected client, and a block from an unavailable creator
// refused with block_unavailable; an older connection sees none of it.
func TestCreatorAvailability(t *testing.T) {
	// given
	// ... a GoRex server and connections at revisions 43 and 42 attached
	// to no session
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
	now, _ := dialRevision(t, socketIn(dir), `{"type":"hello","api_revision":43}`)
	old, _ := dialRevision(t, socketIn(dir), `{"type":"hello","api_revision":42}`)
	res, _ := now.call(t, "session.create", `{}`)
	var created struct {
		SessionID string `json:"session_id"`
	}
	json.Unmarshal(res, &created)
	newBlock := `{"session_id":"` + created.SessionID + `","flavor":"com.example.notes.page"}`
	now.call(t, "session.attach", `{"session_id":"`+created.SessionID+`"}`)
	old.call(t, "session.attach", `{"session_id":"`+created.SessionID+`"}`)

	// when
	// ... a plugin brings a creator and crashes at once, and each
	// connection lists the creators and makes a block from it
	srv.setPluginCreators("notes", []*blockCreator{{name: "com.example.notes", title: "Notes", plugin: "notes",
		flavors: []flavor{{Name: "page", Flavor: "com.example.notes.page", Title: "Page"}}}})
	srv.setCreatorAvailability("com.example.notes", &Availability{State: "unavailable", Reason: "plugin_crashed", Message: "the plugin crashed"})
	var e Event
	for e.Type != "block_creators_changed" {
		json.Unmarshal(mustRead(t, now.ws), &struct{ Payload *Event }{&e})
	}
	nowList, _ := now.call(t, "block_creator.list", `{}`)
	oldList, _ := old.call(t, "block_creator.list", `{}`)
	_, nowErr := now.call(t, "session.new_block", newBlock)
	_, oldErr := old.call(t, "session.new_block", newBlock)
	_, splitErr := now.call(t, "session.new_window", `{"session_id":"`+created.SessionID+`","layout":{"block":{"flavor":"com.example.notes.page"}}}`)

	// then
	// ... the newer connection heard both changes as one, and lists the
	// creator with its plugin and why; the older one heard nothing and
	// lists it bare; both are refused the block
	if got := string(e.Payload); got != `{"generation":2}` {
		t.Errorf("block_creators_changed %s, want generation 2", got)
	}
	var list struct {
		Generation int          `json:"generation"`
		Creators   []creatorOut `json:"creators"`
	}
	json.Unmarshal(nowList, &list)
	notes := list.Creators[slices.IndexFunc(list.Creators, func(c creatorOut) bool { return c.Name == "com.example.notes" })]
	if got, want := fmt.Sprintf("%d %s %+v", list.Generation, notes.Plugin, notes.Availability), fmt.Sprintf("2 notes %+v", &Availability{State: "unavailable", Reason: "plugin_crashed", Message: "the plugin crashed"}); got != want {
		t.Errorf("revision 43 lists %s, want %s", got, want)
	}
	var bare struct {
		Creators []json.RawMessage `json:"creators"`
	}
	json.Unmarshal(oldList, &bare)
	// The creators sort by name, the plugin's first.
	if got, want := memberNames(oldList)+"; "+memberNames(bare.Creators[0]), "creators; api,description,flavors,host_id,name,title"; got != want {
		t.Errorf("revision 42 lists members %s, want %s", got, want)
	}
	for _, raw := range old.events {
		if strings.Contains(string(raw), "block_creators_changed") {
			t.Errorf("revision 42 heard %s", raw)
		}
	}
	want := `block_unavailable: creating "com.example.notes.page": block block:X is unavailable: the plugin crashed 409`
	for what, err := range map[string]*wireError{"revision 43's new_block": nowErr, "revision 42's new_block": oldErr, "revision 43's new_window": splitErr} {
		if got := fmt.Sprint(err.Code, ": ", anyID.ReplaceAllString(err.Message, "$1:X"), " ", err.Status); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
}
