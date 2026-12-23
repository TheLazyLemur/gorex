//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// revConn is a control connection at an API revision, read by hand.
type revConn struct {
	ws *websocket.Conn
	n  int
	// events are the events the calls skipped, as they came.
	events []json.RawMessage
}

// dialRevision sends hello on a new control connection to sock and
// returns it, or nil and how the server closed it.
func dialRevision(t *testing.T, sock, hello string) (*revConn, string) {
	t.Helper()
	ws, _, err := websocket.Dial(context.Background(), "ws://rex/api/control", &websocket.DialOptions{HTTPClient: socketClient(sock), Subprotocols: []string{controlProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(4 << 20)
	t.Cleanup(func() { ws.CloseNow() })
	send(t, ws, hello)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := ws.Read(ctx)
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return nil, fmt.Sprintf("closed %d %s", ce.Code, ce.Reason)
	}
	if err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	json.Unmarshal(b, &w)
	return &revConn{ws: ws}, fmt.Sprintf("welcome api_revision=%v api_server_revision=%v api_min_revision=%v features=%v", w["api_revision"], w["api_server_revision"], w["api_min_revision"], w["features"])
}

// call sends a request and returns its result, or its error, skipping
// events.
func (c *revConn) call(t *testing.T, method, payload string) (json.RawMessage, *wireError) {
	t.Helper()
	c.n++
	id := fmt.Sprint(c.n)
	send(t, c.ws, fmt.Sprintf(`{"type":"request","id":%q,"method":%q,"payload":%s}`, id, method, payload))
	for {
		var res response
		if err := json.Unmarshal(mustRead(t, c.ws), &res); err != nil {
			t.Fatal(err)
		}
		if res.Type == "response" && res.ID == id {
			return res.Payload, res.Error
		}
		if res.Type != "response" {
			c.events = append(c.events, res.Payload)
		}
	}
}

// sessionEvents returns the session events the connection's calls
// skipped, in order, and forgets them.
func (c *revConn) sessionEvents() []Event {
	var out []Event
	for _, raw := range c.events {
		var e Event
		var se SessionEvent
		if json.Unmarshal(raw, &e) == nil && e.Type == "session_event" && json.Unmarshal(e.Payload, &se) == nil {
			out = append(out, se.Event)
		}
	}
	c.events = nil
	return out
}

func mustRead(t *testing.T, ws *websocket.Conn) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, b, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var anyID = regexp.MustCompile(`(block|window|session|layer|split|client):[0-9a-f-]{36}`)

// outcome tells a call's result by its members, or its error by code and,
// for one of a revision's own, its message.
func revOutcome(res json.RawMessage, e *wireError) string {
	if e != nil {
		if e.Code == CodeRevisionTooLow || strings.HasPrefix(e.Message, "compat:") {
			return e.Code + ": " + anyID.ReplaceAllString(e.Message, "$1:X")
		}
		return e.Code
	}
	return "ok " + memberNames(res)
}

// memberNames lists an object's member names.
func memberNames(b json.RawMessage) string {
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

// revisionOutcomes runs the revision scenario against the server at sock,
// whose configuration file is in dir: hellos of several revisions, then,
// at each of several revisions, the calls and members a revision changed.
func revisionOutcomes(t *testing.T, sock, dir string) []string {
	var out []string
	for _, h := range []string{
		`{"type":"hello"}`,
		`{"type":"hello","api_revision":9}`,
		`{"type":"hello","api_revision":24,"api_min_revision":3}`,
		`{"type":"hello","api_revision":31}`,
		`{"type":"hello","api_revision":100,"api_min_revision":20}`,
		`{"type":"hello","api_revision":3,"api_min_revision":5}`,
		`{"type":"hello","api_revision":40,"api_min_revision":32}`,
		`{"type":"hello","api_revision":-1}`,
		`{"type":"hello","api_revision":"x"}`,
	} {
		_, got := dialRevision(t, sock, h)
		out = append(out, h+": "+got)
	}

	// A session at the newest revision, with a minimized floating layer.
	now, _ := dialRevision(t, sock, `{"type":"hello","api_revision":38}`)
	res, _ := now.call(t, "session.create", `{"label":"revs","initial_windows":[{"layout":`+sh+`}]}`)
	var created struct {
		SessionID      string `json:"session_id"`
		InitialWindows []struct {
			WindowID string   `json:"window_id"`
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	json.Unmarshal(res, &created)
	sid, window, block := created.SessionID, created.InitialWindows[0].WindowID, created.InitialWindows[0].BlockIDs[0]
	in := func(more string) string { return `{"session_id":"` + sid + `"` + more + `}` }
	now.call(t, "session.attach", in(""))
	res, _ = now.call(t, "session.new_layer", in(`,"bounds":[0.1,0.1,0.5,0.5],"layout":`+sh))
	var layer struct {
		LayerID string `json:"layer_id"`
	}
	json.Unmarshal(res, &layer)
	now.call(t, "session.set_layer_state", in(`,"layer_id":"`+layer.LayerID+`","state":"minimized"`))
	now.call(t, "session.zoom_block", in(`,"block_id":"`+block+`","zoom":true`))
	// Output for format to page.
	now.call(t, tm("write"), in(`,"block_id":"`+block+`","args":{"data":"x"}`))

	text, _ := os.ReadFile(fixture("prompts.lua"))
	writeFile(t, filepath.Join(dir, "init.lua"), string(text))
	now.call(t, "server.config_reload", `{}`)

	for _, rev := range []int{0, 1, 8, 9, 16, 17, 24, 31, 32, 33, 35, 36, 37, 38, 41, 42, 46, 47} {
		c, _ := dialRevision(t, sock, fmt.Sprintf(`{"type":"hello","api_revision":%d,"client":{"kind":"app","name":"revisions"}}`, rev))
		note := func(what string) func(json.RawMessage, *wireError) {
			return func(res json.RawMessage, e *wireError) {
				out = append(out, fmt.Sprintf("%d %s: %s", rev, what, revOutcome(res, e)))
			}
		}
		res, _ := c.call(t, "server.status", `{}`)
		// GoRex has no pairing, which Rex shows from 30.
		out = append(out, fmt.Sprintf("%d server.status: %s", rev, strings.Replace(memberNames(res), ",pairing", "", 1)))
		res, _ = c.call(t, "session.attach", in(""))
		var view struct {
			View struct {
				Windows []map[string]json.RawMessage `json:"windows"`
			} `json:"view"`
		}
		json.Unmarshal(res, &view)
		var layers []json.RawMessage
		json.Unmarshal(view.View.Windows[0]["layers"], &layers)
		w, _ := json.Marshal(view.View.Windows[0])
		out = append(out, fmt.Sprintf("%d session.attach's window: %s", rev, memberNames(w)),
			fmt.Sprintf("%d session.attach's floating layer: %s", rev, memberNames(layers[1])))
		var tiled struct {
			Blocks []json.RawMessage `json:"blocks"`
		}
		json.Unmarshal(layers[0], &tiled)
		out = append(out, fmt.Sprintf("%d session.attach's block: %s", rev, memberNames(tiled.Blocks[0])))
		note("session.set_layer_state")(c.call(t, "session.set_layer_state", in(`,"layer_id":"`+layer.LayerID+`","state":"minimized"`)))
		note("session.new_split by anchor_block_id")(c.call(t, "session.new_split", in(`,"anchor_block_id":"`+block+`","direction":"horizontal","side":"after","layout":`+sh)))
		note("session.new_split by both")(c.call(t, "session.new_split", in(`,"anchor_block_id":"`+block+`","anchor_id":"`+block+`","direction":"horizontal","side":"after","layout":`+sh)))
		note("format by its name")(c.call(t, tm("format"), in(`,"block_id":"`+block+`","args":{"format":"text","max_bytes":10}`)))
		note("format by block.method")(c.call(t, "block.method", in(`,"block_id":"`+block+`","method":"format","args":{"format":"text","max_bytes":10}`)))
		note("modes by its name")(c.call(t, tm("modes"), in(`,"block_id":"`+block+`","args":{}`)))
		note("modes by block.method")(c.call(t, "block.method", in(`,"block_id":"`+block+`","method":"modes","args":{}`)))
		note("focus_history.reverse")(c.call(t, "focus_history.reverse", `{}`))
		note("session.transfer_window")(c.call(t, "session.transfer_window", in(`,"window_id":"`+window+`","to_session_id":"`+sid+`"`)))
		key := fmt.Sprintf(`,"idempotency_key":"k%d","layout":%s`, rev, sh)
		first, _ := c.call(t, "session.new_window", in(key))
		again, _ := c.call(t, "session.new_window", in(key))
		out = append(out, fmt.Sprintf("%d session.new_window twice with one key: the same window %v", rev, string(first) == string(again)))
		note("input by its name")(c.call(t, tm("input"), in(`,"block_id":"`+block+`","args":{"parts":[{"text":""}]}`)))
		note("format with a bad area")(c.call(t, tm("format"), in(`,"block_id":"`+block+`","args":{"format":"text","area":{"bogus":1}}`)))
		res, _ = c.call(t, "session.list_blocks", in(""))
		var listed struct {
			Blocks []json.RawMessage `json:"blocks"`
		}
		json.Unmarshal(res, &listed)
		out = append(out, fmt.Sprintf("%d session.list_blocks' first block: %s", rev, memberNames(listed.Blocks[0])))
		res, _ = c.call(t, "session.describe_block", in(`,"block_id":"`+block+`"`))
		var described struct {
			Block json.RawMessage `json:"block"`
		}
		json.Unmarshal(res, &described)
		out = append(out, fmt.Sprintf("%d session.describe_block's block: %s", rev, memberNames(described.Block)))
		res, _ = c.call(t, "block_creator.list", `{}`)
		var listedCreators struct {
			Creators []struct {
				Name    string            `json:"name"`
				Flavors []json.RawMessage `json:"flavors"`
			} `json:"creators"`
		}
		json.Unmarshal(res, &listedCreators)
		var shell json.RawMessage
		for _, cr := range listedCreators.Creators {
			if cr.Name == TerminalCreator {
				shell = cr.Flavors[0]
			}
		}
		out = append(out, fmt.Sprintf("%d block_creator.list's shell flavor: %s", rev, memberNames(shell)))
		var created []string
		for _, e := range c.sessionEvents() {
			if e.Type == "block_created" {
				created = append(created, memberNames(e.Payload))
			}
		}
		out = append(out, fmt.Sprintf("%d block_created: %v", rev, created))
		var made struct {
			BlockIDs []string `json:"block_ids"`
		}
		json.Unmarshal(first, &made)
		c.call(t, "block.close", in(`,"block_id":"`+made.BlockIDs[0]+`","undoable":true`))
		note("client.undo_close after an undoable close")(c.call(t, "client.undo_close", `{}`))
		var asked actionOut
		res, _ = now.call(t, "client.action", `{"action":"ask","args":{"fn":"input","spec":{"title":"T","timeout":0.2}}}`)
		json.Unmarshal(res, &asked)
		out = append(out, fmt.Sprintf("%d asking its app: %s", rev, asked.Result))
		c.ws.CloseNow()
	}
	return out
}

// TestDifferentialRevisions checks that GoRex speaks Rex's range of API
// revisions as Rex does: which revision a hello gets, and at older
// revisions the methods refused, the members left out or renamed, and
// the questions an older app is not asked.
func TestDifferentialRevisions(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, with no app connected
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	c.Close()
	defer func() {
		if sc, err := dialSocket(socketIn(ourDir)); err == nil {
			sc.Shutdown()
		}
	}()

	// when
	// ... the revision scenario runs against each
	theirs := revisionOutcomes(t, socketIn(rexDir), rexDir)
	ours := revisionOutcomes(t, socketIn(ourDir), ourDir)

	// then
	// ... each step went the same way
	for i := range max(len(theirs), len(ours)) {
		r, o := "<none>", "<none>"
		if i < len(theirs) {
			r = theirs[i]
		}
		if i < len(ours) {
			o = ours[i]
		}
		if r != o {
			t.Errorf("differs:\n  Rex:   %s\n  GoRex: %s", r, o)
		}
	}
}
