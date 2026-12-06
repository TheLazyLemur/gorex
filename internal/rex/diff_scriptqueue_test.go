//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDifferentialScriptsFallBehind holds a client's scripts in a handler
// while a session's label changes 100 times, twice, on a throwaway Rex
// and a GoRex server, and compares how many changes the scripts handled
// and who heard that they missed the rest. The second time, the changes
// come while an earlier handler still runs, and a few more once it ends
// and the holding one starts, so the scripts catch up by one and fall
// behind again.
func TestDifferentialScriptsFallBehind(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()

	// when
	// ... on each, the scripts fall behind, catch up, and fall behind again
	var rex, ours []string
	var wg sync.WaitGroup
	wg.Go(func() { rex = fallBehind(t, filepath.Join(rexDir, "server.sock")) })
	wg.Go(func() { ours = fallBehind(t, socketIn(ourDir)) })
	wg.Wait()

	// then
	// ... each handled as many and told the same connections once each time
	t.Logf("Rex: %v", rex)
	if strings.Join(rex, "\n") != strings.Join(ours, "\n") {
		t.Errorf("Rex:\n  %s\nGoRex:\n  %s", strings.Join(rex, "\n  "), strings.Join(ours, "\n  "))
	}
}

// fallBehindScript counts the label changes "L<i>" its handler sees. A
// label "stall<n>" or "busy<n>" holds it until a session "release<n>" or
// "unbusy<n>" exists, and the first "report<n>..." of a round sets the
// label to the count so far; later ones, asked while the first waited, do
// nothing, so that no change of its own waits behind the next round's. A
// handler that holds says so with a session of the label's name and "ed".
// Sessions, whose events the scripts do not handle, stay, so neither
// side misses the other's sign, and take no room among the events. A
// holding handler looks between counts to 100000, rex.sleep being none of
// a client's scripts', so as not to keep the server busy.
const fallBehindScript = `
local n, reported = 0, {}
local function hold(l, until_label)
  rex.call('session.create', {label = l .. 'ed'})
  local released = false
  while not released do
    for _ = 1, 100000 do end
    for _, s in ipairs(rex.call('session.list').sessions) do
      released = released or s.label == until_label
    end
  end
end
rex.on('session_label_changed', function(ctx, ev)
  local l = ev.label
  if l:sub(1, 5) == 'stall' then
    hold(l, 'release' .. l:sub(6))
  elseif l:sub(1, 4) == 'busy' then
    hold(l, 'unbusy' .. l:sub(5))
  elseif l:sub(1, 6) == 'report' and not reported[l:sub(7, 7)] then
    reported[l:sub(7, 7)] = true
    rex.session.set_label{label = 'count ' .. n}
    n = 0
  elseif l:sub(1, 1) == 'L' then
    n = n + 1
  end
end)
`

// fallBehind runs the scripts of fallBehindScript on a client of the
// server listening on sock, holds them twice while 100 label changes
// come, the second time behind another handler that holds, ten changes
// more coming once that one ends, and returns, for each time, the count
// they report and the client_script_events_dropped events the client, a
// connection attached to the session and one that hears every event
// heard.
func fallBehind(t *testing.T, sock string) []string {
	t.Helper()
	var conns [3]*Client
	var mu sync.Mutex
	heard := map[int][]string{}
	for i := range conns {
		c, err := dialSocket(sock)
		if err != nil {
			t.Error(err)
			return nil
		}
		defer c.Close()
		conns[i] = c
		c.OnEvent(func(e Event) {
			if e.Type == "client_script_events_dropped" {
				var p map[string]any
				json.Unmarshal(e.Payload, &p)
				mu.Lock()
				heard[i] = append(heard[i], fmt.Sprintf("dropped %v, its client's %v", p["event_name"], p["client_id"] == conns[0].ID))
				mu.Unlock()
			}
		})
	}
	scripted, attached, all := conns[0], conns[1], conns[2]
	var sess struct {
		ID string `json:"session_id"`
	}
	must(t, attached, "session.create", map[string]any{"label": "behind"}, &sess)
	must(t, attached, "session.attach", map[string]any{"session_id": sess.ID}, nil)
	must(t, all, "session.attach_all", map[string]any{"event_scope": "all"}, nil)
	must(t, scripted, "session.attach", map[string]any{"session_id": sess.ID}, nil)
	must(t, scripted, "client.set_script", map[string]any{"scripts": []any{map[string]any{"name": "behind.lua", "source": fallBehindScript}}}, nil)
	label := func(l string) {
		must(t, attached, "session.set_label", map[string]any{"session_id": sess.ID, "label": l}, nil)
	}
	mark := func(l string) { must(t, attached, "session.create", map[string]any{"label": l}, nil) }
	// flood changes the label to L<from> to L<to> all at once: a handler
	// holds the scripts 5 seconds at most, which changes made one after
	// another may outlast under load.
	flood := func(from, to int) {
		var wg sync.WaitGroup
		for i := from; i <= to; i++ {
			wg.Go(func() {
				if err := attached.Call("session.set_label", map[string]any{"session_id": sess.ID, "label": fmt.Sprint("L", i)}, nil); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	// held waits until a handler holds the scripts for l, so that the
	// changes after come behind it, however busy the server is.
	held := func(l string) {
		type labelled struct {
			Label string `json:"label"`
		}
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var list struct {
				Sessions []labelled `json:"sessions"`
			}
			must(t, attached, "session.list", map[string]any{}, &list)
			if slices.ContainsFunc(list.Sessions, func(s labelled) bool { return s.Label == l+"ed" }) {
				return
			}
		}
		t.Errorf("no handler holds for %s", l)
	}
	// report releases the scripts held in round and returns the count
	// they report. A report the scripts, still behind, miss is asked
	// again, by another label, as the same one changes nothing.
	report := func(round int) string {
		mark(fmt.Sprint("release", round))
		var view struct {
			Label string `json:"label"`
		}
		for try, deadline := 0, time.Now().Add(10*time.Second); !strings.HasPrefix(view.Label, "count"); try++ {
			if time.Now().After(deadline) {
				t.Errorf("no count reported: %q", view.Label)
				break
			}
			label(fmt.Sprint("report", round, try))
			time.Sleep(100 * time.Millisecond)
			must(t, attached, "session.view", map[string]any{"session_id": sess.ID}, &view)
		}
		return view.Label
	}
	label("stall1")
	held("stall1")
	flood(1, 100)
	out := []string{report(1)}
	// The second time the changes wait behind the stall, which waits
	// behind the busy handler: once that one ends and the stall starts,
	// there is room for one more.
	label("busy2")
	held("busy2")
	label("stall2")
	flood(1, 100)
	mark("unbusy2")
	held("stall2")
	flood(101, 110)
	out = append(out, report(2))
	// Each connection's events come before the answer to a call it makes after.
	for _, c := range conns {
		must(t, c, "client.list", map[string]any{}, nil)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, name := range []string{"the scripts' client", "an attached connection", "a connection hearing all"} {
		out = append(out, fmt.Sprintf("%s: %v", name, heard[i]))
	}
	return out
}
