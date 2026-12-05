//go:build darwin || linux

package rex

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDifferentialScriptsFallBehind holds a client's scripts in a handler
// while a session's label changes 100 times, twice, on a throwaway Rex
// and a GoRex server, and compares how many changes the scripts handled
// and who heard that they missed the rest.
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

// fallBehindScript counts the label changes its handler sees but its
// own; a label "stall<n>" holds it until the label is "release<n>", and
// "report" sets the label to the count so far.
const fallBehindScript = `
local n = 0
rex.on('session_label_changed', function(ctx, ev)
  local l = ev.label
  if l:sub(1, 5) == 'stall' then
    local released = false
    while not released do
      for _, s in ipairs(rex.call('session.list').sessions) do
        released = released or s.label == 'release' .. l:sub(6)
      end
    end
  elseif l:sub(1, 6) == 'report' then
    rex.session.set_label{label = 'count ' .. n}
    n = 0
  elseif l:sub(1, 1) == 'L' then
    n = n + 1
  end
end)
`

// fallBehind runs the scripts of fallBehindScript on a client of the
// server listening on sock, holds them twice while 100 label changes
// come, and returns, for each time, the count they report and the
// client_script_events_dropped events the client, a connection attached
// to the session and one that hears every event heard.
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
	var out []string
	for round := 1; round <= 2; round++ {
		label(fmt.Sprint("stall", round))
		for i := 1; i <= 100; i++ {
			label(fmt.Sprint("L", i))
		}
		label(fmt.Sprint("release", round))
		// A report the scripts, still behind, miss is asked again, by
		// another label, as the same one changes nothing.
		var view struct {
			Label string `json:"label"`
		}
		for try, deadline := 0, time.Now().Add(10*time.Second); !strings.HasPrefix(view.Label, "count"); try++ {
			if time.Now().After(deadline) {
				t.Errorf("no count reported: %q", view.Label)
				return nil
			}
			label(fmt.Sprint("report", round, try))
			time.Sleep(100 * time.Millisecond)
			must(t, attached, "session.view", map[string]any{"session_id": sess.ID}, &view)
		}
		out = append(out, view.Label)
	}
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
