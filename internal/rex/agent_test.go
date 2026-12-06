//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestAgentDrivesGoRex checks story 75 end to end through GoRex's CLI,
// as the guide rex skill show prints tells an agent to: from its own
// pane, it opens a tab, splits its pane, types into a terminal and reads
// its screen, and has a connected app show its session.
func TestAgentDrivesGoRex(t *testing.T) {
	// given
	// ... a GoRex server, the agent's pane in a session, and an app labelled
	// mac that can go to a session and answers what it is asked
	dir := testDir(t)
	c, _ := serve(t, dir)
	defer c.Shutdown()
	sock := socketIn(dir)
	session, pane := catSession(t, c, "work")
	app := dial(t)
	must(t, app, "client.set_label", map[string]any{"label": "mac"}, nil)
	must(t, app, "client.keymap", map[string]any{"actions": []map[string]any{
		{"name": "session.select", "kind": "client", "title": "Go to Session", "args": map[string]any{"type": "object", "properties": map[string]any{"session_id": map[string]any{"type": "string"}}}},
	}}, nil)
	asked := make(chan map[string]any, 1)
	app.OnEvent(func(e Event) {
		var p map[string]any
		if e.Type == "client_perform_requested" && json.Unmarshal(e.Payload, &p) == nil {
			asked <- p
			go app.Call("client.reply", map[string]any{"call_id": p["call_id"], "result": nil}, nil)
		}
	})
	agent := []string{"REX_BLOCK=" + pane}
	cli := func(args ...string) string {
		t.Helper()
		out, errOut, err := gorexCLI(t, sock, agent, "", args...)
		if err != nil {
			t.Fatalf("rex %s: %v\n%s", strings.Join(args, " "), err, errOut)
		}
		return out
	}
	ids := func(out string) []string {
		t.Helper()
		var v struct {
			BlockIDs []string `json:"block_ids"`
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.BlockIDs) == 0 {
			t.Fatalf("no block in %q: %v", out, err)
		}
		return v.BlockIDs
	}

	// when
	// ... the agent follows the guide
	tab := ids(cli(append([]string{"window", "new", "Logs", "--focus=false", "--json", "--shell=none", "--"}, catCmd...)...))[0]
	split := ids(cli(append([]string{"split", "-b", pane, "--split=below", "--focus=false", "--json", "--shell=none", "--"}, catCmd...)...))[0]
	cli("send", "-b", tab, "hello from the agent")
	cli("send-key", "-b", tab, "enter")
	screen := captureUntil(t, cli, tab, "hello from the agent")
	apps := cli("client", "ls")
	cli("-C", "mac", "do", "session.select", "session_id="+session)

	// then
	// ... the tab and the split are in the agent's session, the tab's
	// screen shows what it typed, and the app was asked to show the session
	var view SessionView
	must(t, c, "session.attach", map[string]any{"session_id": session}, nil)
	must(t, c, "session.view", map[string]any{"session_id": session}, &view)
	var heard map[string]any
	select {
	case heard = <-asked:
	case <-time.After(5 * time.Second):
	}
	args, _ := heard["args"].(map[string]any)
	if len(view.Windows) != 2 || !strings.Contains(screen, "hello from the agent") || !strings.Contains(apps, "mac") ||
		heard["action"] != "session.select" || args["session_id"] != session || !strings.Contains(blocksIn(view), split) {
		t.Errorf("windows %d, screen %q, apps %q, app asked %v, split %s in %s", len(view.Windows), screen, apps, heard, split, blocksIn(view))
	}
}

// captureUntil reads block's screen through cli until it shows text, for
// five seconds at most, and returns the last screen read.
func captureUntil(t *testing.T, cli func(...string) string, block, text string) string {
	t.Helper()
	screen := ""
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(screen, text) && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		screen = cli("capture", "-b", block, "--trim")
	}
	return screen
}

// blocksIn lists the blocks of every window of a view.
func blocksIn(v SessionView) string {
	var all []string
	for _, w := range v.Windows {
		all = append(all, blocksOf(w)...)
	}
	return strings.Join(all, " ")
}
