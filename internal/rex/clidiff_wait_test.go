//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"testing"
	"time"
)

// waitCases are unit 2.4's cases of rex wait: for programs that exit, by
// a signal or with a status above 255, before and during the wait, for
// windows that close and sessions that end, and for none of them.
func waitCases() []cliCase {
	var made struct{ session, block string }
	// running makes a session labelled session whose one block, labelled
	// block, runs standin with steps, with no shell to report its status
	// in its place.
	running := func(session, block string, steps ...string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: block, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin(steps...)}}}
			var out struct {
				ID      string `json:"session_id"`
				Windows []struct {
					BlockIDs []string `json:"block_ids"`
				} `json:"initial_windows"`
			}
			must(t, c, "session.create", map[string]any{"label": session, "initial_windows": []map[string]any{{"layout": layout}}}, &out)
			must(t, c, "session.attach", map[string]any{"session_id": out.ID}, nil)
			made.session, made.block = out.ID, out.Windows[0].BlockIDs[0]
		}
	}
	// waited returns once the command has attached to the session made
	// last, to wait.
	waited := func(t *testing.T, c *Client) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var list clientListOut
			must(t, c, "client.list", map[string]any{"kinds": []string{"cli"}, "session_id": made.session}, &list)
			if slices.ContainsFunc(list.Clients, func(l listedClient) bool { return l.Info.Kind == "cli" }) {
				return
			}
		}
		t.Error("the command did not attach to wait")
	}
	// enter has the program, which reads a line first, go on once the
	// command waits.
	enter := func(t *testing.T, c *Client) {
		waited(t, c)
		must(t, c, "block.method", map[string]any{"session_id": made.session, "block_id": made.block, "method": "write", "args": map[string]any{"data": "\n"}}, nil)
	}
	// end ends the session once the command waits.
	end := func(t *testing.T, c *Client) {
		waited(t, c)
		must(t, c, "session.destroy", map[string]any{"session_id": made.session}, nil)
	}
	// exited has the program exit before the command starts waiting.
	exited := func(session, block string, steps ...string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			running(session, block, steps...)(t, c)
			time.Sleep(500 * time.Millisecond)
		}
	}
	return []cliCase{
		{args: []string{"wait", "seven"}, before: running("s1", "seven", "readline", "exit", "7"), during: enter},
		{args: []string{"wait", "seven2", "--json"}, before: running("s2", "seven2", "readline", "exit", "7"), during: enter},
		{args: []string{"wait", "killed", "--json"}, before: running("s3", "killed", "readline", "kill"), during: enter},
		{args: []string{"wait", "big"}, before: running("s4", "big", "readline", "exit", "300"), during: enter},
		{args: []string{"wait", "zero", "--json"}, before: running("s5", "zero", "readline", "exit", "0"), during: enter},
		{args: []string{"wait", "quick"}, before: exited("s6", "quick", "exit", "5")},
		{args: []string{"wait", "quick", "--json"}},
		{args: []string{"wait", "-s", "s6", "quick"}},
		{args: []string{"wait", "-w", "1", "-s", "s6", "quick", "--json"}},
		{args: []string{"wait", "-s", "s7", "1", "--json"}, before: running("s7", "short", "readline"), during: enter},
		{args: []string{"wait", "s8", "--json"}, before: running("s8", "cat8", "cat"), during: end},
		{args: []string{"wait", "cat9", "--json"}, before: running("s9", "cat9", "cat"), during: end},
		{args: []string{"wait", "-s", "s10", "1"}, before: running("s10", "cat10", "cat"), during: end},
		{args: []string{"wait", "cat11", "--for", "200ms"}, before: running("s11", "cat11", "cat")},
		{args: []string{"wait", "cat11", "--for", "200ms", "--json"}},
		{args: []string{"wait", "s11", "--for", "200ms"}},
		{args: []string{"wait", "-s", "s11", "1", "--for", "100ms"}},
		{args: []string{"wait", "-s", "s11", "s11"}},
		{args: []string{"wait", "nosuch"}},
		{args: []string{"wait"}},
		{args: []string{"wait", "a", "b"}},
		{args: []string{"wait", "cat11", "--for", "bad"}},
	}
}

// noServerWaitCases are rex wait's cases where no server listens.
var noServerWaitCases = []cliCase{
	{args: []string{"wait", "x"}},
	{args: []string{"wait"}},
}
