//go:build darwin || linux

package rex

import (
	"testing"
	"time"
)

// waitCases are unit 2.4's cases of rex wait: for programs that exit, by
// a signal or with a status above 255, before and during the wait, for
// windows that close and sessions that end, and for none of them.
func waitCases() []cliCase {
	// running makes a session labelled session whose one block, labelled
	// block, runs script, with no shell to report its status in its place.
	// A script that ends does so after a second, while the command waits,
	// however slowly it starts.
	running := func(session, block, script string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: block, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}}}}
			must(t, c, "session.create", map[string]any{"label": session, "initial_windows": []map[string]any{{"layout": layout}}}, nil)
		}
	}
	// ended has a session end a while after the command starts waiting.
	ended := func(session, block string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			var out struct {
				ID string `json:"session_id"`
			}
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: block, Options: &BlockOptions{Shell: "none", Command: []string{"/bin/cat"}}}}
			must(t, c, "session.create", map[string]any{"label": session, "initial_windows": []map[string]any{{"layout": layout}}}, &out)
			must(t, c, "session.attach", map[string]any{"session_id": out.ID}, nil)
			go func() {
				time.Sleep(700 * time.Millisecond)
				c.Call("session.destroy", map[string]any{"session_id": out.ID}, nil)
			}()
		}
	}
	// exited has the program exit before the command starts waiting.
	exited := func(session, block, script string) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			running(session, block, script)(t, c)
			time.Sleep(500 * time.Millisecond)
		}
	}
	return []cliCase{
		{args: []string{"wait", "seven"}, before: running("s1", "seven", "sleep 1; exit 7")},
		{args: []string{"wait", "seven2", "--json"}, before: running("s2", "seven2", "sleep 1; exit 7")},
		{args: []string{"wait", "killed", "--json"}, before: running("s3", "killed", "sleep 1; kill -9 $$")},
		{args: []string{"wait", "big"}, before: running("s4", "big", "sleep 1; exit 300")},
		{args: []string{"wait", "zero", "--json"}, before: running("s5", "zero", "sleep 1; exit 0")},
		{args: []string{"wait", "quick"}, before: exited("s6", "quick", "exit 5")},
		{args: []string{"wait", "quick", "--json"}},
		{args: []string{"wait", "-s", "s6", "quick"}},
		{args: []string{"wait", "-w", "1", "-s", "s6", "quick", "--json"}},
		{args: []string{"wait", "-s", "s7", "1", "--json"}, before: running("s7", "short", "sleep 1")},
		{args: []string{"wait", "s8", "--json"}, before: ended("s8", "cat8")},
		{args: []string{"wait", "cat9", "--json"}, before: ended("s9", "cat9")},
		{args: []string{"wait", "-s", "s10", "1"}, before: ended("s10", "cat10")},
		{args: []string{"wait", "cat11", "--for", "200ms"}, before: running("s11", "cat11", "exec cat")},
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
