//go:build darwin || linux

package rex

import (
	"slices"
	"strings"
	"testing"
)

// order is the labels of every session, in order, a label the server
// made up shown as such.
func order(t *testing.T, c *Client) string {
	t.Helper()
	var list struct {
		Sessions []struct {
			Label string `json:"label"`
		} `json:"sessions"`
	}
	must(t, c, "session.list", map[string]any{}, &list)
	var out []string
	for _, s := range list.Sessions {
		label := s.Label
		if !slices.Contains([]string{"a", "abc", "big", "w", "ww", "w2", "s1", "s2"}, label) {
			label = "<made up>"
		}
		out = append(out, label)
	}
	return strings.Join(out, " ")
}

// resourceCases are unit 2.3's cases: session, window and client, each
// with its subcommands.
func resourceCases() []cliCase {
	var w struct {
		session string
		blocks  map[string]string
	}
	fresh := func(t *testing.T, c *Client) { w.session, w.blocks = scratch(t, c) }
	in := func(block string) func() []string {
		return func() []string { return []string{"REX_BLOCK=" + w.blocks[block]} }
	}
	// held has c own block two, block three leave its window and block
	// one zoomed, so that listings show an owner, a detached block and a
	// zoom.
	held := func(t *testing.T, c *Client) {
		fresh(t, c)
		must(t, c, "session.attach", map[string]any{"session_id": w.session}, nil)
		must(t, c, "session.own_block", map[string]any{"session_id": w.session, "block_ids": []string{w.blocks["two"]}}, nil)
		must(t, c, "session.detach_block", map[string]any{"session_id": w.session, "block_id": w.blocks["three"]}, nil)
		must(t, c, "session.zoom_block", map[string]any{"session_id": w.session, "block_id": w.blocks["one"], "zoom": true}, nil)
	}
	// acts has c offer actions, which client inspect lists, and attach to
	// the sessions labelled a too.
	acts := func(t *testing.T, c *Client) {
		var list struct {
			Sessions []struct {
				ID    string `json:"session_id"`
				Label string `json:"label"`
			} `json:"sessions"`
		}
		must(t, c, "session.list", map[string]any{}, &list)
		for _, s := range list.Sessions {
			if s.Label == "a" {
				must(t, c, "session.attach", map[string]any{"session_id": s.ID}, nil)
			}
		}
		must(t, c, "client.keymap", map[string]any{"actions": []map[string]any{
			{"name": "pane.split", "kind": "client", "title": "Split Pane", "args": map[string]any{"type": "object", "properties": map[string]any{"n": map[string]any{"type": "integer"}, "dir": map[string]any{}, "b": map[string]any{}}, "required": []string{"n"}}},
			{"name": "tab.new", "kind": "client", "title": "New Tab"},
			{"name": "x", "args": map[string]any{"type": "string"}},
			{"name": "y", "args": true},
		}}, nil)
	}
	sh := []string{"--shell=none", "--", "/bin/cat"}
	with := func(args ...string) []string { return append(args, sh...) }
	cases := []cliCase{
		// Bad command lines, which end before anything connects.
		{args: []string{"session", "inspect", "a", "b"}},
		{args: []string{"session", "rename"}},
		{args: []string{"session", "rename", "a", "b", "c"}},
		{args: []string{"session", "move", "w"}},
		{args: []string{"session", "move", "w", "--index", "0"}},
		{args: []string{"session", "move", "w", "--index", "-1"}},
		{args: []string{"session", "move", "w", "--index", "x"}},
		{args: []string{"session", "move", "w", "--before", "a", "--after", "abc"}},
		{args: []string{"session", "move", "w", "--index", "1", "--before", "a"}},
		{args: []string{"session", "move", "w", "x", "--index", "1"}},
		{args: []string{"session", "kill"}},
		{args: []string{"window", "new", "-s", "w", "a", "b"}},
		{args: []string{"window", "new", "-s", "w", "--interactive"}},
		{args: []string{"window", "ls", "-A", "--json"}},
		{args: []string{"window", "ls", "extra"}},
		{args: []string{"window", "inspect", "-w", "1"}},
		{args: []string{"window", "focus", "a", "b"}},
		{args: []string{"window", "move", "-s", "w", "1"}},
		{args: []string{"window", "move", "-s", "w", "1", "--index", "0"}},
		{args: []string{"window", "move", "-s", "w", "1", "--before", "2", "--after", "2"}},
		{args: []string{"window", "rename", "-s", "w"}},
		{args: []string{"window", "rename", "-s", "w", "a", "b", "c"}},
		{args: []string{"window", "close", "-s", "w"}},
		{args: []string{"client", "inspect", "a", "b"}},
		{args: []string{"client", "inspect", "-q"}},
		{args: []string{"client", "ls", "extra"}},

		// Listings, of a fresh w beside the kept sessions.
		{args: []string{"session", "ls"}, setup: fresh},
		{args: []string{"session", "list", "-q"}},
		{args: []string{"session", "ls", "--json"}},
		{args: []string{"session", "inspect", "w"}},
		{args: []string{"session", "inspect", "w", "--json"}},
		{args: []string{"session", "inspect"}},
		{args: []string{"session", "inspect"}, env: in("one")},
		{args: []string{"session", "inspect"}, env: func() []string { return []string{"REX_SESSION=nosuch"} }},
		{args: []string{"session", "inspect", "nosuch"}},
		{args: []string{"window", "ls"}},
		{args: []string{"window", "ls", "--json"}},
		{args: []string{"window", "ls", "-q"}},
		{args: []string{"window", "ls", "-s", "w"}},
		{args: []string{"window", "list", "-s", "w", "--json"}},
		{args: []string{"window", "ls", "-s", "w", "-q"}},
		{args: []string{"window", "ls", "-s", "w", "--short=false"}},
		{args: []string{"window", "ls", "-A", "-s", "w"}},
		{args: []string{"window", "ls"}, env: in("one")},
		{args: []string{"window", "ls"}, env: func() []string { return []string{"REX_BLOCK=nosuch"} }},
		{args: []string{"window", "ls", "-s", "nosuch"}},
		{args: []string{"window", "inspect", "-s", "w"}},
		{args: []string{"window", "inspect", "-s", "w", "--json"}},
		{args: []string{"window", "inspect", "-s", "w", "second"}},
		{args: []string{"window", "inspect"}, env: in("three")},
		{args: []string{"window", "inspect", "2"}},
		{args: []string{"window", "inspect", "-s", "w", "nosuch"}},
		{args: []string{"client", "ls"}},
		{args: []string{"client", "list", "--all"}},
		{args: []string{"client", "ls", "--json"}},
		{args: []string{"client", "ls", "-q"}},
		{args: []string{"client", "ls", "--all", "-q"}},
		{args: []string{"client", "ls", "--short=false"}},
		{args: []string{"client", "ls", "-s", "w", "--all"}},
		{args: []string{"client", "ls", "-s", "w", "--json"}},
		{args: []string{"client", "ls", "-s", "nosuch"}},
		{args: []string{"client", "inspect"}},
		{args: []string{"client", "inspect", "--json"}},
		{args: []string{"client", "inspect", "nosuch"}},
		{args: []string{"-C", "nosuch", "client", "inspect"}},
		{args: []string{"client", "inspect"}, env: func() []string { return []string{"REX_CLIENT=nosuch"} }},

		// Listings of a w with an owned block, a detached one and a zoom.
		{args: []string{"window", "inspect", "-s", "w"}, setup: held},
		{args: []string{"window", "inspect", "-s", "w", "--json"}},
		{args: []string{"session", "inspect", "w"}},
		{args: []string{"client", "ls", "-s", "w"}},
		{args: []string{"client", "inspect"}},
		{args: []string{"client", "inspect", "--json"}, setup: acts},
		{args: []string{"client", "inspect"}},

		// session
		{args: []string{"session", "rename", "w", "ww"}, before: fresh, check: order},
		{args: []string{"session", "rename", "w2"}, before: fresh, env: in("one"), check: order},
		{args: []string{"session", "rename", "x"}, before: fresh, check: order},
		{args: []string{"session", "rename", "w", ""}, before: fresh, check: order},
		{args: []string{"session", "rename", "nosuch", "x"}},
		{args: []string{"session", "move", "w", "--index", "1"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--index", "2"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--index", "99"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--before", "abc"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--after", "a"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--after", "big"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--after", "w"}, before: fresh, check: order},
		{args: []string{"session", "move", "w", "--before", "w"}, before: fresh, check: order},
		{args: []string{"session", "move", "--index", "1"}, before: fresh, env: in("two"), check: order},
		{args: []string{"session", "move", "--index", "1"}},
		{args: []string{"session", "move", "nosuch", "--index", "1"}},
		{args: []string{"session", "move", "w", "--before", "nosuch"}},
		{args: with("session", "new", "s1"), before: fresh, check: order},
		{args: with("session", "new", "s2", "--json", "--window", "win"), before: fresh, check: order},
		{args: []string{"session", "kill", "w", "nosuch"}, before: fresh, check: order},
		{args: []string{"session", "kill", "w"}, before: fresh, check: order},

		// window
		{args: with("window", "new", "-s", "w"), before: fresh, check: sessions},
		{args: with("window", "new", "-s", "w", "nw", "--json"), before: fresh, check: sessions},
		{args: with("window", "new", "-s", "w", "nw", "--focus=false"), before: fresh, check: sessions},
		{args: with("window", "new"), before: fresh, env: in("three"), check: sessions},
		{args: with("window", "new")},
		{args: []string{"window", "rename", "-s", "w", "x"}, before: fresh, check: sessions},
		{args: []string{"window", "rename", "-s", "w", "second", "x"}, before: fresh, check: sessions},
		{args: []string{"window", "rename", "-s", "w", "2", "y"}, before: fresh, check: sessions},
		{args: []string{"window", "rename", "z"}, before: fresh, env: in("one"), check: sessions},
		{args: []string{"window", "rename", "-s", "w", "1", ""}, before: fresh, check: sessions},
		{args: []string{"window", "rename", "-s", "w", "nosuch", "q"}},
		{args: []string{"window", "focus", "-s", "w", "second"}, before: fresh, check: sessions},
		{args: []string{"window", "focus", "-s", "w", "1"}, before: fresh, check: sessions},
		{args: []string{"window", "focus", "-s", "w", "next"}, before: fresh, check: sessions},
		{args: []string{"window", "focus", "-s", "w", "prev"}, before: fresh, check: sessions},
		{args: []string{"window", "focus", "-s", "w", "prev", "--wrap"}, before: fresh, check: sessions},
		{args: []string{"window", "focus", "-s", "w"}, before: fresh, check: sessions},
		{args: []string{"window", "focus"}, before: fresh, env: in("three"), check: sessions},
		{args: []string{"window", "focus", "-s", "w", "nosuch"}},
		{args: []string{"window", "move", "-s", "w", "second", "--index", "1"}, before: fresh, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--after", "second"}, before: fresh, check: sessions},
		{args: []string{"window", "move", "-s", "w", "second", "--before", "first"}, before: fresh, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--before", "first"}, before: fresh, check: sessions},
		{args: []string{"window", "move", "-s", "w", "--index", "5"}, before: fresh, check: sessions},
		{args: []string{"window", "move", "--index", "1"}, before: fresh, env: in("three"), check: sessions},
		{args: []string{"window", "move", "-s", "w", "nosuch", "--index", "1"}},
		{args: []string{"window", "move", "-s", "w", "1", "--after", "nosuch"}},
		{args: []string{"window", "close", "-s", "w", "first"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "-s", "w", "first", "second"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "-s", "w", "first", "nosuch"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "1"}, before: fresh, env: in("three"), check: sessions},
	}
	return cases
}

// noServerResourceCases are unit 2.3's commands where no server listens.
var noServerResourceCases = []cliCase{
	{args: []string{"session", "ls"}},
	{args: []string{"session", "move", "--index", "0"}},
	{args: []string{"window", "ls"}},
	{args: []string{"window", "ls", "-A", "--json"}},
	{args: []string{"client", "ls"}},
	{args: []string{"client", "inspect"}},
}
