//go:build darwin || freebsd || linux || windows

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

// resourceCases are unit 2.3's cases: session, window, block and client,
// each with its subcommands.
func resourceCases() []cliCase {
	var w struct {
		session string
		blocks  map[string]string
	}
	fresh := func(t *testing.T, c *Client) { w.session, w.blocks = scratch(t, c) }
	in := func(block string) func() []string {
		return func() []string { return []string{"REX_BLOCK=" + w.blocks[block]} }
	}
	typed := func(t *testing.T, c *Client) string { return screen(t, c, w.session, w.blocks["one"]) }
	// two is w and w2, a session of one window, third, to move windows to.
	two := func(t *testing.T, c *Client) {
		fresh(t, c)
		must(t, c, "session.create", map[string]any{"label": "w2", "initial_windows": []map[string]any{
			{"window_label": "third", "layout": &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: "four", Options: &BlockOptions{Shell: "none", Login: new(bool), Command: catForever}}}},
		}}, nil)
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
	sh := append([]string{"--shell=none", "--"}, catCmd...)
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
		{args: []string{"window", "new", "-s", "w", "a", "b", "--shell=none"}},
		{args: []string{"window", "new", "-s", "w", "--interactive", "--shell=none"}},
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
		{args: []string{"block", "ls", "-A", "--json"}},
		{args: []string{"block", "close", "-s", "w"}},
		{args: []string{"block", "focus", "a", "b"}},
		{args: []string{"block", "rename", "-s", "w"}},
		{args: []string{"block", "rename", "-s", "w", "a", "b", "c"}},
		{args: []string{"block", "call", "-s", "w"}},
		{args: []string{"block", "call", "-s", "w", "a", "b", "c"}},
		{args: []string{"block", "call", "-s", "w", "write", "[1]"}},
		{args: []string{"block", "call", "-s", "w", "write", "notjson"}},
		{args: []string{"block", "call", "-s", "w", "size", ""}},
		{args: []string{"block", "call", "-s", "w", "write", "@/nonexistent"}},
		{args: []string{"block", "call", "-s", "w", "write", "-"}, stdin: " "},
		{args: []string{"block", "zoom", "--on", "--off"}},
		{args: []string{"block", "move", "x"}},
		{args: []string{"block", "swap", "x"}},
		{args: []string{"block", "send"}},
		{args: []string{"block", "capture", "-x"}},
		{args: []string{"block", "new", "x"}},
		{args: []string{"block", "new"}},
		{args: []string{"block", "stream"}},
		{args: []string{"block", "stream", "x"}},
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
		{args: []string{"block", "ls"}},
		{args: []string{"block", "ls", "-q"}},
		{args: []string{"block", "ls", "-s", "w"}},
		{args: []string{"block", "list", "-s", "w", "--json"}},
		{args: []string{"block", "ls", "-s", "w", "-q"}},
		{args: []string{"block", "ls", "-s", "w", "--short=false"}},
		{args: []string{"block", "ls", "-s", "w", "-w", "2"}},
		{args: []string{"block", "ls", "-s", "w", "-w", "2", "--json"}},
		{args: []string{"block", "ls", "-w", "second"}},
		{args: []string{"block", "ls", "-A", "-w", "1"}},
		{args: []string{"block", "ls", "-A"}},
		{args: []string{"block", "ls"}, env: in("one")},
		{args: []string{"block", "inspect", "-s", "w"}},
		{args: []string{"block", "inspect", "-s", "w", "two", "--json"}},
		{args: []string{"block", "inspect"}, env: in("three")},
		{args: []string{"block", "inspect"}},
		{args: []string{"block", "inspect", "-s", "w", "nosuch"}},
		{args: []string{"block", "types"}},
		{args: []string{"block", "types", "--json"}},
		{args: []string{"client", "ls"}},
		// Each CLI's version is its own, and sets its column's width.
		{args: []string{"client", "list", "--all"}, prose: func(s string) string { return columnGap.ReplaceAllString(s, "  ") }},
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
		{args: []string{"block", "ls", "-s", "w"}, setup: held},
		{args: []string{"block", "ls", "-s", "w", "--json"}},
		{args: []string{"block", "inspect", "-s", "w", "two"}},
		{args: []string{"block", "inspect", "-s", "w", "three"}},
		{args: []string{"window", "inspect", "-s", "w"}},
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
		{args: []string{"window", "move", "-s", "w", "second", "--to", "w2"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w2", "--focus"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "--to", "w2"}, before: two, check: sessions},
		{args: []string{"window", "move", "--to", "w2"}, before: two, env: in("three"), check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "nosuch"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w2", "--index", "1"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w2", "--before", "third"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w2", "--after", "third"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--to", "w2", "--before", "second"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--focus", "--index", "1"}, before: two, check: sessions},
		{args: []string{"window", "move", "-s", "w", "first", "--focus"}, before: two, check: sessions},
		{args: []string{"window", "close", "-s", "w", "first"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "-s", "w", "first", "second"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "-s", "w", "first", "nosuch"}, before: fresh, check: sessions},
		{args: []string{"window", "close", "1"}, before: fresh, env: in("three"), check: sessions},

		// block
		{args: []string{"block", "close", "-s", "w", "two"}, before: fresh, check: sessions},
		{args: []string{"block", "close", "-s", "w", "one", "three"}, before: fresh, check: sessions},
		{args: []string{"block", "close", "-s", "w", "one", "nosuch"}, before: fresh, check: sessions},
		{args: []string{"block", "close", "-s", "w", "-w", "2", "one"}, before: fresh, check: sessions},
		{args: []string{"block", "focus", "-s", "w", "two"}, before: fresh, check: sessions},
		{args: []string{"block", "focus", "-s", "w", "three"}, before: fresh, check: sessions},
		{args: []string{"block", "focus", "-s", "w"}, before: fresh, check: sessions},
		{args: []string{"block", "focus"}, before: fresh, env: in("two"), check: sessions},
		{args: []string{"block", "focus", "-s", "w", "-w", "2", "one"}},
		{args: []string{"block", "rename", "-s", "w", "x"}, before: fresh, check: sessions},
		{args: []string{"block", "rename", "-s", "w", "two", "y"}, before: fresh, check: sessions},
		{args: []string{"block", "rename", "z"}, before: fresh, env: in("three"), check: sessions},
		{args: []string{"block", "rename", "-s", "w", "two", ""}, before: fresh, check: sessions},
		{args: []string{"block", "rename", "-s", "w", "nosuch", "q"}},
		{args: []string{"block", "call", "-s", "w", "size"}, before: fresh},
		{args: []string{"block", "call", "-s", "w", "-b", "two", "size", "{}"}},
		{args: []string{"block", "call", "-s", "w", "input_mode"}},
		{args: []string{"block", "call", "-s", "w", "nosuch"}},
		{args: []string{"block", "call", "-s", "w", "-b", "nosuch", "size"}},
		{args: []string{"block", "call", "-s", "w", "write", `{"data":1}`}},
		{args: []string{"block", "call", "-s", "w", "write", `{"data":"hi"}`}, before: fresh, check: typed},
		{args: []string{"block", "call", "-s", "w", "write", "-"}, stdin: `{"data": "piped"}`, before: fresh, check: typed},
		{args: []string{"block", "call", "write", `{"data":"<&>"}`}, before: fresh, env: in("one"), check: typed},
		{args: []string{"block", "send", "-s", "w", "hi"}, before: fresh, check: typed},
		{args: []string{"block", "send-key", "-s", "w", "x", "enter"}, before: fresh, check: typed},
		{args: []string{"block", "capture", "-s", "w", "--trim"}},
		{args: []string{"block", "zoom", "-s", "w"}, before: fresh, check: sessions},

		// block new: bad command lines, then blocks of flavors each has.
		{args: []string{"block", "new"}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, "{}", "x"}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, "[1]"}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, "notjson"}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, ""}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, "@/nonexistent"}},
		{args: []string{"block", "new", "-s", "w", "--split", "up", FSFlavor, "[1]"}},
		{args: []string{"block", "new", "-s", "w", "--split", "up", FSFlavor}},
		{args: []string{"block", "new", "-s", "w", "--ratio", "0", FSFlavor}},
		{args: []string{"block", "new", "-s", "w", "nosuch"}},
		{args: []string{"block", "new", "-s", "w", "-b", "nosuch", FSFlavor}},
		{args: []string{"block", "new", "-s", "w", FSFlavor, `{"working_dir":"relative"}`}, before: fresh, check: sessions},
		{args: []string{"block", "new", "-s", "w", DialFlavor}, before: fresh, check: sessions},
		{args: []string{"block", "new", "-s", "w", FSFlavor}, before: fresh, check: sessions},
		{args: []string{"block", "new", "-s", "w", "-b", "two", "--split", "below", "--ratio", "30", "--label", "files", "--focus=false", "--json", FSFlavor, `{"working_dir":"/"}`}, before: fresh, check: sessions},
		{args: []string{"block", "new", "-s", "w", "--split=left", DialFlavor, "-"}, stdin: `{"host":"127.0.0.1","port":9}`, before: fresh, check: sessions},
		{args: []string{"block", "new", "--json", DialFlavor, `{"host":"127.0.0.1","port":9}`}, before: fresh, env: in("three"), check: sessions},
		{args: []string{"block", "move", "-s", "w", "one", "below", "two"}, before: fresh, check: sessions},
		{args: []string{"block", "swap", "-s", "w", "one", "three"}, before: fresh, check: sessions},
	}
	return cases
}

// noServerResourceCases are unit 2.3's commands where no server listens.
var noServerResourceCases = []cliCase{
	{args: []string{"session", "ls"}},
	{args: []string{"session", "move", "--index", "0"}},
	{args: []string{"window", "ls"}},
	{args: []string{"window", "ls", "-A", "--json"}},
	{args: []string{"block", "ls"}},
	{args: []string{"block", "types"}},
	{args: []string{"block", "call", "size", "notjson"}},
	{args: []string{"block", "new", "x"}},
	{args: []string{"client", "ls"}},
	{args: []string{"client", "inspect"}},
}
