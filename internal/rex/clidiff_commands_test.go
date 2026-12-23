//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// keptLabels are the sessions commandCases leave be: those the cases
// before them made, and big.
var keptLabels = []string{"a", "abc", "big"}

// catForever is a command that reads what it is given, printing nothing,
// so that a block shows only the terminal's echo of what was typed, and
// outlives the keys that end programs, as ctrl+c and ctrl+d, which keep
// the echo of keys the server has not yet read. It prints > once it is
// ready.
var catForever = standin("print", ">", "discard")

// scratch ends every session but the kept ones, and makes w afresh: a
// first window with blocks one and two side by side, one focused, and a
// second window with block three, each ready for keys. It returns w's ID
// and its blocks' IDs by label.
func scratch(t *testing.T, c *Client) (string, map[string]string) {
	t.Helper()
	var list struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	must(t, c, "session.list", map[string]any{}, &list)
	for _, s := range list.Sessions {
		if !slices.Contains(keptLabels, s.Label) {
			must(t, c, "session.attach", map[string]any{"session_id": s.ID}, nil)
			must(t, c, "session.destroy", map[string]any{"session_id": s.ID}, nil)
		}
	}
	block := func(label string) *LayoutNode {
		return &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: label, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: catForever}}}
	}
	var out struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	must(t, c, "session.create", map[string]any{"label": "w", "initial_windows": []map[string]any{
		{"window_label": "first", "layout": &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.5, Before: block("one"), After: block("two")}}},
		{"window_label": "second", "layout": block("three")},
	}}, &out)
	blocks := map[string]string{"one": out.Windows[0].BlockIDs[0], "two": out.Windows[0].BlockIDs[1], "three": out.Windows[1].BlockIDs[0]}
	must(t, c, "session.attach", map[string]any{"session_id": out.ID}, nil)
	must(t, c, "session.focus_block", map[string]any{"session_id": out.ID, "block_id": blocks["one"]}, nil)
	for _, b := range blocks {
		var screen struct {
			Content string `json:"content"`
		}
		for deadline := time.Now().Add(5 * time.Second); !strings.Contains(screen.Content, ">"); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("w's blocks did not start")
			}
			must(t, c, "block.method", map[string]any{"session_id": out.ID, "block_id": b, "method": "format", "args": map[string]any{}}, &screen)
		}
	}
	return out.ID, blocks
}

// screen is a block's text, once what was typed before the call has
// reached it: it types a mark and waits for it.
func screen(t *testing.T, c *Client, session, block string) string {
	t.Helper()
	must(t, c, "session.attach", map[string]any{"session_id": session}, nil)
	must(t, c, "block.method", map[string]any{"session_id": session, "block_id": block, "method": "write", "args": map[string]any{"data": "#"}}, nil)
	var out struct {
		Content string `json:"content"`
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, "block.method", map[string]any{"session_id": session, "block_id": block, "method": "format", "args": map[string]any{"trim": true}}, &out)
		if strings.HasSuffix(strings.TrimRight(out.Content, "\n"), "#") {
			break
		}
	}
	return out.Content
}

// printed is the text of the first block of the session no kept one,
// once it shows a ], as the commands that print what they were given end
// with.
func printed(t *testing.T, c *Client) string {
	t.Helper()
	var list struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	must(t, c, "session.list", map[string]any{}, &list)
	for _, s := range list.Sessions {
		if s.Label == "w" || slices.Contains(keptLabels, s.Label) {
			continue
		}
		var v SessionView
		must(t, c, "session.attach", map[string]any{"session_id": s.ID}, nil)
		must(t, c, "session.view", map[string]any{"session_id": s.ID}, &v)
		var out struct {
			Content string `json:"content"`
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !strings.Contains(out.Content, "]"); time.Sleep(20 * time.Millisecond) {
			must(t, c, "block.method", map[string]any{"session_id": s.ID, "block_id": v.Windows[0].Layers[0].Blocks[0].BlockID, "method": "format", "args": map[string]any{"trim": true}}, &out)
		}
		return s.Label + ": " + strings.TrimSpace(out.Content)
	}
	return "no session"
}

// sessions draws every session but the kept ones: its windows, the
// active one starred, each with its layout of blocks by label, the
// focused block and the zoomed one.
func sessions(t *testing.T, c *Client) string {
	t.Helper()
	var list struct {
		Sessions []struct {
			ID    string `json:"session_id"`
			Label string `json:"label"`
		} `json:"sessions"`
	}
	must(t, c, "session.list", map[string]any{}, &list)
	var b strings.Builder
	for _, s := range list.Sessions {
		if slices.Contains(keptLabels, s.Label) {
			continue
		}
		var v SessionView
		must(t, c, "session.attach", map[string]any{"session_id": s.ID}, nil)
		must(t, c, "session.view", map[string]any{"session_id": s.ID}, &v)
		fmt.Fprintf(&b, "%s:", s.Label)
		for _, w := range v.Windows {
			labels := map[ID]string{}
			for _, bl := range w.Layers[0].Blocks {
				labels[bl.BlockID] = cmpOr(bl.Label, "-")
				if strings.HasPrefix(bl.Label, "Block ") {
					// One the server made from the block's ID.
					labels[bl.BlockID] = "<made up>"
				}
			}
			active := ""
			if w.WindowID == v.ActiveWindowID {
				active = "*"
			}
			label := w.Label
			if strings.HasPrefix(label, "Window ") {
				label = "-"
			}
			fmt.Fprintf(&b, " [%s%s %s focus=%s zoom=%s]", active, label, drawNode(w.Layers[0].Layout, labels), labels[w.FocusedBlockID], labels[w.TiledZoomedBlockID])
		}
		b.WriteString("\n")
	}
	return b.String()
}

func cmpOr(s, or string) string {
	if s == "" {
		return or
	}
	return s
}

// drawNode draws a layout: a block by its label, a split as (before
// h|v ratio after).
func drawNode(n *ViewNode, labels map[ID]string) string {
	switch {
	case n == nil:
		return "none"
	case n.Split != nil:
		return fmt.Sprintf("(%s %.1s%.2f %s)", drawNode(n.Split.Before, labels), n.Split.Direction, n.Split.Ratio, drawNode(n.Split.After, labels))
	}
	return labels[n.BlockID]
}

// commandCases are unit 2.2's cases: new, run, split, send, send-key,
// capture, focus, zoom, move, swap and resize. Each that changes
// anything starts from a fresh w, made by scratch, and is checked by what
// it left behind.
func commandCases() []cliCase {
	var w struct {
		session string
		blocks  map[string]string
	}
	fresh := func(t *testing.T, c *Client) { w.session, w.blocks = scratch(t, c) }
	inOne := func() []string { return []string{"REX_BLOCK=" + w.blocks["one"]} }
	typed := func(t *testing.T, c *Client) string {
		var out []string
		for _, l := range []string{"one", "two", "three"} {
			out = append(out, l+": "+screen(t, c, w.session, w.blocks[l]))
		}
		return strings.Join(out, "\n")
	}
	hello := func(t *testing.T, c *Client) {
		fresh(t, c)
		must(t, c, "block.method", map[string]any{"session_id": w.session, "block_id": w.blocks["one"], "method": "write", "args": map[string]any{"data": "hello there\nwrapped " + strings.Repeat("x", 100)}}, nil)
		screen(t, c, w.session, w.blocks["one"])
	}
	// bytes adds to a fresh w a window of two blocks that show each byte
	// they read, as cat -v does: raw, and paste, which has bracketed paste on.
	bytes := func(t *testing.T, c *Client) {
		fresh(t, c)
		shows := func(label, modes string) *LayoutNode {
			return &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: label, Options: &BlockOptions{Shell: "none", Login: new(bool),
				Command: standin("raw", "print", modes+">", "catv")}}}
		}
		var out newWindowOut
		must(t, c, "session.new_window", map[string]any{"session_id": w.session, "layout": &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.5,
			Before: shows("raw", ""), After: shows("paste", "\x1b[?2004h")}}}, &out)
		w.blocks["raw"], w.blocks["paste"] = string(out.BlockIDs[0]), string(out.BlockIDs[1])
		for _, b := range out.BlockIDs {
			var shown struct {
				Content string `json:"content"`
			}
			for deadline := time.Now().Add(5 * time.Second); !strings.Contains(shown.Content, ">"); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the blocks that show bytes did not start")
				}
				must(t, c, "block.method", map[string]any{"session_id": w.session, "block_id": b, "method": "format", "args": map[string]any{}}, &shown)
			}
		}
	}
	shown := func(t *testing.T, c *Client) string {
		return "raw: " + screen(t, c, w.session, w.blocks["raw"]) + "\npaste: " + screen(t, c, w.session, w.blocks["paste"])
	}
	// silent has an audio block, which takes a key and does nothing, in the
	// place of one.
	silent := func(t *testing.T, c *Client) {
		fresh(t, c)
		var out newBlockOut
		must(t, c, "session.new_block", map[string]any{"session_id": w.session, "flavor": "com.superlogical.audio.speaker"}, &out)
		w.blocks["one"] = string(out.BlockID)
		must(t, c, "client.key", map[string]any{"session_id": w.session, "block_id": out.BlockID, "key": map[string]any{"key": "a", "action": "press"}}, nil)
	}
	cat := append([]string{"--shell=none", "--"}, catCmd...)
	with := func(args ...string) []string { return append(args, cat...) }
	steps := func(steps []string, args ...string) []string {
		return append(append(args, "--shell=none", "--"), standin(steps...)...)
	}
	cases := []cliCase{
		// Bad command lines, which end before anything connects.
		{args: []string{"new", "x", "y", "--shell=none"}},
		{args: with("new", "--env", "=x")},
		{args: with("new", "--env", "")},
		{args: with("new", "--interactive")},
		{args: []string{"new", "--interactive", "--shell=none"}},
		{args: []string{"run", "-s", "w", "--shell=none"}},
		{args: []string{"run", "-s", "w", "--shell=none", "--"}},
		{args: with("run", "x")},
		{args: with("run", "--split", "diag")},
		{args: with("run", "--split", "RIGHT")},
		{args: with("run", "--split", "left", "--ratio", "0")},
		{args: with("run", "--split", "left", "--ratio", "100")},
		{args: with("run", "--ratio", "30")},
		{args: with("run", "-w", "1")},
		{args: with("run", "-b", "one")},
		{args: []string{"split", "x", "--shell=none"}},
		{args: []string{"new", "--shell=none"}},
		{args: []string{"split", "--shell=none"}},
		{args: with("split", "--ratio", "30.5")},
		{args: with("split", "--split", "")},
		{args: []string{"send", "a", "b"}},
		{args: []string{"send"}},
		{args: []string{"send", ""}},
		{args: []string{"send", "--submit", ""}},
		{args: []string{"capture", "extra"}},
		{args: []string{"capture", "--format=bad"}},
		{args: []string{"capture", "--format", "TEXT"}},
		{args: []string{"send-key"}},
		{args: []string{"send-key", "--action", "bad", "a"}},
		{args: []string{"send-key", "--action", "PRESS", "a"}},
		{args: []string{"send-key", "bogus"}},
		{args: []string{"send-key", "a", "!"}},
		{args: []string{"send-key", "é"}},
		{args: []string{"send-key", " "}},
		{args: []string{"send-key", "ctrl"}},
		{args: []string{"send-key", "ctrl+shift"}},
		{args: []string{"send-key", "ctrl+"}},
		{args: []string{"send-key", "+a"}},
		{args: []string{"send-key", "a+b"}},
		{args: []string{"send-key", "a+hyper"}},
		{args: []string{"send-key", "hyper+a"}},
		{args: []string{"send-key", "++"}},
		{args: []string{"send-key", "+++"}},
		{args: []string{"send-key", "a++"}},
		{args: []string{"send-key", "ctrl+++"}},
		{args: []string{"send-key", "[+]"}},
		{args: []string{"send-key", "[]"}},
		{args: []string{"send-key", "a]"}},
		{args: []string{"send-key", "[KeyA]x"}},
		{args: []string{"send-key", "[Fn]"}},
		{args: []string{"send-key", "[key_a]"}},
		{args: []string{"send-key", "arrow_left"}},
		{args: []string{"send-key", "return"}},
		{args: []string{"focus"}},
		{args: []string{"focus", "a", "b"}},
		{args: []string{"focus", "-w", "1", "left"}},
		{args: []string{"focus", "-w", "1", "next"}},
		{args: []string{"zoom", "a", "b"}},
		{args: []string{"zoom", "x", "-b", "y"}},
		{args: []string{"zoom", "--on", "--off"}},
		{args: []string{"move", "x"}},
		{args: []string{"move", "a", "b", "c", "d"}},
		{args: []string{"move", "x", "diag", "y"}},
		{args: []string{"move", "--ratio", "0", "x", "diag", "y"}},
		{args: []string{"move", "x", "right", "y", "--ratio", "0"}},
		{args: []string{"swap", "x"}},
		{args: []string{"resize"}},
		{args: []string{"resize", "x", "y"}},
		{args: []string{"resize", "-s", "w"}},

		// new
		{args: with("new", "n1", "--window", "win"), before: fresh, check: sessions},
		{args: with("new", "--json", "n2"), before: fresh, check: sessions},
		// Without a label the server makes one up, which differs.
		{args: with("new"), before: fresh},
		{args: []string{"new", "n3", "-c", testWork, "--env", "FOO=bar", "--env", "HOME", "--env", "NOPE_UNSET", "--env", "A=1", "--env", "A=2,B=3",
			"--shell=none", "--", standinBin, "print", "[", "printenv", "FOO", "print", "|", "pwd", "print", "|", "printenv", "HOME", "print", "|", "printenv", "NOPE_UNSET",
			"print", "|", "printenv", "A", "print", "]", "cat"}, before: fresh, check: printed},
		{args: steps([]string{"exit", "0"}, "new", "n4", "--keep-open"), before: fresh, check: sessions},
		// A --shell other than none starts a login program, which in Rex
		// reads the account's own startup files: the tests run none.
		{args: with("new", "n7", "--shell", ""), before: fresh, check: sessions},
		{args: []string{"new", "--shell=none", "--", "/nonexistent/program"}, before: fresh, check: sessions},

		// run
		{args: with("run", "-s", "w"), before: fresh, check: sessions},
		{args: with("run", "-s", "w", "--label", "lb", "--focus=false", "--json"), before: fresh, check: sessions},
		{args: with("run", "-s", "w", "--split", "below", "--ratio", "30"), before: fresh, check: sessions},
		{args: with("run", "-s", "w", "-w", "2", "--split", "left", "--json"), before: fresh, check: sessions},
		{args: with("run", "-s", "w", "-b", "two", "--split", "above", "--ratio", "20", "--focus=false"), before: fresh, check: sessions},
		{args: with("run", "-s", "nosuch"), before: fresh},
		{args: with("run"), before: fresh, env: inOne, check: sessions},
		{args: with("run"), before: fresh},
		{args: steps([]string{"exit", "3"}, "run", "-s", "w", "--wait"), before: fresh},
		{args: steps([]string{"exit", "0"}, "run", "-s", "w", "--wait", "--json"), before: fresh},
		{args: steps([]string{"exit", "5"}, "run", "-s", "w", "--wait", "--keep-open"), before: fresh},
		{args: steps([]string{"kill"}, "run", "-s", "w", "--wait"), before: fresh},
		{args: steps([]string{"exit", "130"}, "run", "-s", "w", "--wait"), before: fresh},
		{args: steps([]string{"sleep", "0.3", "exit", "2"}, "run", "-s", "w", "--wait", "--split", "below"), before: fresh},
		{args: []string{"run", "-s", "w", "--shell=none", "--", "/nonexistent/program"}, before: fresh, check: sessions},

		// split
		{args: with("split", "-s", "w"), before: fresh, check: sessions},
		{args: with("split", "-s", "w", "--json", "--label", "sp", "--split", "below", "--ratio", "25"), before: fresh, check: sessions},
		{args: with("split", "-s", "w", "-w", "2", "--focus=false"), before: fresh, check: sessions},
		{args: with("split", "-s", "w", "-b", "two", "--split", "left"), before: fresh, check: sessions},
		{args: with("split", "-s", "w", "-b", "nosuch"), before: fresh},
		{args: with("split"), before: fresh, env: inOne, check: sessions},
		{args: steps([]string{"exit", "4"}, "split", "-s", "w", "--wait"), before: fresh},

		// send
		{args: []string{"send", "-s", "w", "hello"}, before: fresh, check: typed},
		{args: []string{"send", "-s", "w", "-b", "two", "there\n"}, before: fresh, check: typed},
		{args: []string{"send", "-s", "w", "-w", "2", "x"}, before: fresh, check: typed},
		{args: []string{"send", "hi"}, before: fresh, env: inOne, check: typed},
		{args: []string{"send", "-s", "w"}, stdin: "piped\nin", before: fresh, check: typed},
		{args: []string{"send", "-s", "w", "-b", "nosuch", "hi"}, before: fresh},
		{args: []string{"send", "hi"}, before: fresh},
		{args: []string{"send", "-s", "w", "-b", "raw", "--submit", "hi\r\n"}, before: bytes, check: shown},
		{args: []string{"send", "-s", "w", "-b", "paste", "--submit", "two\nlines\n"}, before: bytes, check: shown},
		{args: []string{"send", "-s", "w", "-b", "raw", "--submit"}, stdin: "piped line\n", before: bytes, check: shown},
		{args: []string{"send", "-s", "w", "-b", "paste", "--submit"}, stdin: "piped\r\n", before: bytes, check: shown},

		// send-key
		{args: []string{"send-key", "-s", "w", "a", "A", "shift+a", "space", "[Slash]", "1", "/", "shift+1", "[", "]", `\`, ";", "'", ",", ".", "`", "-", "=",
			"plus", "shift+plus", "+", "bracketleft", "shift+bracketright", "[KeyA]", "shift+[Digit1]", "[Space]", "Z", "shift+Z", "enter"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "ctrl+a", "control+b", "alt+x", "opt+y", "super+k", "cmd+l", "ctrl+shift+a", "ctrl++", "escape", "esc", "up", "shift+left",
			"backspace", "delete", "home", "end", "pageup", "page_down", "insert", "tab", "shift+tab", "f1", "F12", " ctrl + c ", "a+ctrl", "[Numpad1]", "[NumpadEnter]",
			"[CapsLock]", "[IntlBackslash]", "[Pause]", "ctrl+[KeyQ]", "Enter"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "--action", "press", "b"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "--action", "release", "b"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "--action", "repeat", "c"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "-b", "three", "x"}, before: fresh, check: typed},
		{args: []string{"send-key", "-s", "w", "-b", "nosuch", "a"}, before: fresh},
		{args: []string{"send-key", "enter"}, before: fresh, env: inOne, check: typed},

		// capture
		{args: []string{"capture", "-s", "w"}, before: hello},
		{args: []string{"capture", "-s", "w", "--trim"}},
		{args: []string{"capture", "-s", "w", "--unwrap", "--trim"}},
		{args: []string{"capture", "-s", "w", "--format=html", "--trim"}},
		{args: []string{"capture", "-s", "w", "--format", "vt"}},
		{args: []string{"capture", "-s", "w", "-b", "two"}},
		{args: []string{"capture", "-s", "w", "-w", "second"}},
		{args: []string{"capture", "-b", "nosuch"}},
		{args: []string{"capture"}, env: inOne},
		{args: []string{"capture"}},
		{args: []string{"capture", "-s", "big"}},
		{args: []string{"capture", "-s", "big", "--trim", "--format=html"}},

		// focus
		{args: []string{"focus", "-s", "w", "two"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "2"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "second"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "three"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "right"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "left"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "left", "--wrap"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "next"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "prev", "--wrap"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "up"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "down"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "-w", "1", "two"}, before: fresh, check: sessions},
		{args: []string{"focus", "-s", "w", "-w", "1", "2"}, before: fresh},
		{args: []string{"focus", "-s", "w", "nosuch"}, before: fresh},
		{args: []string{"focus", "-s", "w", "LEFT"}, before: fresh},
		{args: []string{"focus", "-s", "nosuch", "left"}, before: fresh},
		{args: []string{"focus", "right"}, before: fresh, env: inOne, check: sessions},
		{args: []string{"focus", "right"}, before: fresh},

		// zoom
		{args: []string{"zoom", "-s", "w"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "--on"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "--off"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "--on=false"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "two", "--on"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "-b", "two"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "-w", "2"}, before: fresh, check: sessions},
		{args: []string{"zoom", "-s", "w", "nosuch"}, before: fresh},
		{args: []string{"zoom"}, before: fresh, env: inOne, check: sessions},

		// move
		{args: []string{"move", "-s", "w", "one", "below", "two"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "one", "left", "two", "--ratio", "30"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "below", "two", "--ratio", "70"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "three", "above", "one"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "one", "right", "three"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "-w", "1", "two", "below", "one"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "one", "right", "one"}, before: fresh, check: sessions},
		{args: []string{"move", "-s", "w", "left", "left"}, before: fresh},
		{args: []string{"move", "-s", "w", "one", "below", "nosuch"}, before: fresh},
		{args: []string{"move", "one", "below", "bigblock"}, before: fresh},

		// swap
		{args: []string{"swap", "-s", "w", "one", "two"}, before: fresh, check: sessions},
		{args: []string{"swap", "-s", "w", "one", "three"}, before: fresh, check: sessions},
		{args: []string{"swap", "-s", "w", "-w", "1", "two", "one"}, before: fresh, check: sessions},
		{args: []string{"swap", "-s", "w", "one", "nosuch"}, before: fresh},
		{args: []string{"swap", "-s", "w", "one", "one"}, before: fresh, check: sessions},
		{args: []string{"swap", "one", "bigblock"}, before: fresh},

		// resize, which Rex has not made either
		{args: []string{"resize", "one"}, before: fresh},

		// A block that has no terminal.
		{args: []string{"capture"}, before: silent, env: inOne, stderr: true},
		{args: []string{"send", "x"}, env: inOne, stderr: true},
		{args: []string{"send", "--submit", "x"}, env: inOne, stderr: true},
		{args: []string{"send-key", "a"}, env: inOne, stderr: true},
	}
	// big, made once, holds more than one reply carries.
	cases[0].setup = bigSession
	return cases
}

// noServerCommandCases are unit 2.2's commands where no server listens.
var noServerCommandCases = []cliCase{
	{args: []string{"new", "--shell=none", "--", "x"}},
	{args: []string{"run", "--shell=none", "--", "x"}},
	{args: []string{"split", "--shell=none", "--", "x"}},
	{args: []string{"send", "x"}},
	{args: []string{"send-key", "a"}},
	{args: []string{"send-key", "bogus"}},
	{args: []string{"capture"}},
	{args: []string{"capture", "--format=bad"}},
	{args: []string{"focus", "left"}},
	{args: []string{"focus", "x"}},
	{args: []string{"zoom"}},
	{args: []string{"move", "a", "b"}},
	{args: []string{"move", "x", "diag", "y"}},
	{args: []string{"swap", "a", "b"}},
	{args: []string{"resize"}},
}

// bigSession makes big, whose one block, bigblock, holds more than one
// reply carries.
func bigSession(t *testing.T, c *Client) {
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: "bigblock", Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("seq", "20000", "70", "cat")}}}
	var out struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	must(t, c, "session.create", map[string]any{"label": "big", "initial_windows": []map[string]any{{"layout": layout}}}, &out)
	must(t, c, "session.attach", map[string]any{"session_id": out.ID}, nil)
	// The end of its output, which is longer than one reply.
	var part struct {
		ID    uint64 `json:"id"`
		Total int    `json:"total"`
		Data  string `json:"data"`
	}
	for deadline := time.Now().Add(10 * time.Second); !strings.HasSuffix(strings.TrimSpace(part.Data), "0020000"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("big's program did not finish: %q", part.Data)
		}
		args := map[string]any{"session_id": out.ID, "block_id": out.Windows[0].BlockIDs[0], "method": "format", "args": map[string]any{"max_bytes": 1024}}
		part.ID = 0
		must(t, c, "block.method", args, &part)
		if part.ID != 0 {
			args["method"], args["args"] = "blob_read", map[string]any{"id": part.ID, "offset": max(0, part.Total-64)}
			must(t, c, "block.method", args, &part)
		}
	}
}
