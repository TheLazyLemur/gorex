//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// eventsCases are unit 2.4's cases of rex events, each interrupted once
// it has printed the events of what was done while it ran, and of
// commands that wait, interrupted.
func eventsCases() []cliCase {
	var e struct{ session, block string }
	// settled is a terminal whose program has started and been reported,
	// so that no process_changed of its comes while a command runs.
	// Its program sets the terminal's title to each line it reads.
	settled := func(t *testing.T, c *Client, session, label string) (string, string) {
		t.Helper()
		titles := []string{"/bin/sh", "-c", `stty -echo; while read l; do printf '\033]0;%s\007' "$l"; done`}
		layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Label: label, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: titles}}}
		var out struct {
			ID      string `json:"session_id"`
			Windows []struct {
				BlockIDs []string `json:"block_ids"`
			} `json:"initial_windows"`
		}
		must(t, c, "session.create", map[string]any{"label": session, "initial_windows": []map[string]any{{"layout": layout}}}, &out)
		must(t, c, "session.attach", map[string]any{"session_id": out.ID}, nil)
		block := out.Windows[0].BlockIDs[0]
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			var p struct {
				Foreground *struct {
					Name string `json:"name"`
				} `json:"foreground"`
			}
			must(t, c, "block.method", map[string]any{"session_id": out.ID, "block_id": block, "method": "process", "args": map[string]any{}}, &p)
			if p.Foreground != nil && p.Foreground.Name == "sh" || time.Now().After(deadline) {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
		return out.ID, block
	}
	setup := func(t *testing.T, c *Client) { e.session, e.block = settled(t, c, "e", "eb") }
	// done relabels e done, which every command shows last.
	done := func(t *testing.T, c *Client) {
		must(t, c, "session.set_label", map[string]any{"session_id": e.session, "label": "done"}, nil)
	}
	// sessions makes, renames, moves and ends a session, and has the
	// server read its configuration again.
	sessions := func(t *testing.T, c *Client) {
		var n struct {
			ID string `json:"session_id"`
		}
		must(t, c, "session.create", map[string]any{"label": "n"}, &n)
		must(t, c, "session.attach", map[string]any{"session_id": n.ID}, nil)
		must(t, c, "session.set_label", map[string]any{"session_id": n.ID, "label": "n2"}, nil)
		must(t, c, "session.move", map[string]any{"session_id": n.ID, "before_session_id": e.session}, nil)
		must(t, c, "server.config_reload", map[string]any{}, nil)
		must(t, c, "session.destroy", map[string]any{"session_id": n.ID}, nil)
	}
	// windows makes a window in e, renames it, owns and disowns its
	// block, and closes it, with no terminal starting: its program is
	// left to settle before the command starts.
	var w struct{ window, block string }
	windows := func(t *testing.T, c *Client) {
		must(t, c, "session.set_window_label", map[string]any{"session_id": e.session, "window_id": w.window, "label": "renamed"}, nil)
		must(t, c, "session.own_block", map[string]any{"session_id": e.session, "block_ids": []string{w.block}}, nil)
		must(t, c, "session.disown_block", map[string]any{"session_id": e.session, "block_ids": []string{w.block}}, nil)
		must(t, c, "session.focus_block", map[string]any{"session_id": e.session, "block_id": e.block}, nil)
		must(t, c, "block.close", map[string]any{"session_id": e.session, "block_id": w.block}, nil)
	}
	window := func(t *testing.T, c *Client) {
		var out struct {
			ID       string   `json:"window_id"`
			BlockIDs []string `json:"block_ids"`
		}
		layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/cat"}}}}
		must(t, c, "session.new_window", map[string]any{"session_id": e.session, "layout": layout}, &out)
		w.window, w.block = out.ID, out.BlockIDs[0]
		time.Sleep(500 * time.Millisecond)
	}
	// clients has a client join, take a label and leave, and has e's
	// terminal set its title.
	clients := func(t *testing.T, c *Client) {
		d, err := dialApp(c.hc)
		if err != nil {
			t.Fatal(err)
		}
		must(t, d, "client.set_label", map[string]any{"label": "tab"}, nil)
		id := d.ID
		d.Close()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var list clientListOut
			must(t, c, "client.list", map[string]any{}, &list)
			if !slices.ContainsFunc(list.Clients, func(l listedClient) bool { return l.ClientID == id }) {
				break
			}
		}
		// Its title_changed, heard here as the command hears it, comes
		// before what is done next.
		titled := make(chan struct{}, 1)
		c.OnEvent(func(ev Event) {
			if strings.Contains(string(ev.Payload), `"title_changed"`) {
				select {
				case titled <- struct{}{}:
				default:
				}
			}
		})
		defer c.OnEvent(nil)
		must(t, c, "block.method", map[string]any{"session_id": e.session, "block_id": e.block, "method": "write", "args": map[string]any{"data": "hello\n"}}, nil)
		select {
		case <-titled:
		case <-time.After(5 * time.Second):
			t.Error("e's terminal did not set its title")
		}
	}
	// reconnects has a client attached to e drop its connection, with no
	// close, and continue on a new one (story 85).
	reconnects := func(t *testing.T, c *Client) {
		d, err := dialApp(c.hc)
		if err != nil {
			t.Fatal(err)
		}
		must(t, d, "session.attach", map[string]any{"session_id": e.session}, nil)
		d.ws.CloseNow()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var list clientListOut
			must(t, c, "client.list", map[string]any{}, &list)
			if slices.ContainsFunc(list.Clients, func(l listedClient) bool { return l.ClientID == d.ID && l.ConnectionState == "lost" }) {
				break
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		back, err := sayHello(ctx, c.hc, socketBase, clientInfo{Kind: "app", Platform: platform(), Name: "GoRex", Version: Version}, d.token)
		if err != nil {
			t.Fatal(err)
		}
		must(t, back, "session.detach", map[string]any{"session_id": e.session}, nil)
		back.Close()
	}
	all := func(fs ...func(*testing.T, *Client)) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			for _, f := range fs {
				f(t, c)
			}
			done(t, c)
		}
	}
	relabel := func(t *testing.T, c *Client) {
		must(t, c, "session.set_label", map[string]any{"session_id": e.session, "label": "e"}, nil)
	}
	return []cliCase{
		{args: []string{"events"}, setup: setup, interrupted: true, during: all(sessions), until: "done"},
		{args: []string{"events", "--json"}, before: relabel, interrupted: true, during: all(sessions), until: "done"},
		{args: []string{"events"}, before: func(t *testing.T, c *Client) { relabel(t, c); window(t, c) }, interrupted: true, during: all(windows), until: "done"},
		{args: []string{"events", "--json"}, before: func(t *testing.T, c *Client) { relabel(t, c); window(t, c) }, interrupted: true, during: all(windows), until: "done"},
		{args: []string{"events", "--all"}, before: relabel, interrupted: true, during: all(sessions, clients), until: "done"},
		{args: []string{"events", "--all", "--json"}, before: relabel, interrupted: true, during: all(sessions, clients), until: "done"},
		{args: []string{"events", "-s", "e"}, before: relabel, interrupted: true, during: all(sessions, clients), until: "done"},
		{args: []string{"events", "-s", "e", "--json"}, before: relabel, interrupted: true, during: all(sessions, clients), until: "done"},
		{args: []string{"events", "-s", "e"}, before: relabel, interrupted: true, during: all(reconnects), until: "done"},
		{args: []string{"events", "-s", "e", "--json"}, before: relabel, interrupted: true, during: all(reconnects), until: "done"},
		{args: []string{"events", "-s", "nosuch"}},
		{args: []string{"events", "-s", "e", "--all"}},
		{args: []string{"events", "x"}},
		{args: []string{"wait", "eb"}, before: relabel, interrupted: true},
		{args: []string{"run", "-s", "e", "--wait", "--shell=none", "--", "/bin/cat"}, interrupted: true},
	}
}

// noServerEventsCases are rex events' cases where no server listens.
var noServerEventsCases = []cliCase{
	{args: []string{"events"}},
	{args: []string{"events", "--all", "-s", "x"}},
}
