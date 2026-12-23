//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"testing"
)

// placement returns where each block of a session is: its window, or
// detached.
func placement(t *testing.T, c *Client, sid string) map[string]string {
	t.Helper()
	var l listBlocksOut
	must(t, c, "session.list_blocks", map[string]any{"session_id": sid}, &l)
	out := map[string]string{}
	for _, b := range l.Blocks {
		out[string(b.BlockID)] = b.Placement + string(b.WindowID)
	}
	return out
}

// TestDetachedBlocks checks blocks in no window: a new block starts so,
// move_block places it, detach_block takes it out again, and block.close
// closes it, none of which a detached block shows in the view.
func TestDetachedBlocks(t *testing.T) {
	// given
	// ... a session with a window of one block
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	events := listen(c)
	var v SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &v)
	anchor, window := blocks[0], string(v.Windows[0].WindowID)

	// when
	// ... a block starts detached, is placed beside the window's, detached again, and closed
	var nb newBlockOut
	must(t, c, "session.new_block", map[string]any{"session_id": sid, "flavor": ShellFlavor, "options": map[string]any{"command": []string{testShell}}}, &nb)
	id := string(nb.BlockID)
	started := placement(t, c, sid)
	var moved moveBlockOut
	must(t, c, "session.move_block", map[string]any{"session_id": sid, "block_id": id, "anchor_block_id": anchor, "direction": "vertical"}, &moved)
	placed := placement(t, c, sid)
	var detached outRevision
	must(t, c, "session.detach_block", map[string]any{"session_id": sid, "block_id": anchor}, &detached)
	var after SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &after)
	var closed blockCloseOut
	must(t, c, "block.close", map[string]any{"session_id": sid, "block_id": anchor}, &closed)
	var gone struct {
		BlockID string `json:"block_id"`
	}
	events.next(t, "block_closed", &gone)

	// then
	// ... the new block was detached and named shell, the move split the anchor, the detach left the other block alone, and the close left the revision
	if started[id] != "detached" || nb.Revision != v.Revision || placed[id] != "placed"+window || moved.CreatedSplitID == "" || moved.RemovedSplitID != "" {
		t.Errorf("new %+v at %q, then %q, moved %+v", nb, started[id], placed[id], moved)
	}
	if layout := after.Windows[0].Layers[0].Layout; layout.BlockID != ID(id) || after.Windows[0].FocusedBlockID != ID(id) || placement(t, c, sid)[anchor] != "" || detached.Revision != after.Revision {
		t.Errorf("after the detach %+v", after.Windows[0])
	}
	if closed.Revision != after.Revision || gone.BlockID != anchor {
		t.Errorf("closed %+v, event for %s", closed, gone.BlockID)
	}
}

// TestMoveBlock checks moving a focused block to another window: the
// split it leaves goes, and the focus goes with it.
func TestMoveBlock(t *testing.T) {
	// given
	// ... a window of two blocks, the second focused and zoomed, and a window of one
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Before: shellBlock(), After: shellBlock()}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var w2 newWindowOut
	must(t, c, "session.new_window", map[string]any{"session_id": sid, "layout": shellBlock(), "focus": false}, &w2)
	must(t, c, "session.zoom_block", map[string]any{"session_id": sid, "block_id": blocks[1]}, nil)
	var before SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &before)

	// when
	// ... the focused block moves before the other window's
	var moved moveBlockOut
	must(t, c, "session.move_block", map[string]any{"session_id": sid, "block_id": blocks[1], "anchor_block_id": w2.BlockIDs[0], "side": "before"}, &moved)
	var after SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &after)
	same := codeOf(c, "session.move_block", map[string]any{"session_id": sid, "block_id": blocks[0], "anchor_block_id": blocks[0]})

	// then
	// ... the first window lost its split and zoom, the other window became the active one with the block on its left, focused
	w1, other := after.Windows[0], after.Windows[1]
	if moved.RemovedSplitID != before.Windows[0].Layers[0].Layout.Split.SplitID || w1.Layers[0].Layout.BlockID != ID(blocks[0]) || w1.TiledZoomedBlockID != "" {
		t.Errorf("moved %+v, first window %+v", moved, w1)
	}
	if after.ActiveWindowID != w2.WindowID || other.FocusedBlockID != ID(blocks[1]) || !slices.Equal(blocksOf(other), []string{blocks[1], string(w2.BlockIDs[0])}) || same != CodeBadRequest {
		t.Errorf("view %+v, other window %+v; moving beside itself %q", after, other, same)
	}
}

// TestSwapBlocks checks that two blocks swap places, the focus and the
// zoom going with the focused block.
func TestSwapBlocks(t *testing.T) {
	// given
	// ... a window of two blocks, the first focused and zoomed
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.3, Before: shellBlock(), After: shellBlock()}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	must(t, c, "session.zoom_block", map[string]any{"session_id": sid, "block_id": blocks[0]}, nil)
	var before SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &before)

	// when
	// ... they swap
	must(t, c, "session.swap_blocks", map[string]any{"session_id": sid, "block_id": blocks[1], "other_block_id": blocks[0]}, nil)
	var after SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &after)

	// then
	// ... the blocks changed places in the same split, the focus and zoom still on the first
	w := after.Windows[0]
	sp := w.Layers[0].Layout.Split
	if !slices.Equal(blocksOf(w), []string{blocks[1], blocks[0]}) || sp.SplitID != before.Windows[0].Layers[0].Layout.Split.SplitID || sp.Ratio != 0.3 {
		t.Errorf("layout %+v", sp)
	}
	if w.FocusedBlockID != ID(blocks[0]) || w.TiledZoomedBlockID != ID(blocks[0]) {
		t.Errorf("focus %s zoom %s", w.FocusedBlockID, w.TiledZoomedBlockID)
	}
}

// TestDescribeBlock checks that a block and the creators describe their
// methods, as the terminal has them.
func TestDescribeBlock(t *testing.T) {
	// given
	// ... a block
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... it is described, and the creators listed
	var d describeOut
	must(t, c, "session.describe_block", map[string]any{"session_id": sid, "block_id": blocks[0]}, &d)
	var cl creatorsOut
	must(t, c, "block_creator.list", map[string]any{}, &cl)
	missing := codeOf(c, "session.describe_block", map[string]any{"session_id": sid, "block_id": "block:00000000-0000-0000-0000-000000000000"})

	// then
	// ... both list the terminal's methods, the creators the audio blocks, the fs block, the onboarding block and the tunnel too, and a block not in the session is not found
	if d.Block.BlockID != ID(blocks[0]) || d.Block.Placement != "placed" || len(d.API.Methods) != len(terminalMethods()) || d.API.Methods["write"].InputSchema == nil {
		t.Errorf("described %+v", d)
	}
	if len(cl.Creators) != 5 || cl.Creators[0].Name != AudioCreator || cl.Creators[1].Name != FSCreator || cl.Creators[2].Name != OnboardingCreator || cl.Creators[4].Name != TunnelCreator || cl.Creators[3].Name != TerminalCreator || cl.Creators[3].Flavors[0].Flavor != ShellFlavor || len(cl.Creators[3].API.Methods) != len(terminalMethods()) || missing != CodeNotFound {
		t.Errorf("creators %+v; a missing block %q", cl, missing)
	}
}

// TestDestroy checks that destroying a session detaches its clients and
// closes its blocks, in Rex's order, after which it is gone.
func TestDestroy(t *testing.T) {
	// given
	// ... a session with a block, a client watching it
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, shellBlock())
	watcher := dial(t)
	var w attachOut
	must(t, watcher, "session.attach", map[string]any{"session_id": sid}, &w)
	events := listen(watcher)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... it is destroyed
	must(t, c, "session.destroy", map[string]any{"session_id": sid}, nil)
	var left clientEvent
	events.next(t, "client_disconnected", &left)
	var closed struct {
		BlockID string `json:"block_id"`
	}
	events.next(t, "block_closed", &closed)
	var list listOut
	must(t, c, "session.list", map[string]any{}, &list)

	// then
	// ... its block closed, its clients were detached, and it is no more
	if closed.BlockID != blocks[0] || left.ClientID == "" || len(list.Sessions) != 0 || codeOf(c, "session.view", map[string]any{"session_id": sid}) != CodeSessionNotFound {
		t.Errorf("closed %s, left %+v, sessions %+v", closed.BlockID, left, list)
	}
}

// TestMoveSession checks that session.move changes session.list's order.
func TestMoveSession(t *testing.T) {
	// given
	// ... three sessions
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var ids []string
	for range 3 {
		var s createOut
		must(t, c, "session.create", map[string]any{}, &s)
		ids = append(ids, s.SessionID)
	}
	must(t, c, "session.attach_all", map[string]any{"event_scope": "session"}, nil)

	// when
	// ... the last moves before the first, and the first to the end
	must(t, c, "session.move", map[string]any{"session_id": ids[2], "before_session_id": ids[0]}, nil)
	must(t, c, "session.move", map[string]any{"session_id": ids[0]}, nil)
	var list listOut
	must(t, c, "session.list", map[string]any{}, &list)
	self := codeOf(c, "session.move", map[string]any{"session_id": ids[1], "before_session_id": ids[1]})

	// then
	// ... the order is the new one, and a session cannot move before itself
	var got []string
	for _, s := range list.Sessions {
		got = append(got, s.SessionID)
	}
	if want := []string{ids[2], ids[1], ids[0]}; !slices.Equal(got, want) || self != CodeBadRequest {
		t.Errorf("order %v, want %v; before itself %q", got, want, self)
	}
}

// TestSessionHelp checks that session.help describes only the methods a
// session answers, with the server's help paths.
func TestSessionHelp(t *testing.T) {
	// given
	// ... a session
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, _ := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... its help is asked for
	var help sessionHelp
	must(t, c, "session.help", map[string]any{"session_id": sid}, &help)

	// then
	// ... it lists the session's methods, not the server's, and the block types
	names := make([]string, len(help.Methods))
	for i, m := range help.Methods {
		names[i] = m.Name
	}
	if names[0] != "block_creator.list" || !slices.Contains(names, "session.new_split") || slices.Contains(names, "session.list") || help.HTTP.HelpPath != "/api/help" || len(help.BlockTypes) != len(creators) {
		t.Errorf("help %v %+v", names, help.HTTP)
	}
}

// TestSplitKeepsZoom checks that a new split leaves a zoom, unless its
// block takes the focus.
func TestSplitKeepsZoom(t *testing.T) {
	// given
	// ... a zoomed block
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, shellBlock())
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	must(t, c, "session.zoom_block", map[string]any{"session_id": sid, "block_id": blocks[0]}, nil)
	split := func(focus bool) ID {
		must(t, c, "session.new_split", map[string]any{"session_id": sid, "anchor_id": blocks[0], "direction": "horizontal", "side": "after", "layout": shellBlock(), "focus": focus}, nil)
		var v SessionView
		must(t, c, "session.view", map[string]any{"session_id": sid}, &v)
		return v.Windows[0].TiledZoomedBlockID
	}

	// when
	// ... it is split without the focus, then with it
	kept, ended := split(false), split(true)

	// then
	// ... the zoom stayed, then ended
	if kept != ID(blocks[0]) || ended != "" {
		t.Errorf("zoom %q after a split, %q after a focused one", kept, ended)
	}
}
