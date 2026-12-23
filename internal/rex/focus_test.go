//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"testing"
)

// focusCalls calls methods on a session, returning the focused block of
// its active window after each.
func focusCalls(t *testing.T, c *Client, sid string, calls ...[]any) []string {
	t.Helper()
	var out []string
	for _, call := range calls {
		params := map[string]any{"session_id": sid}
		for i := 1; i < len(call); i += 2 {
			params[call[i].(string)] = call[i+1]
		}
		must(t, c, call[0].(string), params, nil)
		var v SessionView
		must(t, c, "session.view", map[string]any{"session_id": sid}, &v)
		i := slices.IndexFunc(v.Windows, func(w WindowView) bool { return w.WindowID == v.ActiveWindowID })
		out = append(out, string(v.Windows[i].FocusedBlockID))
	}
	return out
}

// TestFocusDirection checks that the focus moves to the nearest block
// on screen that way, and from the other edge only with wrap.
func TestFocusDirection(t *testing.T) {
	// given
	// ... a window of a block left of two others, one above the other, the left one focused
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	right := &LayoutNode{Split: &LayoutSplit{Direction: "vertical", Before: shellBlock(), After: shellBlock()}}
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Before: shellBlock(), After: right}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	left, top, bottom := blocks[0], blocks[1], blocks[2]

	// when
	// ... the focus moves right, down, left, left again without wrap, then with it
	got := focusCalls(t, c, sid,
		[]any{"session.focus_direction", "direction", "right"},
		[]any{"session.focus_direction", "direction", "down"},
		[]any{"session.focus_direction", "direction", "left"},
		[]any{"session.focus_direction", "direction", "left"},
		[]any{"session.focus_direction", "direction", "left", "wrap", true},
	)
	bad := codeOf(c, "session.focus_direction", map[string]any{"session_id": sid, "direction": "sideways"})

	// then
	// ... it went to the block on the right, the one below it, back left, stayed, then wrapped to the right side, to the block the focus was on last
	if want := []string{top, bottom, left, left, bottom}; !slices.Equal(got, want) || bad != CodeBadRequest {
		t.Errorf("focus %v, want %v; a bad direction %q", got, want, bad)
	}
}

// TestFocusOrder checks the focus moving to the next and previous block
// of the active window, and the active window to the next and previous
// one, wrapping only when asked.
func TestFocusOrder(t *testing.T) {
	// given
	// ... a session of a window of two blocks, the first focused, then a window of one, and a session with no window
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Before: shellBlock(), After: shellBlock()}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var w2 newWindowOut
	must(t, c, "session.new_window", map[string]any{"session_id": sid, "layout": shellBlock(), "focus": false}, &w2)
	var empty struct {
		ID string `json:"session_id"`
	}
	must(t, c, "session.create", map[string]any{}, &empty)
	must(t, c, "session.attach", map[string]any{"session_id": empty.ID}, nil)
	a, b, other := blocks[0], blocks[1], string(w2.BlockIDs[0])

	// when
	// ... the focus steps through the blocks and the windows, with and without wrap
	got := focusCalls(t, c, sid,
		[]any{"session.focus_next_pane"},
		[]any{"session.focus_next_pane"},
		[]any{"session.focus_next_pane", "wrap", true},
		[]any{"session.focus_previous_pane", "wrap", true},
		[]any{"session.focus_next_window"},
		[]any{"session.focus_next_window"},
		[]any{"session.focus_previous_window"},
		[]any{"session.focus_previous_window"},
		[]any{"session.focus_previous_window", "wrap", true},
	)
	none := codeOf(c, "session.focus_next_pane", map[string]any{"session_id": empty.ID})

	// then
	// ... each step went one way, stopped at the ends, and wrapped when asked; a session with no window has nothing to focus
	if want := []string{b, b, a, b, other, other, b, b, other}; !slices.Equal(got, want) || none != CodeConflict {
		t.Errorf("focus %v, want %v; with no window %q", got, want, none)
	}
}

// TestFocusHistory checks that focus_history.reverse steps back through
// where the focus has been, on with the cursor, and within the filters.
func TestFocusHistory(t *testing.T) {
	// given
	// ... a window of two blocks and a window of one, focused in turn
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Before: shellBlock(), After: shellBlock()}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var w2 newWindowOut
	must(t, c, "session.new_window", map[string]any{"session_id": sid, "layout": shellBlock(), "focus": false}, &w2)
	a, b, other := blocks[0], blocks[1], string(w2.BlockIDs[0])
	focusCalls(t, c, sid, []any{"session.focus_block", "block_id", b}, []any{"session.focus_block", "block_id", other})
	var v SessionView
	must(t, c, "session.view", map[string]any{"session_id": sid}, &v)
	first := v.Windows[0].WindowID

	// when
	// ... it steps back, on from the cursor, back without one, and back outside the first window
	var back, on, again, outside reverseOut
	must(t, c, "focus_history.reverse", map[string]any{}, &back)
	must(t, c, "focus_history.reverse", map[string]any{"cursor": back.Cursor}, &on)
	must(t, c, "focus_history.reverse", map[string]any{}, &again)
	must(t, c, "focus_history.reverse", map[string]any{"not_window_id": first}, &outside)

	// then
	// ... it went back to b, on to a, back to b, and to the other window's block, each in its active window
	got := []string{back.BlockID, on.BlockID, again.BlockID, outside.BlockID}
	if want := []string{b, a, b, other}; !slices.Equal(got, want) || !back.Reversed || on.Cursor >= back.Cursor || back.WindowID != string(first) || outside.SessionID != sid {
		t.Errorf("reversed to %v, want %v: %+v %+v", got, want, back, outside)
	}
}
