//go:build darwin || freebsd || linux || windows

package rex

import (
	"math"
	"slices"
)

type wrapIn struct {
	inSession
	Wrap bool `json:"wrap,omitempty" jsonschema:"Whether to go on from the other end when there is no next one; false when left out."`
}

type focusDirectionIn struct {
	inSession
	Direction compass `json:"direction" jsonschema:"The way to move the focus from the focused block of the active window."`
	Wrap      bool    `json:"wrap,omitempty" jsonschema:"Whether to go on from the window's other edge when no block lies that way; false when left out."`
}

type reverseIn struct {
	SessionID    string `json:"session_id,omitempty" jsonschema:"Only go back to a block of this session, which the connection must be attached to."`
	NotSessionID string `json:"not_session_id,omitempty" jsonschema:"Only go back to a block of another session than this."`
	WindowID     string `json:"window_id,omitempty" jsonschema:"Only go back to a block of this window."`
	NotWindowID  string `json:"not_window_id,omitempty" jsonschema:"Only go back to a block of another window than this."`
	Cursor       uint64 `json:"cursor,omitempty" jsonschema:"The cursor of an earlier result, to step back on from there. Left out, from where the focus is now."`
}

type reverseOut struct {
	Reversed  bool   `json:"reversed" jsonschema:"Whether the focus moved; when false there was nowhere left to go back to, and the other fields are left out."`
	Cursor    uint64 `json:"cursor,omitempty" jsonschema:"The cursor to send next, to step back on."`
	SessionID string `json:"session_id,omitempty" jsonschema:"The session of the block the focus moved to."`
	WindowID  string `json:"window_id,omitempty" jsonschema:"The window of the block the focus moved to, now its session's active one."`
	BlockID   string `json:"block_id,omitempty" jsonschema:"The block the focus moved to."`
}

func focusMethods() []*method {
	ex := inSession{exSession}
	return []*method{
		def("session.focus_direction", "Move the focus to the nearest block left of, right of, above or below the focused one.", (*Server).sessionFocusDirection).
			example(focusDirectionIn{inSession: ex, Direction: "right", Wrap: true}, outRevision{Revision: 16}).
			note("The search starts from the focused block of the active window and goes by where the window's blocks are on screen, floating ones included.",
				"Focus moves to the nearest block that borders the focused block on that side. A block that only meets it at a corner doesn't count. With floating layers, a block can lie that way without bordering the focused block. Focus moves to such a block only when no block borders that side.",
				"When several blocks border that side, such as two blocks side by side above one wide block, the one the caller focused most recently wins. Moving down and back up returns to the block the caller started from, even if another user moved focus in between. The server keeps this history for each user. If the caller has focused none of those blocks, the one closest to the focused block's top-left corner wins. Between blocks that are still tied, the one in front wins.",
				"With no block that way the focus stays, and the call succeeds. Moving the focus ends a zoom as session.focus_block says.",
				"A session that does not exist fails with session_not_found; one with no windows, with conflict."),
		def("session.focus_next_pane", "Move the focus to the next block of the active window.", (*Server).sessionFocusNextPane).
			example(wrapIn{inSession: ex, Wrap: true}, outRevision{Revision: 17}).
			note("The blocks go in layout order, each split's before side ahead of its after side, the tiled layout's then each floating layer's, back to front, minimized ones aside.",
				"With no next block the focus stays, and the call succeeds. Moving the focus ends a zoom as session.focus_block says.",
				"A session that does not exist fails with session_not_found; one with no windows, with conflict."),
		def("session.focus_previous_pane", "Move the focus to the previous block of the active window.", (*Server).sessionFocusPreviousPane).
			example(wrapIn{inSession: ex, Wrap: true}, outRevision{Revision: 18}).
			note("The blocks go in layout order, each split's before side ahead of its after side, the tiled layout's then each floating layer's, back to front, minimized ones aside.",
				"With no previous block the focus stays, and the call succeeds. Moving the focus ends a zoom as session.focus_block says.",
				"A session that does not exist fails with session_not_found; one with no windows, with conflict."),
		def("session.focus_next_window", "Make the next window the active one.", (*Server).sessionFocusNextWindow).
			example(wrapIn{inSession: ex, Wrap: true}, outRevision{Revision: 19}).
			note("The windows go in the order of session.view's windows; each keeps its focused block.",
				"With no next window nothing changes, and the call succeeds.",
				"A session that does not exist fails with session_not_found; one with no windows, with conflict."),
		def("session.focus_previous_window", "Make the previous window the active one.", (*Server).sessionFocusPreviousWindow).
			example(wrapIn{inSession: ex, Wrap: true}, outRevision{Revision: 20}).
			note("The windows go in the order of session.view's windows; each keeps its focused block.",
				"With no previous window nothing changes, and the call succeeds.",
				"A session that does not exist fails with session_not_found; one with no windows, with conflict."),
		def("focus_history.reverse", "Step back through where the focus has been.", (*Server).focusHistoryReverse).
			example(reverseIn{Cursor: 41}, reverseOut{Reversed: true, Cursor: 40, SessionID: exSession, WindowID: exWindow, BlockID: exBlock}).
			note("Each call moves the focus to the latest block it had before the one it has, in any session, as the filters allow, and makes its window the active one. Send the result's cursor to step back further; without one, two calls go back and forth.",
				"Blocks closed or detached since are skipped. reversed is false when nothing is left to go back to."),
	}
}

// activeWindow returns a session's active window, failing with conflict
// when it has none.
func (s *Server) activeWindow(id string) (*rsession, *windowModel, error) {
	rs, err := s.rsession(id)
	if err != nil {
		return nil, nil, err
	}
	w, err := rs.windowOrActive("")
	return rs, w, err
}

// moveFocus focuses a block of the active window, when there is one.
func (s *Server) moveFocus(rs *rsession, w *windowModel, id string) outRevision {
	if id != "" && rs.focus(w, id) {
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}
}

func (s *Server) sessionFocusDirection(_ *ctrl, in focusDirectionIn) (outRevision, error) {
	if !slices.Contains([]compass{"left", "right", "up", "down"}, in.Direction) {
		return outRevision{}, apiErr(CodeBadRequest, "direction must be left, right, up or down")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, w, err := s.activeWindow(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	return s.moveFocus(rs, w, nearest(rs, w, string(in.Direction), in.Wrap)), nil
}

// nearest returns the block of a window next to its focused one in a
// direction, by where they are on screen, minimized layers aside, or
// none. Of the blocks that lie beside part of it, wholly on that side,
// those at the least gap compete: the one the session's focus was on
// last wins, then the one whose top-left corner is nearest the focused
// block's, then the one in front. When none lies beside it, of those
// wholly on that side the one whose top-left corner is nearest wins, then
// the one in front. With wrap, a search that finds none starts again from
// beyond the window's other edge.
//
// shortcut: the history is the session's, not the caller's, as in focusHistoryReverse; tell principals apart once remote clients come (phase 6).
func nearest(rs *rsession, w *windowModel, dir string, wrap bool) string {
	rects := map[string][4]float64{}
	var order []string
	var walk func(n *LayoutNode, r [4]float64)
	walk = func(n *LayoutNode, r [4]float64) {
		switch {
		case n == nil:
		case n.Block != nil:
			rects[n.Block.ID] = r
			order = append(order, n.Block.ID)
		default:
			before, after := splitRect(n.Split, r)
			walk(n.Split.Before, before)
			walk(n.Split.After, after)
		}
	}
	walk(w.Layout, [4]float64{0, 0, 1, 1})
	for _, f := range w.Floats {
		if !f.Minimized {
			walk(f.Layout, f.Bounds)
		}
	}
	// Front to back, as the first of two as near wins: a front layer's blocks,
	// and of one layer's the later in layout order.
	slices.Reverse(order)
	from := rects[w.Focus]
	// axis is the coordinate the direction moves along, sign which way.
	axis, sign := 0, 1.0
	switch dir {
	case "left":
		sign = -1
	case "up":
		axis, sign = 1, -1
	case "down":
		axis = 1
	}
	other := 1 - axis
	const eps = 1e-9
	// corner is the one of the blocks closest to the focused block's top-left
	// corner, the first in front of the others as close.
	corner := func(ids []string, from [4]float64) string {
		best, bestDist := "", 8.0
		for _, id := range ids {
			r := rects[id]
			if d := math.Hypot(r[0]-from[0], r[1]-from[1]); d < bestDist-eps {
				best, bestDist = id, d
			}
		}
		return best
	}
	search := func(from [4]float64) string {
		// The blocks at the least gap from the focused one, of those that lie
		// beside part of it, or, when none does, all those wholly on that side.
		var near, apart []string
		nearGap := 2.0
		for _, id := range order {
			r := rects[id]
			// The gap from the focused block's edge to the block's near one.
			gap := r[axis] - (from[axis] + from[axis+2])
			if sign < 0 {
				gap = from[axis] - (r[axis] + r[axis+2])
			}
			overlap := min(from[other]+from[other+2], r[other]+r[other+2]) - max(from[other], r[other])
			switch {
			case id == w.Focus || gap < -eps:
			case overlap < eps:
				apart = append(apart, id)
			case gap < nearGap-eps:
				near, nearGap = []string{id}, gap
			case gap <= nearGap+eps:
				near = append(near, id)
			}
		}
		if len(near) == 0 {
			return corner(apart, from)
		}
		// The one the caller's focus was on last, or, when on none, the one
		// closest to the focused block's top-left corner.
		if id := rs.lastIn(near); id != "" {
			return id
		}
		return corner(near, from)
	}
	if id := search(from); id != "" || !wrap {
		return id
	}
	from[axis] -= sign
	return search(from)
}

// step moves through a list from an item, by one either way, wrapping
// around when asked; it returns the item reached, or "" when none.
func step(list []string, from string, by int, wrap bool) string {
	i := slices.Index(list, from) + by
	if wrap {
		i = (i + len(list)) % len(list)
	}
	if i < 0 || i >= len(list) || list[i] == from {
		return ""
	}
	return list[i]
}

func (s *Server) focusPane(in wrapIn, by int) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, w, err := s.activeWindow(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	return s.moveFocus(rs, w, step(w.visible(), w.Focus, by, in.Wrap)), nil
}

func (s *Server) focusWindow(in wrapIn, by int) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, w, err := s.activeWindow(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	ids := make([]string, len(rs.model.Windows))
	for i, o := range rs.model.Windows {
		ids[i] = o.ID
	}
	if next := rs.window(step(ids, w.ID, by, in.Wrap)); next != nil && s.activate(rs, next) {
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionFocusNextPane(_ *ctrl, in wrapIn) (outRevision, error) {
	return s.focusPane(in, 1)
}

func (s *Server) sessionFocusPreviousPane(_ *ctrl, in wrapIn) (outRevision, error) {
	return s.focusPane(in, -1)
}

func (s *Server) sessionFocusNextWindow(_ *ctrl, in wrapIn) (outRevision, error) {
	return s.focusWindow(in, 1)
}

func (s *Server) sessionFocusPreviousWindow(_ *ctrl, in wrapIn) (outRevision, error) {
	return s.focusWindow(in, -1)
}

// focusHistoryReverse steps back through the sessions' focus histories,
// merged by their order, from the cursor or from the latest change.
//
// shortcut: every focus change counts as the caller's, as Rex counts only the calling principal's: GoRex's clients are all the local user's; tell principals apart once remote clients come (phase 6).
func (s *Server) focusHistoryReverse(_ *ctrl, in reverseIn) (reverseOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *rsession
	var entry focusEntry
	for _, rs := range s.rsessions {
		if in.SessionID != "" && rs.model.ID != in.SessionID || rs.model.ID == in.NotSessionID {
			continue
		}
		active := rs.window(rs.model.Active)
		for i := len(rs.history) - 1; i >= 0; i-- {
			e := rs.history[i]
			if best != nil && e.Seq <= entry.Seq {
				break
			}
			if in.Cursor > 0 && e.Seq >= in.Cursor {
				continue
			}
			w := rs.placedIn(e.Block)
			if w == nil || in.WindowID != "" && w.ID != in.WindowID || w.ID == in.NotWindowID || w == active && w.Focus == e.Block {
				continue
			}
			best, entry = rs, e
			break
		}
	}
	if best == nil {
		return reverseOut{}, nil
	}
	w := best.placedIn(entry.Block)
	activated := s.activate(best, w)
	if best.focus(w, entry.Block) || activated {
		s.bump(best)
	}
	return reverseOut{Reversed: true, Cursor: entry.Seq, SessionID: best.model.ID, WindowID: w.ID, BlockID: entry.Block}, nil
}
