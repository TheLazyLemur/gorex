//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"time"
)

// maxUndoableSecs is the longest the server keeps what an undoable close
// took away, as Rex's.
const maxUndoableSecs = 600

// closeHold is a close a client can undo: a block taken out of a split, a
// window, or a destroyed session, its blocks running meanwhile.
type closeHold struct {
	rs *rsession
	// destroyed marks a session hidden whole, at index in the session list.
	destroyed bool
	index     int
	// window is a closed window, as it was, at index in its session's
	// windows; nil for a block taken out of a split.
	window *windowModel
	// A block taken out of a split: its node, the window it was in, and
	// the split it left, which sibling, a block's or a split's ID, took
	// the place of, the block before or after it.
	node     *LayoutBlock
	windowID string
	split    LayoutSplit
	before   bool
	sibling  string
	// A block alone in its layer has no sibling: float is its floating
	// layer, at index in the window's, nil for the tiled layout.
	float  *floatModel
	blocks []*block
	timer  *time.Timer
}

// hold keeps what a close took away for the client to undo for d, its blocks
// running, their streams ended as a close ends them. A block or window's
// blocks lose their owner silently; a destroyed session's pass on as its
// clients leave it.
func (s *Server) hold(c *ctrl, h *closeHold, d time.Duration) {
	for _, b := range h.blocks {
		if !h.destroyed {
			b.owner, b.lostBy, b.lostTo, b.line = nil, nil, nil, nil
		}
		b.endStreams(func(*stream) bool { return true }, 4000, "block closed")
	}
	h.timer = time.AfterFunc(d, func() {
		s.mu.Lock()
		closed := s.free(c, "request", func(o *closeHold) bool { return o == h })
		s.mu.Unlock()
		kill(closed)
	})
	c.undo = append(c.undo, h)
}

// free lets go of the client's holds that match, returning their blocks
// to end. A block or window's blocks close, said by block_closed; a
// destroyed session's go silently, as Rex's do.
func (s *Server) free(c *ctrl, reason string, match func(*closeHold) bool) []*block {
	var out []*block
	c.undo = slices.DeleteFunc(c.undo, func(h *closeHold) bool {
		if !match(h) {
			return false
		}
		h.timer.Stop()
		for _, b := range h.blocks {
			var l blockLife
			if !h.destroyed && s.blocks[b.id] == b {
				l = s.life(h.held(b.id), reason)
			}
			if s.dropBlock(b.id) == b {
				out = append(out, b)
				if !h.destroyed {
					s.emit(h.rs, "block_closed", l)
				}
			}
		}
		return true
	})
	return out
}

// freeExited lets go of the hold whose block's program exited: undoing
// it could only bring back a block that is gone.
// shortcut: Rex's handling of a held block that exits is unprobed; this
// drops the whole hold.
func (s *Server) freeExited(id string) []*block {
	var out []*block
	for c := range s.ctrls {
		out = append(out, s.free(c, "exit", func(h *closeHold) bool {
			return slices.ContainsFunc(h.blocks, func(b *block) bool { return b.id == id })
		})...)
	}
	return out
}

// held reports whether a client may still undo the close of a block.
func (s *Server) held(b *block) bool {
	for c := range s.ctrls {
		if slices.ContainsFunc(c.undo, func(h *closeHold) bool { return slices.Contains(h.blocks, b) }) {
			return true
		}
	}
	return false
}

// held is the node of a block the close holds.
func (h *closeHold) held(id string) *LayoutBlock {
	if h.window == nil {
		return h.node
	}
	n, _, _ := h.window.locate(id)
	return n.Block
}

// holdBlock takes a block out of its window for the client to undo; one
// alone in its window takes the window.
func (s *Server) holdBlock(c *ctrl, rs *rsession, w *windowModel, id string, d time.Duration) {
	if len(w.blocks()) == 1 {
		s.holdWindow(c, rs, w, d)
		return
	}
	n, parent, f := w.locate(id)
	if parent == nil {
		// shortcut: a tiled layout's only block that comes back to a layout
		// filled meanwhile splits it in half; Rex's choice is unprobed.
		h := &closeHold{rs: rs, node: n.Block, windowID: w.ID, float: f, index: slices.Index(w.Floats, f), blocks: []*block{s.blocks[id]},
			split: LayoutSplit{ID: newID("split"), Direction: "horizontal", Ratio: 0.5}}
		s.unplace(rs, w, id)
		s.hold(c, h, d)
		return
	}
	h := &closeHold{rs: rs, node: n.Block, windowID: w.ID, split: *parent.Split, before: parent.Split.Before == n, blocks: []*block{s.blocks[id]}}
	h.split.Before, h.split.After = nil, nil
	other := parent.Split.After
	if !h.before {
		other = parent.Split.Before
	}
	h.sibling = other.Split.idOr(other.Block)
	s.unplace(rs, w, id)
	s.hold(c, h, d)
}

// holdWindow closes a window for the client to undo.
func (s *Server) holdWindow(c *ctrl, rs *rsession, w *windowModel, d time.Duration) {
	h := &closeHold{rs: rs, window: w, index: slices.Index(rs.model.Windows, w)}
	for _, id := range w.blocks() {
		h.blocks = append(h.blocks, s.blocks[id])
	}
	s.dropWindow(rs, w)
	s.hold(c, h, d)
}

// holdSession hides a destroyed session for the client to undo; the
// client's own holds in it stay its to undo, another's are let go.
func (s *Server) holdSession(c *ctrl, rs *rsession, d time.Duration) []*block {
	var closed []*block
	for o := range s.ctrls {
		if o != c {
			closed = append(closed, s.free(o, "session", func(h *closeHold) bool { return h.rs == rs })...)
		}
	}
	h := &closeHold{rs: rs, destroyed: true, index: slices.Index(s.rsessions, rs)}
	for _, id := range rs.model.blockIDs() {
		h.blocks = append(h.blocks, s.blocks[id])
	}
	s.rsessions = slices.Delete(s.rsessions, h.index, h.index+1)
	s.hold(c, h, d)
	return closed
}

func (s *Server) clientUndoClose(c *ctrl, _ struct{}) (undoCloseOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(c.undo) == 0 {
		return undoCloseOut{}, apiErr(CodeNotFound, "nothing to undo")
	}
	h := c.undo[len(c.undo)-1]
	c.undo = c.undo[:len(c.undo)-1]
	h.timer.Stop()
	rs := h.rs
	if h.destroyed {
		at := min(h.index, len(s.rsessions))
		s.rsessions = slices.Insert(s.rsessions, at, rs)
		s.sessionEvent("session_created", sessionCreated{Session: listedSession{rs.model.ID, rs.model.Label}})
		if at+1 < len(s.rsessions) {
			s.sessionEvent("session_moved", sessionMoved{SessionID: rs.model.ID, BeforeSessionID: s.rsessions[at+1].model.ID})
		}
		out := undoCloseOut{SessionID: rs.model.ID}
		if w := rs.window(rs.model.Active); w != nil {
			out.WindowID, out.BlockID = w.ID, w.Focus
		}
		return out, nil
	}
	var w *windowModel
	if h.window != nil {
		w = h.window
		rs.model.Windows = slices.Insert(rs.model.Windows, min(h.index, len(rs.model.Windows)), w)
		s.emit(rs, "window_created", map[string]string{"window_id": w.ID, "label": labelOf(w)})
	} else {
		w = s.replace(rs, h)
		rs.focus(w, h.node.ID)
	}
	s.activate(rs, w)
	s.bump(rs)
	for _, b := range h.blocks {
		b.inLine(c, true)
		s.setOwner(rs, b, c, "take")
	}
	s.bump(rs)
	return undoCloseOut{SessionID: rs.model.ID, WindowID: w.ID, BlockID: w.Focus}, nil
}

// replace puts a held block back beside the node that took its split's
// place, wherever that node is now, in the split it left.
// shortcut: when that node is gone too, which Rex's guide leaves open,
// the block splits its old window's whole layout, or opens in a window of
// its own when that window went.
func (s *Server) replace(rs *rsession, h *closeHold) *windowModel {
	block := &LayoutNode{Block: h.node}
	for _, w := range rs.model.Windows {
		n, _, _ := w.locate(h.sibling)
		if h.sibling == "" || n == nil {
			continue
		}
		s.wrap(n, h, block)
		return w
	}
	if w := rs.window(h.windowID); w != nil {
		switch {
		case h.sibling == "" && h.float != nil:
			h.float.Layout = block
			w.Floats = slices.Insert(w.Floats, min(h.index, len(w.Floats)), h.float)
		case w.Layout == nil:
			w.Layout = block
		default:
			s.wrap(w.Layout, h, block)
		}
		return w
	}
	w := &windowModel{ID: h.windowID, LayerID: newID("layer"), Layout: block, Focus: h.node.ID}
	rs.model.Windows = append(rs.model.Windows, w)
	s.emit(rs, "window_created", map[string]string{"window_id": w.ID, "label": labelOf(w)})
	return w
}

// wrap puts the held block and node n in the held split, in n's place.
func (s *Server) wrap(n *LayoutNode, h *closeHold, block *LayoutNode) {
	sp := h.split
	other := *n
	sp.Before, sp.After = &other, block
	if h.before {
		sp.Before, sp.After = block, &other
	}
	*n = LayoutNode{Split: &sp}
}

// idOr is the split's ID, or the block's when there is no split.
func (sp *LayoutSplit) idOr(b *LayoutBlock) string {
	if sp != nil {
		return sp.ID
	}
	return b.ID
}
