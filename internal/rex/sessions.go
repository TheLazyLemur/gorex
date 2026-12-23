//go:build darwin || freebsd || linux || windows

package rex

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// inSession is the argument of the methods that act on a session.
type inSession struct {
	SessionID string `json:"session_id" jsonschema:"The session to act on."`
}

// outRevision is the result of the methods that change a session's view.
type outRevision struct {
	Revision uint64 `json:"revision" jsonschema:"The session's revision after the call, the same as before when the call changed nothing session.view shows."`
}

type createIn struct {
	Label          string          `json:"label,omitempty" jsonschema:"The session's label. Left out or empty, the server picks one no other session has." rex:"apitypes.Label"`
	InitialWindows []initialWindow `json:"initial_windows,omitempty" jsonschema:"Windows to create with the session, in order." rex:"[]server.SessionInitialWindowInput"`
	IdempotencyKey string          `json:"idempotency_key,omitempty" jsonschema:"A key of the caller's choosing that makes a repeated call create the session once."`
}

type initialWindow struct {
	WindowLabel string      `json:"window_label,omitempty" jsonschema:"The window's label."`
	Layout      *LayoutNode `json:"layout,omitempty" jsonschema:"The window's layout of new blocks, as session.new_window takes it."`
}

type createOut struct {
	SessionID      string          `json:"session_id" jsonschema:"The new session."`
	InitialWindows []createdWindow `json:"initial_windows,omitempty" jsonschema:"The windows created with the session, in the order asked for."`
}

type createdWindow struct {
	WindowID string   `json:"window_id" jsonschema:"The window."`
	BlockIDs []string `json:"block_ids" jsonschema:"The window's blocks, in layout order."`
	Revision uint64   `json:"revision" jsonschema:"The session's revision once the window was added."`
}

type listOut struct {
	Sessions []listedSession `json:"sessions" jsonschema:"The sessions, in the order they were created."`
}

type listedSession struct {
	SessionID string `json:"session_id" jsonschema:"The session."`
	Label     string `json:"label" jsonschema:"The session's label."`
}

type newWindowIn struct {
	inSession
	WindowLabel    string      `json:"window_label,omitempty" jsonschema:"The window's label." rex:"apitypes.Label"`
	Layout         *LayoutNode `json:"layout,omitempty" jsonschema:"The new blocks: a block node with a flavor, or a split node with a direction, a ratio, and a node before and after." rex:"session.LayoutReq"`
	Focus          *bool       `json:"focus,omitempty" jsonschema:"Whether the new window becomes the active one; it does when left out."`
	IdempotencyKey string      `json:"idempotency_key,omitempty" jsonschema:"A key of the caller's choosing that makes a repeated call create the window once."`
}

type newWindowOut struct {
	WindowID ID     `json:"window_id" jsonschema:"The new window."`
	BlockIDs []ID   `json:"block_ids" jsonschema:"The new blocks, in layout order, before sides ahead of after sides."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision once the window was added."`
}

type newSplitIn struct {
	inSession
	AnchorID       ID          `json:"anchor_id,omitempty" jsonschema:"The block or split to split. Left out, the focused block of the window."`
	WindowID       ID          `json:"window_id,omitempty" jsonschema:"The window whose focused block to split, when anchor_id is left out. Left out too, the active window."`
	Direction      direction   `json:"direction" jsonschema:"horizontal to put the sides left and right, vertical to put them top and bottom."`
	Side           side        `json:"side" jsonschema:"The side of the split the new layout goes on."`
	Ratio          float64     `json:"ratio,omitempty" jsonschema:"The share of the space the before side has, above 0 and below 1; 0.5 when left out."`
	Layout         *LayoutNode `json:"layout" jsonschema:"The new blocks, as session.new_window takes them." rex:"session.LayoutReq"`
	Focus          bool        `json:"focus,omitempty" jsonschema:"Whether the first new block takes the focus."`
	IdempotencyKey string      `json:"idempotency_key,omitempty" jsonschema:"A key of the caller's choosing that makes a repeated call split once."`
}

type newSplitOut struct {
	AnchorID ID     `json:"anchor_id" jsonschema:"The block or split that was split: the one asked for, or the focused block the server took."`
	BlockIDs []ID   `json:"block_ids" jsonschema:"The new blocks, in layout order, before sides ahead of after sides."`
	SplitIDs []ID   `json:"split_ids" jsonschema:"The new splits: the one at the anchor, then the new layout's in layout order."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision after the call."`
}

type closeWindowIn struct {
	inSession
	WindowID        ID  `json:"window_id,omitempty" jsonschema:"The window to close. Left out, the active window."`
	UndoableForSecs int `json:"undoable_for_secs,omitempty" jsonschema:"How many seconds to keep the window's blocks so that the calling client can bring the window back with client.undo_close, 600 at most. Zero, or leaving it out, closes at once."`
}

type blockCloseIn struct {
	inSession
	BlockID         string `json:"block_id,omitempty" jsonschema:"The block to close. Send it or window_id, not both."`
	WindowID        string `json:"window_id,omitempty" jsonschema:"The window whose focused block to close. Send it or block_id, not both."`
	KeepLast        bool   `json:"keep_last,omitempty" jsonschema:"Whether to refuse to close the last block of its window."`
	UndoableForSecs int    `json:"undoable_for_secs,omitempty" jsonschema:"How many seconds to keep the block so that the calling client can bring it back with client.undo_close, 600 at most. Zero, or leaving it out, closes at once."`
}

type blockCloseOut struct {
	BlockID  string `json:"block_id" jsonschema:"The block that closed."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision after the call."`
}

type focusBlockIn struct {
	inSession
	BlockID ID `json:"block_id" jsonschema:"The block to focus. Its window becomes the active one."`
}

type focusWindowIn struct {
	inSession
	WindowID ID `json:"window_id" jsonschema:"The window to make the active one."`
}

type zoomBlockIn struct {
	inSession
	BlockID  ID    `json:"block_id,omitempty" jsonschema:"The block to zoom or restore, focused first. Send it or window_id, not both."`
	WindowID ID    `json:"window_id,omitempty" jsonschema:"The window whose focused block to zoom or restore. Left out with block_id, the active window."`
	Zoom     *bool `json:"zoom,omitempty" jsonschema:"true to zoom, false to restore; left out, the zoom toggles."`
}

type zoomBlockOut struct {
	BlockID  ID     `json:"block_id" jsonschema:"The block zoomed or restored."`
	Zoomed   bool   `json:"zoomed" jsonschema:"Whether the block is zoomed after the call."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision after the call, the same as before when nothing changed."`
}

type resizePaneIn struct {
	inSession
	Direction     direction `json:"direction" jsonschema:"The direction of the split to move."`
	BeforeBlockID ID        `json:"before_block_id" jsonschema:"A block on the split's before side."`
	AfterBlockID  ID        `json:"after_block_id" jsonschema:"A block on the split's after side."`
	Ratio         float64   `json:"ratio" jsonschema:"The before side's new share of the space, above 0 and below 1."`
}

type setLabelIn struct {
	inSession
	Label string `json:"label,omitempty" jsonschema:"The new label. Empty or left out, the label the server picked." rex:"apitypes.Label"`
}

type setBlockLabelIn struct {
	inSession
	BlockID ID     `json:"block_id,omitempty" jsonschema:"The block to label."`
	Label   string `json:"label,omitempty" jsonschema:"The new label. Empty or left out, the block's label made from its ID." rex:"apitypes.Label"`
}

type setWindowLabelIn struct {
	inSession
	WindowID ID     `json:"window_id" jsonschema:"The window to label."`
	Label    string `json:"label,omitempty" jsonschema:"The new label. Empty or left out, the window's label made from its ID." rex:"apitypes.Label"`
}

type moveWindowIn struct {
	inSession
	WindowID       ID `json:"window_id" jsonschema:"The window to move."`
	BeforeWindowID ID `json:"before_window_id,omitempty" jsonschema:"The window to move it before. Left out, it moves to the end."`
}

type transferWindowIn struct {
	inSession
	WindowID       string `json:"window_id" jsonschema:"The window to move."`
	ToSessionID    string `json:"to_session_id" jsonschema:"The session to move it to, another than session_id."`
	BeforeWindowID ID     `json:"before_window_id,omitempty" jsonschema:"The window of the other session to put it before. Left out, it goes last."`
	Focus          *bool  `json:"focus,omitempty" jsonschema:"Whether it becomes the other session's active window; it does not when left out, unless that session has none."`
}

type transferWindowOut struct {
	Revision   uint64 `json:"revision" jsonschema:"The revision of the session the window left."`
	ToRevision uint64 `json:"to_revision" jsonschema:"The revision of the session the window joined."`
}

const (
	exSession = "session:<uuid>"
	exWindow  = "window:<uuid>"
	exBlock   = "block:<uuid>"
)

func sessionMethods() []*method {
	return []*method{
		def("session.create", "Create a session, with windows in it if asked for.", (*Server).sessionCreate).
			example(createIn{Label: "work"}, createOut{SessionID: exSession}).
			note("Every argument is optional: with none, the session has no windows and a label the server picked, such as quiet-meadow.",
				"The connection is not attached to the new session; call session.attach to hear its events.",
				"If a layout of initial_windows is malformed, the call fails with bad_request before any block starts; a flavor no creator provides fails with not_found. If a block fails to start, no session is made."),
		def("session.list", "List the sessions.", (*Server).sessionList).readsOnly().
			example(struct{}{}, listOut{Sessions: []listedSession{{SessionID: exSession, Label: "work"}}}).
			note("The sessions come in the order they were created."),
		def("session.view", "Return a session's windows, their layers and layouts, and the focus.", (*Server).sessionView).readsOnly().
			example(inSession{SessionID: exSession}, SessionView{Revision: 3, SessionID: exSession, Label: "work"}).
			note("revision starts at zero and goes up by one with each change of the view. A session_view_changed event carries only the new revision: fetch the view when it is above the one you hold.",
				"The view holds the blocks that are in a window, not what they show."),
		def("session.new_window", "Open a window of new blocks in a session.", (*Server).sessionNewWindow).
			example(newWindowIn{inSession: inSession{exSession}, Layout: &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor}}},
				newWindowOut{WindowID: exWindow, BlockIDs: []ID{exBlock}, Revision: 4}).
			note("A block node starts one block from its flavor; a split node holds a node before and one after, side by side when its direction is horizontal, one above the other when vertical, and ratio is the before side's share.",
				"The window's first block takes its focus. Every block of the layout starts, or none does.",
				"If the layout is missing or malformed, the call fails with bad_request; if no creator provides a flavor, with not_found."),
		def("session.new_split", "Split a block or a split of a window, putting new blocks beside it.", (*Server).sessionNewSplit).
			example(newSplitIn{inSession: inSession{exSession}, AnchorID: exBlock, Direction: "horizontal", Side: "after", Layout: &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor}}},
				newSplitOut{AnchorID: exBlock, BlockIDs: []ID{"block:<uuid>"}, SplitIDs: []ID{"split:<uuid>"}, Revision: 5}).
			note("The anchor is chosen before the new blocks start, so a change of focus meanwhile does not move the split.",
				"A new split leaves a zoom, the new blocks hidden behind it, unless focus is set: the first new block takes the focus, which ends the zoom as session.focus_block says.",
				"Sending both anchor_id and window_id, or a bad ratio or layout, fails with bad_request. An anchor or window that is not in the session fails with not_found; a session with no windows and no anchor, with conflict."),
		def("session.close_window", "Close a window and end the programs of its blocks.", (*Server).sessionCloseWindow).
			example(closeWindowIn{inSession: inSession{exSession}, WindowID: exWindow}, outRevision{Revision: 6}).
			note("If the window was the active one, the window that last had the focus becomes active, or, when none of them had it, the one after it, or the one before when it was last.",
				"A window that is not in the session fails with not_found; with no window_id and no windows, the call fails with conflict."),
		def("block.close", "Close a block and end its program.", (*Server).blockClose).optional("session_id").
			example(blockCloseIn{inSession: inSession{exSession}, BlockID: exBlock}, blockCloseOut{BlockID: exBlock, Revision: 7}).
			note("Send exactly one of block_id and window_id, or the call fails with bad_request.",
				"Closing the last block of a window closes the window, unless keep_last is set: then the call fails with bad_request and closes nothing.",
				"A block or window that is not in the session, or a window with no focused block, fails with not_found."),
		def("session.focus_block", "Focus a block, and make its window the active one.", (*Server).sessionFocusBlock).
			example(focusBlockIn{inSession: inSession{exSession}, BlockID: exBlock}, outRevision{Revision: 8}).
			note("Focusing another block of a window ends the window's zoom.",
				"A block that is not in a window fails with not_found."),
		def("session.focus_window", "Make a window the active one.", (*Server).sessionFocusWindow).
			example(focusWindowIn{inSession: inSession{exSession}, WindowID: exWindow}, outRevision{Revision: 9}).
			note("A window that is not in the session fails with not_found."),
		def("session.zoom_block", "Zoom a block to fill its window, or restore it.", (*Server).sessionZoomBlock).
			example(zoomBlockIn{inSession: inSession{exSession}, BlockID: exBlock}, zoomBlockOut{BlockID: exBlock, Zoomed: true, Revision: 10}).
			note("With block_id, the block takes the focus and its window becomes the active one first; with window_id, neither changes.",
				"The zoom changes what shows, not the layout. Sending both block_id and window_id fails with bad_request."),
		def("session.resize_pane", "Move the border between two blocks of a split.", (*Server).sessionResizePane).
			example(resizePaneIn{inSession: inSession{exSession}, Direction: "horizontal", BeforeBlockID: exBlock, AfterBlockID: "block:<other-uuid>", Ratio: 0.6}, outRevision{Revision: 11}).
			note("The split moved is the innermost one of the direction with one block before it and the other after it; with none, the call fails with bad_request."),
		def("session.set_label", "Set a session's label.", (*Server).sessionSetLabel).
			example(setLabelIn{inSession: inSession{exSession}, Label: "work"}, outRevision{Revision: 12}).
			note("The label is trimmed of spaces. An empty one restores the label the server picked.",
				"A label of more than 128 characters, or with a control character, fails with bad_request."),
		def("session.set_block_label", "Set a block's label.", (*Server).sessionSetBlockLabel).
			example(setBlockLabelIn{inSession: inSession{exSession}, BlockID: exBlock, Label: "build"}, outRevision{Revision: 13}).
			note("The label is trimmed of spaces. An empty one restores the label made from the block's ID.",
				"A block that is not in a window fails with not_found."),
		def("session.set_window_label", "Set a window's label.", (*Server).sessionSetWindowLabel).
			example(setWindowLabelIn{inSession: inSession{exSession}, WindowID: exWindow, Label: "logs"}, outRevision{Revision: 14}).
			note("The label is trimmed of spaces. An empty one restores the label made from the window's ID."),
		def("session.move_window", "Move a window before another, or to the end.", (*Server).sessionMoveWindow).
			example(moveWindowIn{inSession: inSession{exSession}, WindowID: exWindow}, outRevision{Revision: 15}).
			note("Windows that are not in the session fail with not_found; moving a window before itself fails with bad_request."),
		def("session.transfer_window", "Move a window to another session, its blocks running on.", (*Server).sessionTransferWindow).
			example(transferWindowIn{inSession: inSession{exSession}, WindowID: exWindow, ToSessionID: "session:<other-uuid>"}, transferWindowOut{Revision: 16, ToRevision: 3}).
			note("The window and its blocks keep their IDs, layout, focus and zoom, and the programs, their screens and scrollback.",
				"The session it leaves tells window_closed and block_closed, as for a closed window; the one it joins tells block_created for each block, then window_created.",
				"Streams of its blocks end: open them again through the session it joined. The caller owns the blocks when it is attached to that session; otherwise no client does until one claims them.",
				"The same session twice fails with bad_request; a session that does not exist, with session_not_found; a window not in the session, or a before_window_id not in the other, with not_found; a session at its most windows, with conflict."),
	}
}

// inWindow words an API error as Rex does one of initial window i, with
// the window's place first; other errors pass as they are.
func inWindow(i int, err error) error {
	var ae *APIError
	if !errors.As(err, &ae) {
		return err
	}
	return &APIError{Code: ae.Code, Msg: fmt.Sprintf("initial_windows[%d]: %s", i, ae.Msg), Status: ae.Status}
}

func (s *Server) sessionCreate(_ *ctrl, in createIn) (createOut, error) {
	if err := checkLabel(strings.TrimSpace(in.Label)); err != nil {
		return createOut{}, apiErr(CodeBadRequest, "session setup: %v", err)
	}
	for i, w := range in.InitialWindows {
		// Rex's code for a window's label, internal, is its own.
		if err := checkLabel(strings.TrimSpace(w.WindowLabel)); err != nil {
			return createOut{}, apiErr(CodeInternal, "initial_windows[%d]: %v", i, err)
		}
		var ae *APIError
		if err := s.checkLayout(w.Layout); errors.As(err, &ae) {
			return createOut{}, inWindow(i, err)
		} else if err != nil {
			return createOut{}, apiErr(CodeBadRequest, "initial_windows[%d]: %v", i, err)
		}
	}
	panes, blocks := 0, 0
	for _, w := range in.InitialWindows {
		n := len(w.Layout.Blocks())
		panes, blocks = max(panes, n), blocks+n
	}
	room := func() error {
		if err := s.roomForSession(); err != nil {
			return err
		}
		if err := s.roomForWindows(&rsession{}, len(in.InitialWindows), "", panes); err != nil {
			return err
		}
		return s.roomForBlocks(blocks)
	}
	s.mu.Lock()
	err := room()
	s.mu.Unlock()
	if err != nil {
		return createOut{}, err
	}
	id := newID("session")
	var layouts []*LayoutNode
	var started [][]*block
	killAll := func() {
		for _, bs := range started {
			kill(bs)
		}
	}
	for i, w := range in.InitialWindows {
		layout, bs, err := s.start(id, strings.TrimSpace(in.Label), w.Layout, nil)
		if err != nil {
			killAll()
			return createOut{}, inWindow(i, err)
		}
		layouts, started = append(layouts, layout), append(started, bs)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := room(); err != nil {
		killAll()
		return createOut{}, err
	}
	chosen := s.newSessionLabel()
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = chosen
	}
	// As Rex: the session is made in silence, then said to exist.
	rs := &rsession{model: sessionModel{ID: id, Label: label, Windows: []*windowModel{}}, chosen: chosen, quiet: true}
	s.rsessions = append(s.rsessions, rs)
	out := createOut{SessionID: rs.model.ID}
	for i, w := range in.InitialWindows {
		nw := s.addWindow(rs, nil, strings.TrimSpace(w.WindowLabel), layouts[i], started[i], false)
		out.InitialWindows = append(out.InitialWindows, createdWindow{WindowID: nw.ID, BlockIDs: layouts[i].Blocks(), Revision: rs.model.Revision})
	}
	rs.quiet = false
	s.sessionEvent("session_created", sessionCreated{Session: listedSession{rs.model.ID, rs.model.Label}})
	return out, nil
}

func (s *Server) sessionList(*ctrl, struct{}) (listOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := listOut{Sessions: []listedSession{}}
	for _, rs := range s.rsessions {
		out.Sessions = append(out.Sessions, listedSession{rs.model.ID, rs.model.Label})
	}
	return out, nil
}

func (s *Server) sessionView(_ *ctrl, in inSession) (SessionView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return SessionView{}, err
	}
	return s.viewOf(rs), nil
}

func (s *Server) sessionNewWindow(c *ctrl, in newWindowIn) (newWindowOut, error) {
	label := strings.TrimSpace(in.WindowLabel)
	if err := validating(checkLabel(label)); err != nil {
		return newWindowOut{}, err
	}
	if err := validating(s.checkLayout(in.Layout)); err != nil {
		return newWindowOut{}, err
	}
	n := len(in.Layout.Blocks())
	room := func() (*rsession, error) {
		rs, err := s.rsession(in.SessionID)
		if err != nil {
			return nil, err
		}
		return rs, s.roomForBlocks(n)
	}
	s.mu.Lock()
	_, err := room()
	s.mu.Unlock()
	if err != nil {
		return newWindowOut{}, err
	}
	layout, started, err := s.start(in.SessionID, "", in.Layout, c)
	if err != nil {
		return newWindowOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := room()
	if err != nil {
		kill(started)
		return newWindowOut{}, err
	}
	if err := s.roomForWindows(rs, 1, "", n); err != nil {
		s.adopt(rs, layout, started, c)
		s.refuse(rs, layout, started)
		return newWindowOut{}, err
	}
	w := s.addWindow(rs, c, label, layout, started, in.Focus == nil || *in.Focus)
	return newWindowOut{WindowID: ID(w.ID), BlockIDs: ids(layout.Blocks()), Revision: rs.model.Revision}, nil
}

// addWindow adds a window of blocks a client started to a session, the
// active one when focus is set or the session has none.
func (s *Server) addWindow(rs *rsession, c *ctrl, label string, layout *LayoutNode, started []*block, focus bool) *windowModel {
	w := &windowModel{ID: newID("window"), LayerID: newID("layer"), Label: label, Layout: layout}
	rs.model.Windows = append(rs.model.Windows, w)
	rs.focus(w, layout.Blocks()[0])
	s.adopt(rs, layout, started, c)
	s.emit(rs, "window_created", map[string]string{"window_id": w.ID, "label": labelOf(w)})
	if focus || rs.model.Active == "" {
		s.activate(rs, w)
	}
	s.bump(rs)
	return w
}

func (s *Server) sessionNewSplit(c *ctrl, in newSplitIn) (newSplitOut, error) {
	if in.AnchorID != "" && in.WindowID != "" {
		return newSplitOut{}, apiErr(CodeBadRequest, "input: validating: anchor_id and window_id are mutually exclusive")
	}
	if in.Ratio < 0 || in.Ratio >= 1 {
		return newSplitOut{}, apiErr(CodeBadRequest, "input: validating: split ratio must be greater than 0 and less than 1")
	}
	if err := validating(s.checkLayout(in.Layout)); err != nil {
		return newSplitOut{}, err
	}
	// The anchor is chosen before the blocks start, so that a change of
	// focus meanwhile does not move the split.
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	anchor := string(in.AnchorID)
	if err == nil && anchor == "" {
		var w *windowModel
		if w, err = rs.windowOrActive(string(in.WindowID)); err == nil {
			anchor = w.Focus
		}
	}
	added := len(in.Layout.Blocks())
	if err == nil && rs.windowOf(anchor) == nil {
		err = apiErr(CodeNotFound, "block %s not found in any window", anchor)
	}
	if err == nil {
		err = s.roomForBlocks(added)
	}
	s.mu.Unlock()
	if err != nil {
		return newSplitOut{}, err
	}
	layout, started, err := s.start(in.SessionID, "", in.Layout, c)
	if err != nil {
		return newSplitOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err = s.rsession(in.SessionID)
	var w *windowModel
	if err == nil {
		if w = rs.windowOf(anchor); w == nil {
			err = apiErr(CodeNotFound, "block %s not found in any window", anchor)
		} else {
			err = s.roomForBlocks(added)
		}
	}
	if err != nil {
		kill(started)
		return newSplitOut{}, err
	}
	if err := s.roomForWindows(rs, 0, w.ID, len(w.blocks())+added); err != nil {
		s.adopt(rs, layout, started, c)
		s.refuse(rs, layout, started)
		return newSplitOut{}, err
	}
	n, _, _ := w.locate(anchor)
	old := *n
	sp := &LayoutSplit{ID: newID("split"), Direction: string(in.Direction), Ratio: cmp(in.Ratio, 0.5), Before: &old, After: layout}
	if in.Side == "before" {
		sp.Before, sp.After = layout, &old
	}
	// A zoom stays: the new blocks are hidden behind it unless they take
	// the focus, which ends it.
	*n = LayoutNode{Split: sp}
	s.adopt(rs, layout, started, c)
	blocks := layout.Blocks()
	if in.Focus {
		s.activate(rs, w)
		rs.focus(w, blocks[0])
	}
	s.bump(rs)
	return newSplitOut{AnchorID: ID(anchor), BlockIDs: ids(blocks), SplitIDs: ids(append([]string{sp.ID}, layout.splits()...)), Revision: rs.model.Revision}, nil
}

func (s *Server) sessionCloseWindow(c *ctrl, in closeWindowIn) (outRevision, error) {
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return outRevision{}, err
	}
	w, err := rs.windowOrActive(string(in.WindowID))
	if err != nil {
		s.mu.Unlock()
		return outRevision{}, err
	}
	var closed []*block
	if d := s.undoable(c, rs, in.UndoableForSecs); d > 0 {
		s.holdWindow(c, rs, w, d)
	} else {
		closed = s.removeWindow(rs, w, "request")
	}
	s.bump(rs)
	out := outRevision{rs.model.Revision}
	s.mu.Unlock()
	killNow(closed)
	return out, nil
}

func (s *Server) blockClose(c *ctrl, in blockCloseIn) (blockCloseOut, error) {
	switch {
	case in.BlockID == "" && in.WindowID == "":
		return blockCloseOut{}, apiErr(CodeBadRequest, "block_id or window_id is required")
	case in.BlockID != "" && in.WindowID != "":
		return blockCloseOut{}, apiErr(CodeBadRequest, "block_id and window_id are mutually exclusive")
	}
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return blockCloseOut{}, err
	}
	id := in.BlockID
	var w *windowModel
	if n := rs.detached(id); id != "" && n != nil {
		// A detached block is not in the view, whose revision stays.
		rs.takeDetached(id)
		s.emit(rs, "block_closed", s.life(n, "request"))
		b := s.dropBlock(id)
		out := blockCloseOut{BlockID: id, Revision: rs.model.Revision}
		s.mu.Unlock()
		killNow([]*block{b})
		return out, nil
	}
	if id != "" {
		if w = rs.placedIn(id); w == nil {
			s.mu.Unlock()
			return blockCloseOut{}, apiErr(CodeNotFound, "block not found: %s", id)
		}
	} else {
		if w = rs.window(in.WindowID); w == nil {
			s.mu.Unlock()
			return blockCloseOut{}, apiErr(CodeNotFound, "window %s not found", in.WindowID)
		}
		if w.Focus == "" {
			s.mu.Unlock()
			return blockCloseOut{}, apiErr(CodeNotFound, "window %s has no focused block", in.WindowID)
		}
		id = w.Focus
	}
	if in.KeepLast && len(w.blocks()) == 1 {
		s.mu.Unlock()
		return blockCloseOut{}, apiErr(CodeBadRequest, "block %s is the only one left in its window", id)
	}
	var b *block
	if d := s.undoable(c, rs, in.UndoableForSecs); d > 0 {
		s.holdBlock(c, rs, w, id, d)
	} else {
		b = s.removeBlock(rs, w, id, "request")
	}
	s.bump(rs)
	out := blockCloseOut{BlockID: id, Revision: rs.model.Revision}
	s.mu.Unlock()
	killNow([]*block{b})
	return out, nil
}

// undoable is how long to keep a close the client asked to be undoable
// for secs: that long, maxUndoableSecs at most, for a client attached to
// the session, and not at all otherwise.
func (s *Server) undoable(c *ctrl, rs *rsession, secs int) time.Duration {
	if _, in := c.sessions[rs.model.ID]; !in || secs <= 0 {
		return 0
	}
	return time.Duration(min(secs, maxUndoableSecs)) * time.Second
}

func (s *Server) sessionFocusBlock(_ *ctrl, in focusBlockIn) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w := rs.windowOf(string(in.BlockID))
	if w == nil {
		return outRevision{}, apiErr(CodeNotFound, "block %s not found in any window", in.BlockID)
	}
	activated := s.activate(rs, w)
	if rs.focus(w, string(in.BlockID)) || activated {
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionFocusWindow(_ *ctrl, in focusWindowIn) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w := rs.window(string(in.WindowID))
	if w == nil {
		return outRevision{}, apiErr(CodeNotFound, "window %s not found", in.WindowID)
	}
	if s.activate(rs, w) {
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionZoomBlock(_ *ctrl, in zoomBlockIn) (zoomBlockOut, error) {
	if in.BlockID != "" && in.WindowID != "" {
		return zoomBlockOut{}, apiErr(CodeBadRequest, "block_id and window_id are mutually exclusive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return zoomBlockOut{}, err
	}
	var w *windowModel
	id := string(in.BlockID)
	changed := false
	if id != "" {
		if w = rs.windowOf(id); w == nil {
			return zoomBlockOut{}, apiErr(CodeNotFound, "block %s is not in a window", id)
		}
		// As Rex: focusing the block is a change of its own, before the
		// zoom's.
		if focused := s.activate(rs, w); rs.focus(w, id) || focused {
			s.bump(rs)
		}
	} else {
		if w, err = rs.windowOrActive(string(in.WindowID)); err != nil {
			return zoomBlockOut{}, err
		}
		id = w.Focus
	}
	// The tiled layout and the floating layers have a zoom each.
	cur := &w.Zoom
	if _, _, f := w.locate(id); f != nil {
		cur = &w.FloatZoom
	}
	zoom := *cur != id
	if in.Zoom != nil {
		zoom = *in.Zoom
	}
	zoomed := ""
	if zoom {
		zoomed = id
	}
	if *cur != zoomed {
		*cur = zoomed
		changed = true
	}
	if changed {
		s.bump(rs)
	}
	return zoomBlockOut{BlockID: ID(id), Zoomed: zoom, Revision: rs.model.Revision}, nil
}

func (s *Server) sessionResizePane(_ *ctrl, in resizePaneIn) (outRevision, error) {
	before, after := string(in.BeforeBlockID), string(in.AfterBlockID)
	switch {
	case before == after:
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: before_block_id and after_block_id must differ")
	case !(in.Ratio > 0 && in.Ratio < 1):
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: ratio must be finite, greater than 0, and less than 1")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	wb, wa := rs.windowOf(before), rs.windowOf(after)
	if wb == nil || wa == nil {
		return outRevision{}, apiErr(CodeNotFound, "both blocks must be in a window")
	}
	_, _, fb := wb.locate(before)
	_, _, fa := wa.locate(after)
	sp := border(*wb.root(fb), string(in.Direction), before, after)
	if wb != wa || fb != fa || sp == nil {
		return outRevision{}, apiErr(CodeBadRequest, "no %s split has %s before it and %s after it", in.Direction, before, after)
	}
	sp.Ratio = in.Ratio
	s.bump(rs)
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionSetLabel(_ *ctrl, in setLabelIn) (outRevision, error) {
	label := strings.TrimSpace(in.Label)
	if err := validating(checkLabel(label)); err != nil {
		return outRevision{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	if label == "" {
		label = rs.chosen
	}
	if rs.model.Label != label {
		rs.model.Label = label
		s.emit(rs, "session_label_changed", map[string]string{"label": label})
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionSetBlockLabel(_ *ctrl, in setBlockLabelIn) (outRevision, error) {
	label := strings.TrimSpace(in.Label)
	if err := validating(checkLabel(label)); err != nil {
		return outRevision{}, err
	}
	if in.BlockID == "" {
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: block_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	var b *LayoutBlock
	if w := rs.windowOf(string(in.BlockID)); w != nil {
		// windowOf also finds splits, which have no label.
		if n, _, _ := w.locate(string(in.BlockID)); n.Block != nil {
			b = n.Block
		}
	}
	detached := slices.IndexFunc(rs.model.Detached, func(o *LayoutBlock) bool { return o.ID == string(in.BlockID) })
	if detached >= 0 {
		b = rs.model.Detached[detached]
	}
	if b == nil {
		return outRevision{}, apiErr(CodeNotFound, "block not found")
	}
	if label == "" {
		label = DefaultBlockLabel(b.ID)
	}
	if b.Label != label {
		b.Label = label
		if detached < 0 { // else no view shows it, and Rex tells no one
			s.bump(rs)
		}
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionSetWindowLabel(_ *ctrl, in setWindowLabelIn) (outRevision, error) {
	label := strings.TrimSpace(in.Label)
	if err := validating(checkLabel(label)); err != nil {
		return outRevision{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w := rs.window(string(in.WindowID))
	if w == nil {
		return outRevision{}, apiErr(CodeNotFound, "window %s not found", in.WindowID)
	}
	if label == DefaultWindowLabel(w.ID) {
		label = ""
	}
	if w.Label != label {
		w.Label = label
		s.emit(rs, "window_label_changed", map[string]string{"window_id": w.ID, "label": labelOf(w)})
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionMoveWindow(_ *ctrl, in moveWindowIn) (outRevision, error) {
	id, before := string(in.WindowID), string(in.BeforeWindowID)
	if id == before {
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: before_window_id must identify a different window")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w := rs.window(id)
	if w == nil || before != "" && rs.window(before) == nil {
		return outRevision{}, apiErr(CodeNotFound, "the windows must be in the session")
	}
	ws := slices.DeleteFunc(slices.Clone(rs.model.Windows), func(o *windowModel) bool { return o == w })
	at := len(ws)
	if before != "" {
		at = slices.IndexFunc(ws, func(o *windowModel) bool { return o.ID == before })
	}
	ws = slices.Insert(ws, at, w)
	if !slices.Equal(ws, rs.model.Windows) {
		rs.model.Windows = ws
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionTransferWindow(c *ctrl, in transferWindowIn) (transferWindowOut, error) {
	if in.ToSessionID == in.SessionID {
		return transferWindowOut{}, apiErr(CodeBadRequest, "to_session_id must identify a different session; use session.move_window to reorder windows within a session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	from, err := s.rsession(in.SessionID)
	if err != nil {
		return transferWindowOut{}, err
	}
	to, err := s.rsession(in.ToSessionID)
	if err != nil {
		return transferWindowOut{}, err
	}
	w := from.window(in.WindowID)
	if w == nil {
		return transferWindowOut{}, apiErr(CodeNotFound, "no window %q in session %s", in.WindowID, in.SessionID)
	}
	at := len(to.model.Windows)
	if in.BeforeWindowID != "" {
		if at = slices.IndexFunc(to.model.Windows, func(o *windowModel) bool { return o.ID == string(in.BeforeWindowID) }); at < 0 {
			return transferWindowOut{}, apiErr(CodeNotFound, "no window %q in session %s", in.BeforeWindowID, in.ToSessionID)
		}
	}
	if err := s.roomForWindows(to, 1, "", 0); err != nil {
		return transferWindowOut{}, err
	}
	blocks := w.blocks()
	var lives []blockLife
	w.walk(func(n *LayoutBlock) { lives = append(lives, s.life(n, "")) })
	// It leaves as a window closing.
	s.dropWindow(from, w)
	for _, l := range lives {
		l.Reason, l.UI = "request", nil
		from.closing = append(from.closing, l)
	}
	s.bump(from)
	// It arrives as a window opening, its streams ended, and its blocks
	// the caller's when it is attached to the session they join.
	_, owns := c.sessions[to.model.ID]
	for i, id := range blocks {
		b := s.blocks[id]
		if b == nil {
			panic("a placed block is not one of the server's: " + id)
		}
		b.endStreams(func(*stream) bool { return true }, 4000, "block closed")
		if b.p != nil {
			s.agents.terminal(id, to.model.ID)
		}
		s.emit(to, "block_created", lives[i])
		// As in Rex, the blocks lose their owner without a word.
		b.owner, b.lostBy, b.lostTo, b.line = nil, nil, nil, nil
		if owns {
			b.inLine(c, true)
			s.setOwner(to, b, c, "create")
		}
		b.tellAgain()
	}
	to.model.Windows = slices.Insert(to.model.Windows, at, w)
	s.emit(to, "window_created", map[string]string{"window_id": w.ID, "label": labelOf(w)})
	if in.Focus != nil && *in.Focus || to.model.Active == "" {
		s.activate(to, w)
	}
	s.bump(to)
	return transferWindowOut{Revision: from.model.Revision, ToRevision: to.model.Revision}, nil
}

func ids(ss []string) []ID {
	out := make([]ID, len(ss))
	for i, s := range ss {
		out[i] = ID(s)
	}
	return out
}
