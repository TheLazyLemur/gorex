//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
)

// floatModel is a floating layer of a window: blocks in a layout of their
// own, at Bounds above the window's tiled layout.
type floatModel struct {
	ID string `json:"layer_id"`
	// Bounds are x, y, width and height, as fractions of the window.
	Bounds    rect        `json:"bounds"`
	Minimized bool        `json:"minimized,omitempty"`
	Layout    *LayoutNode `json:"layout"`
}

// rect is a floating layer's bounds, x, y, width and height as fractions
// of the window: an array, or the object earlier clients send.
type rect [4]float64

// UnmarshalJSON decodes bounds in Rex's words. An object it decodes as
// far as it goes, and null not at all, for a request's schema to refuse
// them as Rex's does. Its errors are its own, not a field's, so that
// Go's JSON neither names the field nor goes on past it.
func (r *rect) UnmarshalJSON(b []byte) error {
	const want = "rectangle must be [x, y, w, h]"
	switch b = bytes.TrimSpace(b); {
	case bytes.Equal(b, []byte("null")):
		return nil
	case b[0] == '{':
		var o struct {
			X float64 `json:"x"`
			Y float64 `json:"y"`
			W float64 `json:"w"`
			H float64 `json:"h"`
		}
		if err := json.Unmarshal(b, &o); err != nil {
			return errors.New(err.Error())
		}
		*r = rect{o.X, o.Y, o.W, o.H}
		return nil
	}
	var a []json.RawMessage
	if err := json.Unmarshal(b, &a); err != nil {
		return fmt.Errorf("%s: json: cannot unmarshal %s into Go value of type []float64", want, jsonKind(b))
	}
	for i, raw := range a {
		if err := json.Unmarshal(raw, &r[i%4]); err != nil {
			return fmt.Errorf("%s: json: cannot unmarshal %s into .%d of type float64", want, jsonKind(raw), i)
		}
	}
	if len(a) != 4 {
		return fmt.Errorf("%s, got %d numbers", want, len(a))
	}
	return nil
}

// jsonKind is how Go's JSON names the kind of a JSON value in its errors.
func jsonKind(b []byte) string {
	switch b = bytes.TrimSpace(b); {
	case len(b) == 0:
		return "value"
	case b[0] == '"':
		return "string"
	case b[0] == '{':
		return "object"
	case b[0] == '[':
		return "array"
	case b[0] == 't' || b[0] == 'f':
		return "bool"
	case b[0] == 'n':
		return "null"
	}
	return "number"
}

// check fails with bad_request unless the rect has a size and fits in
// the window.
func (r rect) check() error {
	const eps = 1e-9
	for _, v := range r {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return apiErr(CodeBadRequest, "bounds must be numbers")
		}
	}
	if r[0] < -eps || r[1] < -eps || r[2] <= 0 || r[3] <= 0 || r[0]+r[2] > 1+eps || r[1]+r[3] > 1+eps {
		return apiErr(CodeBadRequest, "bounds must have a width and height and fit inside the window")
	}
	return nil
}

type newLayerIn struct {
	inSession
	WindowID       ID          `json:"window_id,omitempty" jsonschema:"The window to add the layer to. Left out, the active window."`
	Bounds         rect        `json:"bounds" jsonschema:"Where the layer sits: x, y, width and height, as fractions of the window, inside it."`
	Layout         *LayoutNode `json:"layout" jsonschema:"The new blocks: a block node with a flavor, or a split node with a direction, a ratio, and a node before and after." rex:"session.LayoutReq"`
	Focus          bool        `json:"focus,omitempty" jsonschema:"Whether the window becomes the active one, its focus on the first new block; false when left out."`
	IdempotencyKey string      `json:"idempotency_key,omitempty" jsonschema:"A key of the caller's choosing that makes a repeated call create the layer once."`
}

type newLayerOut struct {
	LayerID  ID     `json:"layer_id" jsonschema:"The new floating layer."`
	BlockIDs []ID   `json:"block_ids" jsonschema:"The new blocks, in layout order, before sides ahead of after sides."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision once the layer was added."`
}

type floatBlockIn struct {
	inSession
	BlockID ID   `json:"block_id" jsonschema:"The block to float, which must be in its window's tiled layout."`
	Bounds  rect `json:"bounds" jsonschema:"Where the new layer sits: x, y, width and height, as fractions of the window, inside it."`
}

type layerOut struct {
	LayerID  ID     `json:"layer_id" jsonschema:"The new floating layer."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision after the call."`
}

type layerIn struct {
	inSession
	LayerID ID `json:"layer_id" jsonschema:"The floating layer."`
}

type resizeLayerIn struct {
	inSession
	LayerID ID   `json:"layer_id" jsonschema:"The floating layer to move or resize."`
	Bounds  rect `json:"bounds" jsonschema:"Where the layer goes: x, y, width and height, as fractions of the window, inside it."`
}

type stackLayerIn struct {
	inSession
	LayerID         ID `json:"layer_id" jsonschema:"The floating layer to move."`
	RelativeLayerID ID `json:"relative_layer_id,omitempty" jsonschema:"Another floating layer of the window to put it next to. Left out, the front or the back of them all."`
}

type layerStateIn struct {
	inSession
	LayerID ID     `json:"layer_id" jsonschema:"The layer."`
	State   string `json:"state" jsonschema:"normal or minimized." rex:"apitypes.LayerState"`
	Focus   bool   `json:"focus,omitempty" jsonschema:"Whether to raise the layer too, focus the block it had last, and make its window active; it needs state normal and a layer with blocks. false when left out."`
}

func layerMethods() []*method {
	ex := inSession{exSession}
	exLayer := ID("layer:<uuid>")
	exBounds := rect{0.1, 0.1, 0.6, 0.5}
	return []*method{
		def("session.new_layer", "Start blocks in a new floating layer in front of a window's others.", (*Server).sessionNewLayer).
			example(newLayerIn{inSession: ex, Bounds: exBounds, Layout: &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor}}, Focus: true}, newLayerOut{LayerID: exLayer, BlockIDs: []ID{exBlock}, Revision: 24}).
			note("bounds start at the window's top-left corner; a width or height of 0, or bounds reaching out of the window, fail with bad_request.",
				"layout always starts new blocks; session.float_block floats a block a window has.",
				"A zoom of the tiled layout stays; one of another floating layer ends only when focus moves the focus away from it.",
				"Every block starts or none does. A session that does not exist fails with session_not_found; a window not in it, or a flavor no creator provides, with not_found; no window_id in a session with no windows, or a limit of blocks reached, with conflict."),
		def("session.float_block", "Take a block out of its window's tiled layout into a new floating layer.", (*Server).sessionFloatBlock).
			example(floatBlockIn{inSession: ex, BlockID: exBlock, Bounds: exBounds}, layerOut{LayerID: exLayer, Revision: 25}).
			note("The layer goes in front of the window's others. Focus and the active window stay; a zoom of the block ends.",
				"Floating a tiled layout's last block leaves it empty, the window open and the tiled layer's ID kept.",
				"A block in no window fails with not_found; one already floating, or bad bounds, with bad_request."),
		def("session.resize_layer", "Move or resize a floating layer.", (*Server).sessionResizeLayer).
			example(resizeLayerIn{inSession: ex, LayerID: exLayer, Bounds: rect{0.2, 0.15, 0.5, 0.6}}, outRevision{Revision: 26}).
			note("Focus and the order of the layers stay. The tiled layer, or bad bounds, fail with bad_request; a layer not in the session, with not_found."),
		def("session.set_layer_state", "Minimize a floating layer or show it again, raising and focusing it if asked.", (*Server).sessionSetLayerState).
			example(layerStateIn{inSession: ex, LayerID: exLayer, State: "minimized"}, outRevision{Revision: 27}).
			note("A minimized layer stays in session.view with state minimized, its blocks running, its bounds and place kept.",
				"Minimizing the focused layer moves the focus to the block the window had last outside it. A window keeps a visible block: minimizing its last ones fails with bad_request, as does minimizing the tiled layer.",
				"focus raises the layer, focuses its last focused block and makes its window active in one change; with minimized, or on a layer with no blocks, it fails with bad_request.",
				"A state other than normal or minimized fails with bad_request; a layer not in the session, with not_found."),
		def("session.raise_layer", "Move a floating layer to the front, or just in front of another.", (*Server).sessionRaiseLayer).
			example(stackLayerIn{inSession: ex, LayerID: exLayer}, outRevision{Revision: 28}).
			note("Focus and bounds stay. The tiled layer, or a relative layer that is the same, the tiled one or in another window, fail with bad_request; a layer not in the session, with not_found."),
		def("session.lower_layer", "Move a floating layer to the back, or just behind another.", (*Server).sessionLowerLayer).
			example(stackLayerIn{inSession: ex, LayerID: exLayer}, outRevision{Revision: 29}).
			note("A floating layer stays in front of the tiled layout. Focus and bounds stay. The tiled layer, or a relative layer that is the same, the tiled one or in another window, fail with bad_request; a layer not in the session, with not_found."),
		def("session.close_layer", "Close a floating layer and its blocks.", (*Server).sessionCloseLayer).
			example(layerIn{inSession: ex, LayerID: exLayer}, outRevision{Revision: 30}).
			note("Its programs end, and the call returns once they did. A focused layer gives the focus back to the block the window had last outside it.",
				"A layer holding the window's last blocks closes the window too. The tiled layer fails with bad_request; a layer not in the session, with not_found."),
	}
}

// layouts returns a window's layouts: its tiled one, nil when empty,
// then its floating layers', back to front.
func (w *windowModel) layouts() []*LayoutNode {
	out := []*LayoutNode{w.Layout}
	for _, f := range w.Floats {
		out = append(out, f.Layout)
	}
	return out
}

// blocks returns a window's blocks in layout order: the tiled layout's,
// then each floating layer's, back to front.
func (w *windowModel) blocks() []string {
	var out []string
	w.walk(func(b *LayoutBlock) { out = append(out, b.ID) })
	return out
}

// walk calls fn with each block of a window, in layout order.
func (w *windowModel) walk(fn func(*LayoutBlock)) {
	for _, l := range w.layouts() {
		l.walk(fn)
	}
}

// visible returns the blocks of a window's layers that are not
// minimized, in layout order.
func (w *windowModel) visible() []string {
	out := w.Layout.Blocks()
	for _, f := range w.Floats {
		if !f.Minimized {
			out = append(out, f.Layout.Blocks()...)
		}
	}
	return out
}

// locate returns the node of a block or split of a window, its parent,
// and the floating layer that holds it, nil for the tiled layout.
func (w *windowModel) locate(id string) (n, parent *LayoutNode, f *floatModel) {
	if n, parent = find(w.Layout, id); n != nil {
		return n, parent, nil
	}
	for _, f := range w.Floats {
		if n, parent = find(f.Layout, id); n != nil {
			return n, parent, f
		}
	}
	return nil, nil, nil
}

// layerOf returns the ID of the layer that holds a block of the window.
func (w *windowModel) layerOf(id string) string {
	if _, _, f := w.locate(id); f != nil {
		return f.ID
	}
	return w.LayerID
}

// root returns where the layout of a layer is held: a floating layer's,
// or the tiled one's when f is nil.
func (w *windowModel) root(f *floatModel) **LayoutNode {
	if f != nil {
		return &f.Layout
	}
	return &w.Layout
}

// cutNode takes node n out of a layout, the other side of its parent split
// taking the split's place, or empties the layout when n is its root. It
// returns the split it left, if any.
func cutNode(root **LayoutNode, n, parent *LayoutNode) string {
	if parent == nil {
		*root = nil
		return ""
	}
	removed := parent.Split.ID
	other := parent.Split.Before
	if other == n {
		other = parent.Split.After
	}
	*parent = *other
	return removed
}

// dropFloat takes a floating layer out of its window.
func (w *windowModel) dropFloat(f *floatModel) {
	w.Floats = slices.DeleteFunc(w.Floats, func(o *floatModel) bool { return o == f })
	if w.FloatZoom != "" && slices.Contains(f.Layout.Blocks(), w.FloatZoom) {
		w.FloatZoom = ""
	}
}

// layer returns the window of a layer of the session, and the floating
// layer, nil for a tiled one, failing with not_found for no layer.
func (rs *rsession) layer(id ID) (*windowModel, *floatModel, error) {
	for _, w := range rs.model.Windows {
		if w.LayerID == string(id) {
			return w, nil, nil
		}
		for _, f := range w.Floats {
			if f.ID == string(id) {
				return w, f, nil
			}
		}
	}
	return nil, nil, apiErr(CodeNotFound, "layer %s is not in the session", id)
}

// floating returns a floating layer of the session, failing with
// bad_request for a tiled layer.
func (rs *rsession) floating(id ID) (*windowModel, *floatModel, error) {
	w, f, err := rs.layer(id)
	if err == nil && f == nil {
		err = apiErr(CodeBadRequest, "layer %s is a window's tiled layout, not a floating layer", id)
	}
	return w, f, err
}

// lastIn returns the block of a list that had the focus last, or "" when
// none of them had it.
func (rs *rsession) lastIn(blocks []string) string {
	for i := len(rs.history) - 1; i >= 0; i-- {
		if id := rs.history[i].Block; slices.Contains(blocks, id) {
			return id
		}
	}
	return ""
}

func (s *Server) sessionNewLayer(c *ctrl, in newLayerIn) (newLayerOut, error) {
	if err := in.Bounds.check(); err != nil {
		return newLayerOut{}, err
	}
	if err := validating(s.checkLayout(in.Layout)); err != nil {
		return newLayerOut{}, err
	}
	n := len(in.Layout.Blocks())
	s.mu.Lock()
	_, err := s.rsession(in.SessionID)
	if err == nil {
		err = s.roomForBlocks(n)
	}
	s.mu.Unlock()
	if err != nil {
		return newLayerOut{}, err
	}
	layout, started, err := s.start(in.SessionID, "", in.Layout, c)
	if err != nil {
		return newLayerOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		kill(started)
		return newLayerOut{}, err
	}
	// As Rex: the blocks start before the window is looked for, and close
	// again when it is not there.
	w, err := rs.windowOrActive(string(in.WindowID))
	if err == nil {
		if err = s.roomForBlocks(n); err == nil {
			err = s.roomForWindows(rs, 0, w.ID, len(w.blocks())+n)
		}
	}
	if err != nil {
		s.adopt(rs, layout, started, c)
		s.refuse(rs, layout, started)
		return newLayerOut{}, err
	}
	f := &floatModel{ID: newID("layer"), Bounds: in.Bounds, Layout: layout}
	w.Floats = append(w.Floats, f)
	s.adopt(rs, layout, started, c)
	blocks := layout.Blocks()
	if in.Focus {
		s.activate(rs, w)
		rs.focus(w, blocks[0])
	}
	s.bump(rs)
	return newLayerOut{LayerID: ID(f.ID), BlockIDs: ids(blocks), Revision: rs.model.Revision}, nil
}

func (s *Server) sessionFloatBlock(_ *ctrl, in floatBlockIn) (layerOut, error) {
	if err := in.Bounds.check(); err != nil {
		return layerOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return layerOut{}, err
	}
	id := string(in.BlockID)
	w := rs.placedIn(id)
	if w == nil {
		return layerOut{}, apiErr(CodeNotFound, "block %s is not in a window", id)
	}
	n, parent, from := w.locate(id)
	if from != nil {
		return layerOut{}, apiErr(CodeBadRequest, "block %s is already in a floating layer", id)
	}
	b := n.Block
	cutNode(&w.Layout, n, parent)
	if w.Zoom == id {
		w.Zoom = ""
	}
	f := &floatModel{ID: newID("layer"), Bounds: in.Bounds, Layout: &LayoutNode{Block: b}}
	w.Floats = append(w.Floats, f)
	s.bump(rs)
	return layerOut{LayerID: ID(f.ID), Revision: rs.model.Revision}, nil
}

func (s *Server) sessionResizeLayer(_ *ctrl, in resizeLayerIn) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	_, f, err := rs.floating(in.LayerID)
	if err != nil {
		return outRevision{}, err
	}
	if err := in.Bounds.check(); err != nil {
		return outRevision{}, err
	}
	if f.Bounds != in.Bounds {
		f.Bounds = in.Bounds
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionRaiseLayer(_ *ctrl, in stackLayerIn) (outRevision, error) {
	return s.stackLayer(in, true)
}

func (s *Server) sessionLowerLayer(_ *ctrl, in stackLayerIn) (outRevision, error) {
	return s.stackLayer(in, false)
}

// stackLayer moves a floating layer to the front, or the back, of its
// window's, or next to the relative one.
func (s *Server) stackLayer(in stackLayerIn, up bool) (outRevision, error) {
	if in.LayerID == in.RelativeLayerID {
		return outRevision{}, apiErr(CodeBadRequest, "a layer cannot move next to itself")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w, f, err := rs.floating(in.LayerID)
	if err != nil {
		return outRevision{}, err
	}
	rest := slices.DeleteFunc(slices.Clone(w.Floats), func(o *floatModel) bool { return o == f })
	at := len(rest)
	if !up {
		at = 0
	}
	if in.RelativeLayerID != "" {
		rw, rf, err := rs.floating(in.RelativeLayerID)
		if err != nil {
			return outRevision{}, err
		}
		if rw != w {
			return outRevision{}, apiErr(CodeBadRequest, "layer %s is in another window", in.RelativeLayerID)
		}
		if at = slices.Index(rest, rf); up {
			at++
		}
	}
	if order := slices.Insert(rest, at, f); !slices.Equal(order, w.Floats) {
		w.Floats = order
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionSetLayerState(_ *ctrl, in layerStateIn) (outRevision, error) {
	if in.State != "normal" && in.State != "minimized" {
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: state must be 'normal' or 'minimized'")
	}
	minimize := in.State == "minimized"
	if minimize && in.Focus {
		return outRevision{}, apiErr(CodeBadRequest, "a layer to minimize cannot take the focus")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	w, f, err := rs.layer(in.LayerID)
	if err != nil {
		return outRevision{}, err
	}
	blocks := (*w.root(f)).Blocks()
	switch {
	case minimize && f == nil:
		return outRevision{}, apiErr(CodeBadRequest, "a window's tiled layout cannot be minimized")
	case in.Focus && len(blocks) == 0:
		return outRevision{}, apiErr(CodeBadRequest, "layer %s has no blocks to focus", in.LayerID)
	case minimize:
		if f.Minimized {
			return outRevision{rs.model.Revision}, nil
		}
		f.Minimized = true
		if len(w.visible()) == 0 {
			f.Minimized = false
			return outRevision{}, apiErr(CodeBadRequest, "a window keeps a visible block")
		}
		if slices.Contains(blocks, w.Focus) {
			w.FloatZoom = ""
			rs.focus(w, rs.lastFocused(w))
		}
		s.bump(rs)
		return outRevision{rs.model.Revision}, nil
	}
	changed := f != nil && f.Minimized
	if changed {
		f.Minimized = false
	}
	if in.Focus {
		if f != nil && w.Floats[len(w.Floats)-1] != f {
			w.dropFloat(f)
			w.Floats = append(w.Floats, f)
			changed = true
		}
		to := rs.lastIn(blocks)
		if to == "" {
			to = blocks[0]
		}
		activated := s.activate(rs, w)
		changed = rs.focus(w, to) || activated || changed
	}
	if changed {
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionCloseLayer(_ *ctrl, in layerIn) (outRevision, error) {
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return outRevision{}, err
	}
	w, f, err := rs.floating(in.LayerID)
	if err != nil {
		s.mu.Unlock()
		return outRevision{}, err
	}
	blocks := f.Layout.Blocks()
	var lives []blockLife
	f.Layout.walk(func(n *LayoutBlock) { lives = append(lives, s.life(n, "request")) })
	if len(blocks) == len(w.blocks()) {
		s.dropWindow(rs, w)
	} else {
		w.dropFloat(f)
		if slices.Contains(blocks, w.Focus) {
			rs.focus(w, rs.lastFocused(w))
		}
	}
	// As Rex: a layer's blocks close before the view changes.
	var closed []*block
	for _, l := range lives {
		s.emit(rs, "block_closed", l)
		closed = append(closed, s.dropBlock(l.BlockID))
	}
	s.bump(rs)
	out := outRevision{rs.model.Revision}
	s.mu.Unlock()
	killNow(closed)
	return out, nil
}
