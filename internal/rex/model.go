//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"fmt"
	"gorex/internal/rexlua"
	"log"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// rsession is a session of the server: its view, and its focus history.
type rsession struct {
	model sessionModel
	// chosen is the label the server picked for the session, which an
	// empty session.set_label restores.
	chosen string
	// history is where the focus has been, the latest last: closing a
	// block gives the focus back to the one before, and
	// focus_history.reverse steps back through it.
	history []focusEntry
	// closing are the blocks a change closed: their block_closed goes out
	// after the change's session_view_changed, as Rex sends it.
	closing []blockLife
	// quiet is set while session.create makes the session, which sends
	// no events of it until it is made.
	quiet bool
}

// focusEntry is a block that had the session's focus: the focused block
// of its active window. Seq orders the entries of every session.
type focusEntry struct {
	Seq   uint64 `json:"seq"`
	Block string `json:"block_id"`
}

// maxHistory is how many focus changes a session keeps.
const maxHistory = 256

// sessionModel is the server's record of a session, saved as it is;
// session.view shows it as Rex's view.
type sessionModel struct {
	ID       string         `json:"session_id"`
	Label    string         `json:"label"`
	Revision uint64         `json:"revision"`
	Active   string         `json:"active_window_id,omitempty"`
	Windows  []*windowModel `json:"windows"`
	// Detached are the blocks of the session in no window.
	Detached []*LayoutBlock `json:"detached_blocks,omitempty"`
}

// windowModel is a window of a session: its tiled layer, whose layout
// is nil once floating its last block emptied it, and its floating
// layers, back to front. Zoom is the tiled layout's zoomed block, and
// FloatZoom a floating layer's, which is always the focused block.
type windowModel struct {
	ID        string        `json:"window_id"`
	LayerID   string        `json:"layer_id,omitempty"`
	Label     string        `json:"label"`
	Layout    *LayoutNode   `json:"layout"`
	Floats    []*floatModel `json:"floating_layers,omitempty"`
	Focus     string        `json:"focused_block_id,omitempty"`
	Zoom      string        `json:"zoomed_block_id,omitempty"`
	FloatZoom string        `json:"floating_zoomed_block_id,omitempty"`
}

// ctrl is a client of the server. Its connection, conn, may drop and be
// taken over by a reconnection; meanwhile conn is nil, and lostAt when it
// dropped. All of it is the server's to change, under its lock.
type ctrl struct {
	conn *wsConn
	// via marks a client of another server that a request is made for, by the
	// server whose client via is. It has no connection here, and is not among
	// the server's clients: only the blocks it asked something of know it.
	via *ctrl
	// id never changes, and seq is the order the clients joined in.
	id        string
	seq       int
	connected time.Time
	lostAt    time.Time
	expire    *time.Timer
	// token continues the client on a new connection.
	token     string
	principal principal
	info      clientInfo
	label     string
	// sessions are those it attached to with session.attach or
	// session.bootstrap, with when; scope is the event_scope of its
	// session.attach_all, which lets it use every session.
	sessions map[string]attachment
	scope    string
	// line holds the client.perform requests for it, the one it was
	// asked first. actions are those it declared with client.keymap, nil
	// until it declares any.
	line    []*pendingCall
	actions []clientAction
	// scripts are those it loaded with client.set_script, nil when none,
	// and scriptEvents the events their handlers have still to run.
	scripts      *rexlua.Config
	scriptEvents eventQueue
	// undo are the closes it can undo with client.undo_close, the newest
	// last.
	undo []*closeHold
}

// attached reports whether the client may use a session.
func (c *ctrl) attached(id string) bool {
	_, ok := c.sessions[id]
	return ok || c.scope != ""
}

// attachment is when a client attached to a session, and the server's
// count of attachments then, which orders those Windows's coarse clock
// gives the same time.
type attachment struct {
	at time.Time
	n  int
}

// hears reports whether the client hears an event of a session.
func (c *ctrl) hears(id, typ string) bool {
	_, ok := c.sessions[id]
	return c.conn != nil && (ok || c.scope == "all" || c.scope == "session" && typ != "block_event")
}

// start starts the blocks of a layout a request gives, for a session
// and the client c asking; if one fails, those it started end, and, as
// Rex's, the session's clients hear each made and closed. A session still
// being made has the label given.
func (s *Server) start(session, label string, req *LayoutNode, c *ctrl) (*LayoutNode, []*block, error) {
	var started []*block
	// walk returns the part of n it started, with any error.
	var walk func(n *LayoutNode) (*LayoutNode, error)
	walk = func(n *LayoutNode) (*LayoutNode, error) {
		if n.Split != nil {
			before, err := walk(n.Split.Before)
			if err != nil {
				return before, err
			}
			after, err := walk(n.Split.After)
			if err != nil && after == nil {
				return before, err
			}
			return &LayoutNode{Split: &LayoutSplit{ID: newID("split"), Direction: n.Split.Direction, Ratio: cmp(n.Split.Ratio, 0.5), Before: before, After: after}}, err
		}
		o := BlockOptions{}
		if n.Block.Options != nil {
			o = *n.Block.Options
		}
		var b *block
		var err error
		if n.Block.Host != "" {
			b, err = s.startFar(newID("block"), session, label, string(n.Block.Host), n.Block.Flavor, o.raw)
		} else {
			b, err = s.startBlock(newID("block"), session, n.Block.Flavor, o, c)
		}
		if err != nil {
			return nil, err
		}
		started = append(started, b)
		// A block is labelled after its flavor, as Rex labels it, unless the layout names it.
		label := strings.TrimSpace(n.Block.Label)
		if label == "" {
			label = strings.TrimPrefix(b.flavor, b.creator.name+".")
		}
		return &LayoutNode{Block: &LayoutBlock{ID: b.id, Label: label}}, nil
	}
	layout, err := walk(req)
	if err != nil {
		s.mu.Lock()
		if rs, e := s.rsession(session); e == nil && len(started) > 0 {
			s.adopt(rs, layout, started, c)
			s.refuse(rs, layout, started)
		} else {
			kill(started)
		}
		s.mu.Unlock()
		return nil, nil, err
	}
	return layout, started, nil
}

// adopt makes started blocks the server's, owned by the client that
// started them when it is attached to their session.
func (s *Server) adopt(rs *rsession, layout *LayoutNode, started []*block, c *ctrl) {
	owns := false
	if c != nil {
		_, owns = c.sessions[rs.model.ID]
	}
	for _, b := range started {
		s.blocks[b.id] = b
		if b.p != nil {
			s.agents.terminal(b.id, rs.model.ID)
		}
		if b.tun != nil && b.tun.agentFor != "" {
			s.agents.forward(b.tun.agentFor, true)
		}
		s.blockOrder = append(s.blockOrder, b.id)
		n, _ := find(layout, b.id)
		if n == nil {
			n = &LayoutNode{Block: rs.node(b.id)}
		}
		s.emit(rs, "block_created", s.life(n.Block, ""))
		if b.plug != nil {
			s.supervisor.rejoin(b)
		}
		// The size a block starts with is its creator's request, as in Rex.
		if sz := b.opts.Size; c != nil && sz != nil {
			b.desired = map[*ctrl]termSize{c: {cols: int(sz.Columns), rows: int(sz.Rows), at: b.created}}
		}
		if owns {
			b.inLine(c, true)
			s.setOwner(rs, b, c, "create")
		}
		// As Rex: on macOS the program starts with no foreground yet to
		// tell, on Linux with its own; the watch, not yet running, polls
		// from then on. A tunnel and an onboarding block run none.
		switch {
		case b.p == nil:
		case runtime.GOOS == "linux":
			b.pollProcess(true)
		default:
			b.procGen, b.procLast = 1, "null"
			b.send("process_changed", processChanged{Generation: 1})
		}
		go s.watch(b)
	}
}

// watch sends a block's events as it queues them, tells when its
// foreground process changes, and closes the block once its program
// exits, after its last events, unless its exit options keep it open or
// the server is quitting, which keeps the blocks to start again.
func (s *Server) watch(b *block) {
	tick := time.NewTicker(processPoll)
	defer tick.Stop()
	b.active.Store(time.Now().UnixNano())
	var scanned time.Time
	for {
		select {
		case <-b.wake:
			s.sendEvents(b)
			continue
		case <-tick.C:
			if b.p != nil {
				b.pollProcess(b.reprocess.Swap(false))
			}
			if idle := time.Since(time.Unix(0, b.active.Load())); b.p != nil && time.Since(scanned) >= time.Second && (idle < portsIdle || time.Since(scanned) >= portsIdleScan) {
				scanned = time.Now()
				b.pollPorts()
			}
			continue
		case <-b.done:
		}
		break
	}
	s.sendEvents(b)
	s.mu.Lock()
	switch {
	case s.quitting || s.blocks[b.id] != b:
		s.mu.Unlock()
		b.end()
		return
	case b.keep:
		s.mu.Unlock()
		b.portsExited()
		// It still has events to tell, as of its size, until it closes.
		for {
			select {
			case <-b.wake:
				s.sendEvents(b)
			case <-b.ended:
				return
			}
		}
	}
	if held := s.freeExited(b.id); len(held) > 0 {
		s.mu.Unlock()
		b.end()
		kill(held)
		return
	}
	for _, rs := range s.rsessions {
		if w := rs.placedIn(b.id); w != nil {
			s.removeBlock(rs, w, b.id, "exit")
			s.bump(rs)
			break
		}
		if n := rs.detached(b.id); n != nil {
			s.emit(rs, "block_closed", s.life(n, "exit"))
			rs.takeDetached(b.id)
			break
		}
	}
	s.dropBlock(b.id)
	s.mu.Unlock()
	if b.plug != nil {
		b.kill()
	}
	b.end()
	s.save()
}

// removeBlock takes a block out of its window, the other side of its
// split taking the split's place, or closes the window it was alone in.
func (s *Server) removeBlock(rs *rsession, w *windowModel, id, reason string) *block {
	if len(w.blocks()) == 1 {
		if bs := s.removeWindow(rs, w, reason); len(bs) > 0 {
			return bs[0]
		}
		return nil
	}
	n, _ := s.unplace(rs, w, id)
	rs.closing = append(rs.closing, s.life(n, reason))
	return s.dropBlock(id)
}

// unplace takes a block out of its window, the other side of its split
// taking the split's place, a floating layer it was alone in going, or
// closes the window it was alone in. It returns the block's node and the
// split it left, if any.
func (s *Server) unplace(rs *rsession, w *windowModel, id string) (*LayoutBlock, string) {
	n, parent, f := w.locate(id)
	b := n.Block
	if len(w.blocks()) == 1 {
		s.dropWindow(rs, w)
		return b, ""
	}
	removed := cutNode(w.root(f), n, parent)
	if f != nil && f.Layout == nil {
		w.dropFloat(f)
	}
	if w.Zoom == id {
		w.Zoom = ""
	}
	if w.FloatZoom == id {
		w.FloatZoom = ""
	}
	if w.Focus == id {
		w.Focus = ""
		rs.focus(w, rs.lastFocused(w))
	}
	return b, removed
}

// lastFocused returns the block of a window, of those a minimized layer
// does not hide, that had the focus last, or its first such block when
// none of them had it, or its first block when a minimized layer hides
// them all.
func (rs *rsession) lastFocused(w *windowModel) string {
	blocks := w.visible()
	if id := rs.lastIn(blocks); id != "" {
		return id
	}
	if len(blocks) == 0 {
		blocks = w.blocks()
	}
	return blocks[0]
}

// removeWindow closes a window, returning its blocks; the window that
// last had the focus becomes the active one, as dropWindow says.
func (s *Server) removeWindow(rs *rsession, w *windowModel, reason string) []*block {
	var out []*block
	w.walk(func(n *LayoutBlock) {
		rs.closing = append(rs.closing, s.life(n, reason))
		if b := s.dropBlock(n.ID); b != nil {
			out = append(out, b)
		}
	})
	s.dropWindow(rs, w)
	return out
}

// dropWindow takes a window out of its session, leaving its blocks be.
// When it was the active one, the window that last had the focus takes
// its place, or, when none of them had it, the one after it, or the one
// before when it was last.
func (s *Server) dropWindow(rs *rsession, w *windowModel) {
	i := slices.Index(rs.model.Windows, w)
	rs.model.Windows = slices.Delete(rs.model.Windows, i, i+1)
	s.emit(rs, "window_closed", map[string]string{"window_id": w.ID})
	if rs.model.Active == w.ID {
		rs.model.Active = ""
		if len(rs.model.Windows) > 0 {
			next := rs.model.Windows[min(i, len(rs.model.Windows)-1)]
			for _, e := range slices.Backward(rs.history) {
				if o := rs.placedIn(e.Block); o != nil {
					next = o
					break
				}
			}
			s.activate(rs, next)
		} else {
			s.emit(rs, "active_window_changed", struct{}{})
		}
	}
}

// dropBlock forgets a block, returning it.
func (s *Server) dropBlock(id string) *block {
	b := s.blocks[id]
	delete(s.blocks, id)
	s.agents.dropTerminal(id)
	if b != nil && b.tun != nil && b.tun.agentFor != "" {
		s.agents.forward(b.tun.agentFor, false)
	}
	s.blockOrder = slices.DeleteFunc(s.blockOrder, func(o string) bool { return o == id })
	if len(s.blocks) == 0 {
		s.idleFrom = time.Now()
	}
	return b
}

// kill ends blocks the model let go of, aside: a program that ignores
// the hangup holds its block a second.
func kill(bs []*block) { go killNow(bs) }

// killNow ends blocks the model let go of and returns once they ended,
// as Rex replies to a close only once its programs are gone.
func killNow(bs []*block) {
	var wg sync.WaitGroup
	for _, b := range bs {
		if b != nil {
			wg.Go(b.kill)
		}
	}
	wg.Wait()
}

// activate makes a window the active one, reporting whether it was not.
func (s *Server) activate(rs *rsession, w *windowModel) bool {
	if rs.model.Active == w.ID {
		return false
	}
	rs.model.Active = w.ID
	s.emit(rs, "active_window_changed", map[string]string{"window_id": w.ID})
	return true
}

// focus focuses a block of a window, showing its floating layer when
// minimized, and reports whether the focus moved. The tiled layout's
// zoom ends when another of its blocks takes the focus; a floating
// layer's, when any other block does.
func (rs *rsession) focus(w *windowModel, id string) bool {
	if w.Focus == id {
		return false
	}
	w.Focus = id
	_, _, f := w.locate(id)
	if f == nil && w.Zoom != "" && w.Zoom != id {
		w.Zoom = ""
	}
	if f != nil {
		f.Minimized = false
	}
	if w.FloatZoom != id {
		w.FloatZoom = ""
	}
	return true
}

// bump raises the session's revision and tells the clients the view
// changed. Where the focus is now goes in the focus history when it
// moved.
func (s *Server) bump(rs *rsession) {
	rs.model.Revision++
	if w := rs.window(rs.model.Active); w != nil && w.Focus != "" && (len(rs.history) == 0 || rs.history[len(rs.history)-1].Block != w.Focus) {
		s.focusSeq++
		rs.history = append(rs.history, focusEntry{Seq: s.focusSeq, Block: w.Focus})
		if len(rs.history) > maxHistory {
			rs.history = slices.Delete(rs.history, 0, len(rs.history)-maxHistory)
		}
	}
	s.emit(rs, "session_view_changed", map[string]uint64{"revision": rs.model.Revision})
	s.closed(rs)
}

// closed sends block_closed for the blocks a change closed.
func (s *Server) closed(rs *rsession) {
	for _, l := range rs.closing {
		s.emit(rs, "block_closed", l)
	}
	rs.closing = nil
}

// emit sends a session's event to the connections that hear it.
func (s *Server) emit(rs *rsession, typ string, payload any) {
	s.tellPlugins(rs, typ, payload)
	if typ == "session_view_changed" {
		s.focusFar(rs)
	}
	if rs.quiet {
		return
	}
	p, _ := json.Marshal(payload)
	se, _ := json.Marshal(SessionEvent{SessionID: rs.model.ID, Event: Event{Type: typ, Payload: p}})
	drop := dropped{EventType: typ, SessionID: rs.model.ID}
	if be, ok := payload.(blockEventOut); ok {
		drop.BlockID, drop.CreatorName, drop.BlockEventName = be.BlockID, be.CreatorName, be.Name
	}
	for c := range s.ctrls {
		if c.hears(rs.model.ID, typ) {
			c.conn.event(Event{Type: "session_event", Payload: se}, drop)
		}
		if _, in := c.sessions[rs.model.ID]; in && c.scripts != nil && c.scripts.Lua.Listens() {
			if e, ok := ScriptEvent(Event{Type: "session_event", Payload: se}, "", true); ok {
				s.handleScripts(c, e)
			}
		}
	}
}

func (s *Server) rsession(id string) (*rsession, error) {
	for _, rs := range s.rsessions {
		if rs.model.ID == id {
			return rs, nil
		}
	}
	return nil, apiErr(CodeSessionNotFound, "session %s not found", quotedID("session", id))
}

func (rs *rsession) window(id string) *windowModel {
	for _, w := range rs.model.Windows {
		if w.ID == id {
			return w
		}
	}
	return nil
}

// windowOrActive returns the window of an ID, or the active one when the
// ID is empty.
func (rs *rsession) windowOrActive(id string) (*windowModel, error) {
	if id == "" {
		if w := rs.window(rs.model.Active); w != nil {
			return w, nil
		}
		return nil, apiErr(CodeConflict, "session has no windows")
	}
	if w := rs.window(id); w != nil {
		return w, nil
	}
	return nil, apiErr(CodeNotFound, "window %s not found", id)
}

// placedIn returns the window whose layout holds a block; nil for a
// split, or a block in no window.
func (rs *rsession) placedIn(id string) *windowModel {
	w := rs.windowOf(id)
	if w == nil {
		return nil
	}
	if n, _, _ := w.locate(id); n.Block == nil {
		return nil
	}
	return w
}

// node returns a block of the session, placed or detached, or nil.
func (rs *rsession) node(id string) *LayoutBlock {
	if w := rs.placedIn(id); w != nil {
		n, _, _ := w.locate(id)
		return n.Block
	}
	return rs.detached(id)
}

// blockLife is block_created's payload, and with a reason
// block_closed's: the block as session.list_blocks lists it, since a
// closed block can no longer be asked.
type blockLife struct {
	BlockID     string   `json:"block_id"`
	CreatorName string   `json:"creator_name,omitempty"`
	Flavor      string   `json:"flavor,omitempty"`
	Label       string   `json:"label,omitempty"`
	Host        string   `json:"host,omitempty"`
	UI          []string `json:"ui,omitempty"`
	// Reason is request, exit or session.
	Reason string `json:"reason,omitempty"`
}

// life is what block_created, or with a reason block_closed, says of the
// block at n, read while the server still has it.
func (s *Server) life(n *LayoutBlock, reason string) blockLife {
	creator, flavor := s.kindOf(n.ID)
	label := n.Label
	if label == "" {
		label = DefaultBlockLabel(n.ID)
	}
	l := blockLife{BlockID: n.ID, CreatorName: creator, Flavor: flavor, Label: label, Host: s.blocks[n.ID].farHost(), Reason: reason}
	if reason == "" { // block_closed has no ui, as Rex's
		l.UI = s.blocks[n.ID].ui()
	}
	return l
}

// detached returns a detached block of the session, or nil.
func (rs *rsession) detached(id string) *LayoutBlock {
	for _, b := range rs.model.Detached {
		if b.ID == id {
			return b
		}
	}
	return nil
}

// takeDetached takes a block out of the session's detached ones,
// returning it, or nil when it is not one.
func (rs *rsession) takeDetached(id string) *LayoutBlock {
	b := rs.detached(id)
	if b != nil {
		rs.model.Detached = slices.DeleteFunc(rs.model.Detached, func(o *LayoutBlock) bool { return o == b })
	}
	return b
}

// hasBlock reports whether a block is in the session, placed or not.
func (rs *rsession) hasBlock(id string) bool { return rs.placedIn(id) != nil || rs.detached(id) != nil }

// blockIDs returns the IDs of the session's blocks: those in windows, in
// order, then the detached ones.
func (m sessionModel) blockIDs() []string {
	var out []string
	for _, w := range m.Windows {
		out = append(out, w.blocks()...)
	}
	for _, b := range m.Detached {
		out = append(out, b.ID)
	}
	return out
}

// windowOf returns the window whose layout holds a block or a split.
func (rs *rsession) windowOf(id string) *windowModel {
	if id == "" {
		return nil
	}
	for _, w := range rs.model.Windows {
		if n, _, _ := w.locate(id); n != nil {
			return w
		}
	}
	return nil
}

// find returns the node of a block or a split, and its parent.
func find(n *LayoutNode, id string) (node, parent *LayoutNode) {
	if n == nil {
		return nil, nil
	}
	if n.Block != nil {
		if n.Block.ID == id {
			return n, nil
		}
		return nil, nil
	}
	if n.Split.ID == id {
		return n, nil
	}
	for _, child := range []*LayoutNode{n.Split.Before, n.Split.After} {
		if node, parent = find(child, id); node != nil {
			if parent == nil {
				parent = n
			}
			return node, parent
		}
	}
	return nil, nil
}

// border returns the innermost split of a direction with one block
// before it and the other after it.
func border(n *LayoutNode, direction, before, after string) *LayoutSplit {
	if n.Block != nil {
		return nil
	}
	if sp := border(n.Split.Before, direction, before, after); sp != nil {
		return sp
	}
	if sp := border(n.Split.After, direction, before, after); sp != nil {
		return sp
	}
	if n.Split.Direction == direction && slices.Contains(n.Split.Before.Blocks(), before) && slices.Contains(n.Split.After.Blocks(), after) {
		return n.Split
	}
	return nil
}

// viewOf returns a session's view as Rex's session.view shows it.
func (s *Server) viewOf(rs *rsession) SessionView {
	v := SessionView{Revision: rs.model.Revision, SessionID: ID(rs.model.ID), Label: rs.model.Label, ActiveWindowID: ID(rs.model.Active)}
	for _, w := range rs.model.Windows {
		wv := WindowView{WindowID: ID(w.ID), Label: labelOf(w), FocusedBlockID: ID(w.Focus), TiledZoomedBlockID: ID(w.Zoom),
			Layers: []LayerView{s.layerView(w.LayerID, "tiled", rect{0, 0, 1, 1}, false, w.Layout)}}
		for _, f := range w.Floats {
			wv.Layers = append(wv.Layers, s.layerView(f.ID, "floating", f.Bounds, f.Minimized, f.Layout))
		}
		// zoomed_block_id is the focused block, when it is the zoomed one.
		if w.Zoom == w.Focus {
			wv.ZoomedBlockID = wv.TiledZoomedBlockID
		}
		if w.FloatZoom != "" {
			wv.ZoomedBlockID = ID(w.FloatZoom)
		}
		v.Windows = append(v.Windows, wv)
	}
	return v
}

// layerView returns a layer of a window as a view shows it.
func (s *Server) layerView(id, kind string, bounds rect, minimized bool, layout *LayoutNode) LayerView {
	l := LayerView{LayerID: ID(id), Kind: kind, Bounds: [4]float64(bounds), Layout: viewNode(layout, [4]float64(bounds)), Blocks: []ViewBlock{}}
	if minimized {
		l.State = "minimized"
	}
	layout.walk(func(b *LayoutBlock) {
		creator, flavor := s.kindOf(b.ID)
		blk := s.blocks[b.ID]
		l.Blocks = append(l.Blocks, ViewBlock{BlockID: ID(b.ID), Label: b.Label, CreatorName: creator, Flavor: flavor, HostID: s.hostOf(blk), Host: blk.farHost(), Owner: s.ownerOf(b.ID),
			UI: blk.ui(), Availability: blk.availability})
	})
	return l
}

// viewNode returns a layout's node in a view, the node in rect, which is
// x, y, width and height; nil for an empty layout.
func viewNode(n *LayoutNode, rect [4]float64) *ViewNode {
	if n == nil {
		return nil
	}
	if n.Block != nil {
		return &ViewNode{Rect: rect, BlockID: ID(n.Block.ID)}
	}
	sp := n.Split
	before, after := splitRect(sp, rect)
	return &ViewNode{Rect: rect, Split: &ViewSplit{
		SplitID: ID(sp.ID), Direction: sp.Direction, Ratio: sp.Ratio,
		Before: viewNode(sp.Before, before), After: viewNode(sp.After, after),
	}}
}

// splitRect divides a split's rect between its before and after sides.
func splitRect(sp *LayoutSplit, rect [4]float64) (before, after [4]float64) {
	before, after = rect, rect
	if sp.Direction == "horizontal" {
		before[2] = rect[2] * sp.Ratio
		after[0], after[2] = rect[0]+before[2], rect[2]*(1-sp.Ratio)
	} else {
		before[3] = rect[3] * sp.Ratio
		after[1], after[3] = rect[1]+before[3], rect[3]*(1-sp.Ratio)
	}
	return before, after
}

func labelOf(w *windowModel) string {
	if w.Label == "" {
		return DefaultWindowLabel(w.ID)
	}
	return w.Label
}

// checkLabel refuses a label in Rex's words, which the caller starts
// with the layer that checks it, as validating does.
func checkLabel(label string) error {
	if len([]rune(label)) > 128 {
		return errors.New("label must be at most 128 characters")
	}
	if i := strings.IndexFunc(label, unicode.IsControl); i >= 0 {
		return fmt.Errorf("label contains control character %U", []rune(label[i:])[0])
	}
	return nil
}

// validating is err as Rex's session layer words a check of a request's
// input, and an *APIError as it is.
func validating(err error) error {
	var ae *APIError
	if err == nil || errors.As(err, &ae) {
		return err
	}
	return apiErr(CodeBadRequest, "input: validating: %v", err)
}

// flavorName is the shape of a flavor Rex looks for at all.
//
// shortcut: fitted to 19 names probed on Rex 1.0.2-preview.2; read Rex's
// rule from its source or binary if a flavor it takes is refused here.
var flavorName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*(\.[a-z][a-z0-9-]*)+$`)

// checkFlavor refuses a flavor not of the shape Rex looks for, in its
// words, as checkLabel does.
func checkFlavor(name string) error {
	switch {
	case name == "":
		return errors.New("invalid block flavor: flavor is required")
	case !flavorName.MatchString(name):
		return fmt.Errorf("invalid block flavor: %q", name)
	}
	return nil
}

// checkLayout checks a layout a request gives before any block starts,
// in Rex's words, as checkLabel does; a flavor no creator offers is an
// *APIError, not_found, and one whose creator can't make blocks now,
// block_unavailable.
func (s *Server) checkLayout(n *LayoutNode) error {
	switch {
	case n == nil:
		return errors.New("layout is required")
	case (n.Block == nil) == (n.Split == nil):
		return errors.New("layout must contain exactly one of block or split")
	case n.Block != nil:
		if err := checkFlavor(n.Block.Flavor); err != nil {
			return err
		}
		if n.Block.Host != "" {
			return nil // its host has its own creators
		}
		_, err := s.creatable(n.Block.Flavor)
		return err
	}
	sp := n.Split
	switch {
	case !validDirection(sp.Direction):
		return apiErr(CodeBadRequest, "a split needs a direction and a ratio between 0 and 1")
	case sp.Ratio < 0 || sp.Ratio >= 1:
		return errors.New("split ratio must be greater than 0 and less than 1")
	}
	for _, c := range []struct {
		side string
		n    *LayoutNode
	}{{"before", sp.Before}, {"after", sp.After}} {
		var ae *APIError
		switch err := s.checkLayout(c.n); {
		case c.n == nil:
			return fmt.Errorf("layout split %s child is required", c.side)
		case errors.As(err, &ae):
			return err
		case err != nil:
			return fmt.Errorf("layout split %s: %w", c.side, err)
		}
	}
	return nil
}

func validDirection(d string) bool { return d == "horizontal" || d == "vertical" }

// cmp returns v, or def when v is zero.
func cmp(v, def float64) float64 {
	if v == 0 {
		return def
	}
	return v
}

// newSessionLabel picks a label no session has, nor has chosen, as Rex's
// quiet-meadow. Once every pair is taken it adds a number.
func (s *Server) newSessionLabel() string {
	adj := []string{"quiet", "bright", "calm", "swift", "amber", "misty", "golden", "silver", "gentle", "bold"}
	noun := []string{"meadow", "river", "harbor", "forest", "canyon", "summit", "valley", "island", "garden", "comet"}
	base := adj[mrand.IntN(len(adj))] + "-" + noun[mrand.IntN(len(noun))]
	l := base
	for n := 2; slices.ContainsFunc(s.rsessions, func(rs *rsession) bool { return rs.model.Label == l || rs.chosen == l }); n++ {
		l = base + "-" + strconv.Itoa(n)
	}
	return l
}

// savedState is what the server keeps on disk, to start its sessions
// again: their views, and how to start each block anew.
type savedState struct {
	Sessions []savedSession `json:"sessions"`
	// Left is what closed here while its host was away, to be closed there.
	Left map[string][]hostLeft `json:"left,omitempty"`
}

type savedSession struct {
	View    sessionModel            `json:"view"`
	Chosen  string                  `json:"chosen,omitempty"`
	History []focusEntry            `json:"history,omitempty"`
	Blocks  map[string]BlockOptions `json:"blocks"`
	// Flavors are the blocks' flavors; a block saved before blocks kept
	// theirs is a shell.
	Flavors map[string]string `json:"flavors"`
	// Tunnels are the tunnels' options, as they came.
	Tunnels map[string]json.RawMessage `json:"tunnels,omitempty"`
	// Resume are the programs a trust rule lets the blocks start again.
	Resume map[string]savedResume `json:"resume,omitempty"`
	// Plugins are the blocks plugins run, and Far those hosts do.
	Plugins map[string]savedPluginBlock `json:"plugins,omitempty"`
	Far     map[string]savedFarBlock    `json:"far,omitempty"`
}

// savedResume is a block's chosen, trusted Program Resume record, as a
// restart runs it.
type savedResume struct {
	Program string   `json:"program"`
	Rule    string   `json:"rule"`
	Command []string `json:"command"`
	// ProgramPath is the file a restart runs for the command's bare name,
	// found when the program started: not what PATH finds at restart.
	ProgramPath string   `json:"program_path,omitempty"`
	Cwd         string   `json:"cwd,omitempty"`
	Env         []string `json:"env,omitempty"`
}

func (s *Server) statePath() string { return filepath.Join(s.dir, "state.json") }

// save writes the sessions to disk, each block with the directory it
// works in now.
func (s *Server) save() {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.saved || !s.opts.Restore {
		return
	}
	s.mu.Lock()
	st := savedState{Sessions: []savedSession{}}
	blocks := map[string]*block{}
	for _, rs := range s.rsessions {
		ss := savedSession{View: rs.model, Chosen: rs.chosen, History: rs.history, Blocks: map[string]BlockOptions{}, Flavors: map[string]string{}}
		for _, id := range rs.model.blockIDs() {
			b := s.blocks[id]
			blocks[id] = b
			if b != nil && b.plug != nil {
				if ss.Plugins == nil {
					ss.Plugins = map[string]savedPluginBlock{}
				}
				ss.Plugins[id] = savedPluginBlock{Plugin: b.plug.plugin, Options: b.plug.options, UI: b.plug.ui}
			}
			if b != nil && b.far != nil {
				if ss.Far == nil {
					ss.Far = map[string]savedFarBlock{}
				}
				ss.Far[id] = b.far.saved(b)
			}
		}
		st.Sessions = append(st.Sessions, ss)
	}
	for host, l := range s.links {
		if owed := l.owed(); len(owed) > 0 {
			if st.Left == nil {
				st.Left = map[string][]hostLeft{}
			}
			st.Left[host] = owed
		}
	}
	b, err := json.Marshal(st)
	s.mu.Unlock()
	if err != nil {
		log.Printf("rex: saving the sessions: %v", err)
		return
	}
	// The blocks' directories, found without holding the server, in a
	// copy: st still points into the live model.
	st = savedState{}
	json.Unmarshal(b, &st)
	for i, ss := range st.Sessions {
		for _, id := range ss.View.blockIDs() {
			blk := blocks[id]
			if blk == nil {
				continue
			}
			st.Sessions[i].Flavors[id] = blk.flavor
			if blk.tun != nil {
				if st.Sessions[i].Tunnels == nil {
					st.Sessions[i].Tunnels = map[string]json.RawMessage{}
				}
				st.Sessions[i].Tunnels[id] = blk.tun.raw
			}
			// An fs or audio block, which runs no program, keeps its
			// flavor alone: it does not start again. A plugin's block, or a
			// host's, was saved above.
			if blk.plug != nil || blk.far != nil || blk.tun != nil || blk.fsDir != "" || blk.creator == audio {
				continue
			}
			if blk.walk != nil {
				blk.mu.Lock()
				st.Sessions[i].Blocks[id] = BlockOptions{Step: blk.walk.step}
				blk.mu.Unlock()
				continue
			}
			o := blk.opts
			dir, cols, rows := blk.dir()
			if dir != "" {
				o.Dir = dir
			}
			o.Size = &TerminalSize{Columns: uint32(cols), Rows: uint32(rows)}
			o.InitialInput = "" // typed once, as the block started
			blk.mu.Lock()
			o.Theme = blk.theme // as set_theme left it, for the program that starts again
			blk.mu.Unlock()
			st.Sessions[i].Blocks[id] = o
			if r := blk.resumeToSave(); r != nil {
				if st.Sessions[i].Resume == nil {
					st.Sessions[i].Resume = map[string]savedResume{}
				}
				st.Sessions[i].Resume[id] = *r
			}
		}
	}
	b, _ = json.Marshal(st)
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		log.Printf("rex: saving the sessions: %v", err)
		return
	}
	os.Rename(tmp, s.statePath())
}

// load starts the saved sessions again, each block anew in the directory
// it worked in; a block that cannot start leaves its window's layout.
func (s *Server) load() {
	b, err := os.ReadFile(s.statePath())
	var st savedState
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		// Set aside: the next save would replace the one, and the load after
		// it remove the other.
		log.Printf("rex: the saved sessions could not be read, and are kept as %s.bad: %v", s.statePath(), err)
		for _, path := range []string{s.statePath(), filepath.Join(s.dir, "blocks")} {
			os.RemoveAll(path + ".bad")
			os.Rename(path, path+".bad")
		}
		return
	}
	// Held as adopt needs it: the watches of blocks started for earlier
	// sessions read the sessions while later ones load.
	// Jobs a restart before left unread are of no use now.
	jobs := filepath.Join(s.dir, "terminal", "resume-jobs")
	os.RemoveAll(jobs)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ss := range st.Sessions {
		rs := &rsession{model: ss.View, chosen: ss.Chosen, history: ss.History}
		if rs.chosen == "" { // saved before the server kept it
			rs.chosen = rs.model.Label
		}
		for _, e := range rs.history {
			s.focusSeq = max(s.focusSeq, e.Seq)
		}
		var started []*block
		again := func(id string) bool {
			// A block starts again as a shell, in its directory, as in Rex:
			// its command is not run again, though a program a trust rule
			// lets resume starts as the shell's first job.
			o := ss.Blocks[id]
			o.Command, o.Args, o.raw = nil, nil, ss.Tunnels[id]
			if o.Shell == "none" {
				o.Shell = ""
			}
			if r, ok := ss.Resume[id]; ok {
				argv := r.Command
				if r.ProgramPath != "" {
					argv = append([]string{r.ProgramPath}, argv[1:]...)
				}
				o.job = &resumeJob{root: jobs, argv: argv, vars: r.Env, program: r.Program, rule: r.Rule}
				if r.Cwd != "" {
					o.Dir = r.Cwd
				}
			}
			if st, err := os.Stat(o.Dir); err != nil || !st.IsDir() {
				o.Dir = ""
			}
			flavor := ss.Flavors[id]
			if flavor == "" {
				flavor = ShellFlavor
			}
			if _, far := ss.Far[id]; flavor == FSFlavor && !far {
				// shortcut: an fs block's options are not kept, so it does not start again with its session; keep them as a tunnel's are when one must.
				return false
			}
			var blk *block
			if saved, ok := ss.Plugins[id]; ok {
				blk, err = s.savedBlock(id, rs.model.ID, flavor, saved)
			} else if saved, ok := ss.Far[id]; ok {
				blk, err = s.savedFar(id, flavor, saved)
			} else {
				blk, err = s.startBlock(id, rs.model.ID, flavor, o, nil)
			}
			if err != nil {
				log.Printf("rex: starting block %s again: %v", id, err)
				return false
			}
			started = append(started, blk)
			return true
		}
		for _, w := range slices.Clone(rs.model.Windows) {
			if w.LayerID == "" { // saved before windows had layers
				w.LayerID = newID("layer")
			}
			for _, id := range w.blocks() {
				if !again(id) {
					// Not removeBlock: the server never had the block, and
					// no client hears of its going.
					s.unplace(rs, w, id)
				}
			}
		}
		for _, b := range slices.Clone(rs.model.Detached) {
			if !again(b.ID) {
				rs.takeDetached(b.ID)
			}
		}
		rs.closing = nil // no client hears a session start again
		if rs.model.Windows == nil {
			rs.model.Windows = []*windowModel{}
		}
		s.rsessions = append(s.rsessions, rs)
		s.adopt(rs, nil, started, nil)
		if b := s.blocks[rs.focused()]; b != nil && b.far != nil {
			b.far.focused = true // as its host was told before
		}
	}
	for host, left := range st.Left {
		l, done := s.link(host)
		l.mu.Lock()
		l.closing = append(l.closing, left...)
		l.mu.Unlock()
		go done() // it takes the lock held here
	}
	s.sweepSnapshots()
}
