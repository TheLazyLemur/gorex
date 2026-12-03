//go:build darwin || linux || windows

package rex

import (
	"encoding/json"
	"log"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// rsession is a session of the server: its view, and per window the
// blocks by when they had the focus last, the latest last, so that
// closing a block gives the focus back to the one before.
type rsession struct {
	model sessionModel
	// chosen is the label the server picked for the session, which an
	// empty session.set_label restores.
	chosen string
	recent map[string][]string
}

// sessionModel is the server's record of a session, saved as it is;
// session.view shows it as Rex's view.
type sessionModel struct {
	ID       string         `json:"session_id"`
	Label    string         `json:"label"`
	Revision uint64         `json:"revision"`
	Active   string         `json:"active_window_id,omitempty"`
	Windows  []*windowModel `json:"windows"`
}

// windowModel is a window of a session: its one layer, the tiled one,
// and its layout.
type windowModel struct {
	ID      string      `json:"window_id"`
	LayerID string      `json:"layer_id,omitempty"`
	Label   string      `json:"label"`
	Layout  *LayoutNode `json:"layout"`
	Focus   string      `json:"focused_block_id,omitempty"`
	Zoom    string      `json:"zoomed_block_id,omitempty"`
}

// ctrl is a control connection: its lines go out in order through out,
// and it hears the events of the sessions it attached to.
type ctrl struct {
	conn net.Conn
	out  chan []byte
	// id never changes, and seq is the order the connections opened in.
	// label and sessions are the server's to change, under its lock.
	id        string
	seq       int
	connected time.Time
	// kind is the kind of client the connection said it is; none yet.
	kind     string
	label    string
	sessions map[string]bool
}

// start starts the blocks of a layout a request gives, returning the
// layout with their IDs; if one fails, those it started end.
func (s *Server) start(req *LayoutNode) (*LayoutNode, []*block, error) {
	var started []*block
	var walk func(n *LayoutNode) (*LayoutNode, error)
	walk = func(n *LayoutNode) (*LayoutNode, error) {
		if n.Split != nil {
			before, err := walk(n.Split.Before)
			if err != nil {
				return nil, err
			}
			after, err := walk(n.Split.After)
			if err != nil {
				return nil, err
			}
			return &LayoutNode{Split: &LayoutSplit{ID: newID("split"), Direction: n.Split.Direction, Ratio: cmp(n.Split.Ratio, 0.5), Before: before, After: after}}, nil
		}
		o := BlockOptions{}
		if n.Block.Options != nil {
			o = *n.Block.Options
		}
		b, err := newBlock(newID("block"), o)
		if err != nil {
			return nil, err
		}
		started = append(started, b)
		return &LayoutNode{Block: &LayoutBlock{ID: b.id, Label: n.Block.Label}}, nil
	}
	layout, err := walk(req)
	if err != nil {
		kill(started)
		return nil, nil, err
	}
	return layout, started, nil
}

// adopt makes started blocks the server's.
func (s *Server) adopt(rs *rsession, started []*block) {
	for _, b := range started {
		s.blocks[b.id] = b
		s.blockOrder = append(s.blockOrder, b.id)
		s.emit(rs, "block_created", map[string]string{"block_id": b.id})
		go s.watch(b)
	}
}

// watch closes a block once its program exits, unless the server is
// quitting, which keeps the blocks to start again.
func (s *Server) watch(b *block) {
	<-b.done
	s.mu.Lock()
	if s.quitting || s.blocks[b.id] != b {
		s.mu.Unlock()
		return
	}
	for _, rs := range s.rsessions {
		if w := rs.windowOf(b.id); w != nil {
			s.removeBlock(rs, w, b.id)
			s.bump(rs)
			break
		}
	}
	s.dropBlock(b.id)
	s.mu.Unlock()
	s.save()
}

// removeBlock takes a block out of its window, the other side of its
// split taking the split's place, or closes the window it was alone in.
func (s *Server) removeBlock(rs *rsession, w *windowModel, id string) *block {
	n, parent := find(w.Layout, id)
	if parent == nil {
		if bs := s.removeWindow(rs, w); len(bs) > 0 {
			return bs[0]
		}
		return nil
	}
	other := parent.Split.Before
	if other == n {
		other = parent.Split.After
	}
	*parent = *other
	if w.Zoom == id {
		w.Zoom = ""
	}
	rs.recent[w.ID] = slices.DeleteFunc(rs.recent[w.ID], func(b string) bool { return b == id })
	if w.Focus == id {
		w.Focus = ""
		if r := rs.recent[w.ID]; len(r) > 0 {
			rs.focus(w, r[len(r)-1])
		} else {
			rs.focus(w, w.Layout.Blocks()[0])
		}
	}
	s.emit(rs, "block_closed", map[string]string{"block_id": id})
	return s.dropBlock(id)
}

// removeWindow closes a window, returning its blocks; the window after
// it becomes the active one, or the one before when it was last.
func (s *Server) removeWindow(rs *rsession, w *windowModel) []*block {
	var out []*block
	for _, id := range w.Layout.Blocks() {
		s.emit(rs, "block_closed", map[string]string{"block_id": id})
		if b := s.dropBlock(id); b != nil {
			out = append(out, b)
		}
	}
	i := slices.Index(rs.model.Windows, w)
	rs.model.Windows = slices.Delete(rs.model.Windows, i, i+1)
	delete(rs.recent, w.ID)
	s.emit(rs, "window_closed", map[string]string{"window_id": w.ID})
	if rs.model.Active == w.ID {
		rs.model.Active = ""
		if len(rs.model.Windows) > 0 {
			s.activate(rs, rs.model.Windows[min(i, len(rs.model.Windows)-1)])
		}
	}
	return out
}

// dropBlock forgets a block, returning it.
func (s *Server) dropBlock(id string) *block {
	b := s.blocks[id]
	delete(s.blocks, id)
	s.blockOrder = slices.DeleteFunc(s.blockOrder, func(o string) bool { return o == id })
	if len(s.blocks) == 0 {
		s.idleFrom = time.Now()
	}
	return b
}

// kill ends blocks the model let go of, aside: a program that ignores
// the hangup holds its block a second.
func kill(bs []*block) {
	for _, b := range bs {
		if b != nil {
			go b.kill()
		}
	}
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

// focus focuses a block of a window, ending a zoom of another, and
// reports whether the focus moved.
func (rs *rsession) focus(w *windowModel, id string) bool {
	if w.Focus == id {
		return false
	}
	w.Focus = id
	if w.Zoom != "" && w.Zoom != id {
		w.Zoom = ""
	}
	r := slices.DeleteFunc(rs.recent[w.ID], func(b string) bool { return b == id })
	rs.recent[w.ID] = append(r, id)
	return true
}

// bump raises the session's revision and tells the clients the view
// changed.
func (s *Server) bump(rs *rsession) {
	rs.model.Revision++
	s.emit(rs, "session_view_changed", map[string]uint64{"revision": rs.model.Revision})
}

// emit sends a session's event to the connections attached to it. A
// connection too far behind to take it is dropped.
func (s *Server) emit(rs *rsession, typ string, payload any) {
	p, _ := json.Marshal(payload)
	se, _ := json.Marshal(SessionEvent{SessionID: rs.model.ID, Event: Event{Type: typ, Payload: p}})
	line, _ := json.Marshal(Response{Event: &Event{Type: "session_event", Payload: se}})
	line = append(line, '\n')
	for c := range s.ctrls {
		if !c.sessions[rs.model.ID] {
			continue
		}
		select {
		case c.out <- line:
		default:
			log.Print("rex: a client fell behind on events; dropping it")
			c.conn.Close()
			delete(s.ctrls, c)
		}
	}
}

func (s *Server) rsession(id string) (*rsession, error) {
	for _, rs := range s.rsessions {
		if rs.model.ID == id {
			return rs, nil
		}
	}
	return nil, apiErr(CodeSessionNotFound, "no session %q", id)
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
		return nil, apiErr(CodeConflict, "the session has no windows")
	}
	if w := rs.window(id); w != nil {
		return w, nil
	}
	return nil, apiErr(CodeNotFound, "window %s is not in the session", id)
}

// windowOf returns the window whose layout holds a block or a split.
func (rs *rsession) windowOf(id string) *windowModel {
	if id == "" {
		return nil
	}
	for _, w := range rs.model.Windows {
		if n, _ := find(w.Layout, id); n != nil {
			return w
		}
	}
	return nil
}

// find returns the node of a block or a split, and its parent.
func find(n *LayoutNode, id string) (node, parent *LayoutNode) {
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
func viewOf(rs *rsession) SessionView {
	v := SessionView{Revision: rs.model.Revision, SessionID: ID(rs.model.ID), Label: rs.model.Label, ActiveWindowID: ID(rs.model.Active)}
	for _, w := range rs.model.Windows {
		l := LayerView{LayerID: ID(w.LayerID), Kind: "tiled", Bounds: [4]float64{0, 0, 1, 1}, Layout: viewNode(w.Layout, [4]float64{0, 0, 1, 1}), Blocks: []ViewBlock{}}
		w.Layout.walk(func(b *LayoutBlock) {
			// The shell is the one flavor GoRex's terminal creator has.
			l.Blocks = append(l.Blocks, ViewBlock{BlockID: ID(b.ID), Label: b.Label, CreatorName: TerminalCreator, Flavor: ShellFlavor})
		})
		v.Windows = append(v.Windows, WindowView{
			WindowID: ID(w.ID), Label: labelOf(w), FocusedBlockID: ID(w.Focus), TiledZoomedBlockID: ID(w.Zoom), Layers: []LayerView{l},
		})
	}
	return v
}

// viewNode returns a layout's node in a view, the node in rect, which is
// x, y, width and height.
func viewNode(n *LayoutNode, rect [4]float64) *ViewNode {
	if n.Block != nil {
		return &ViewNode{Rect: rect, BlockID: ID(n.Block.ID)}
	}
	sp := n.Split
	before, after := rect, rect
	if sp.Direction == "horizontal" {
		before[2] = rect[2] * sp.Ratio
		after[0], after[2] = rect[0]+before[2], rect[2]*(1-sp.Ratio)
	} else {
		before[3] = rect[3] * sp.Ratio
		after[1], after[3] = rect[1]+before[3], rect[3]*(1-sp.Ratio)
	}
	return &ViewNode{Rect: rect, Split: &ViewSplit{
		SplitID: ID(sp.ID), Direction: sp.Direction, Ratio: sp.Ratio,
		Before: viewNode(sp.Before, before), After: viewNode(sp.After, after),
	}}
}

func labelOf(w *windowModel) string {
	if w.Label == "" {
		return DefaultWindowLabel(w.ID)
	}
	return w.Label
}

func checkLabel(label string) error {
	if len([]rune(label)) > 128 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return apiErr(CodeBadRequest, "a label has at most 128 characters and no control characters")
	}
	return nil
}

// checkLayout checks a layout a request gives before any block starts.
func checkLayout(n *LayoutNode) error {
	switch {
	case n == nil || (n.Block == nil) == (n.Split == nil):
		return apiErr(CodeBadRequest, "a layout node holds either block or split")
	case n.Block != nil:
		if n.Block.Flavor == "" {
			return apiErr(CodeBadRequest, "a block needs a flavor")
		}
		if n.Block.Flavor != ShellFlavor {
			return apiErr(CodeNotFound, "no creator provides %q", n.Block.Flavor)
		}
		return nil
	}
	sp := n.Split
	if !validDirection(sp.Direction) || sp.Ratio < 0 || sp.Ratio >= 1 {
		return apiErr(CodeBadRequest, "a split needs a direction and a ratio between 0 and 1")
	}
	if err := checkLayout(sp.Before); err != nil {
		return err
	}
	return checkLayout(sp.After)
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
}

type savedSession struct {
	View   sessionModel            `json:"view"`
	Chosen string                  `json:"chosen,omitempty"`
	Recent map[string][]string     `json:"recent,omitempty"`
	Blocks map[string]BlockOptions `json:"blocks"`
}

func statePath() string { return filepath.Join(Dir(), "state.json") }

// save writes the sessions to disk, each block with the directory it
// works in now.
func (s *Server) save() {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	st := savedState{Sessions: []savedSession{}}
	blocks := map[string]*block{}
	for _, rs := range s.rsessions {
		ss := savedSession{View: rs.model, Chosen: rs.chosen, Recent: rs.recent, Blocks: map[string]BlockOptions{}}
		for _, w := range rs.model.Windows {
			for _, id := range w.Layout.Blocks() {
				blocks[id] = s.blocks[id]
			}
		}
		st.Sessions = append(st.Sessions, ss)
	}
	b, err := json.Marshal(st)
	s.mu.Unlock()
	if err != nil {
		log.Printf("rex: saving the sessions: %v", err)
		return
	}
	// The blocks' directories, found without holding the server.
	json.Unmarshal(b, &st)
	for i, ss := range st.Sessions {
		for _, w := range ss.View.Windows {
			for _, id := range w.Layout.Blocks() {
				blk := blocks[id]
				if blk == nil {
					continue
				}
				o := blk.opts
				in := blk.info()
				o.Dir, o.Cols, o.Rows = in.Dir, in.Cols, in.Rows
				if o.Dir == "" {
					o.Dir = blk.opts.Dir
				}
				st.Sessions[i].Blocks[id] = o
			}
		}
	}
	b, _ = json.Marshal(st)
	tmp := statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		log.Printf("rex: saving the sessions: %v", err)
		return
	}
	os.Rename(tmp, statePath())
}

// load starts the saved sessions again, each block anew in the directory
// it worked in; a block that cannot start leaves its window's layout.
func (s *Server) load() {
	b, err := os.ReadFile(statePath())
	if err != nil {
		return
	}
	var st savedState
	if err := json.Unmarshal(b, &st); err != nil {
		log.Printf("rex: the saved sessions: %v", err)
		return
	}
	for _, ss := range st.Sessions {
		rs := &rsession{model: ss.View, chosen: ss.Chosen, recent: ss.Recent}
		if rs.chosen == "" { // saved before the server kept it
			rs.chosen = rs.model.Label
		}
		if rs.recent == nil {
			rs.recent = map[string][]string{}
		}
		var started []*block
		for _, w := range slices.Clone(rs.model.Windows) {
			if w.LayerID == "" { // saved before windows had layers
				w.LayerID = newID("layer")
			}
			for _, id := range w.Layout.Blocks() {
				o := ss.Blocks[id]
				if st, err := os.Stat(o.Dir); err != nil || !st.IsDir() {
					o.Dir = ""
				}
				blk, err := newBlock(id, o)
				if err == nil {
					started = append(started, blk)
					continue
				}
				log.Printf("rex: starting block %s again: %v", id, err)
				s.removeBlock(rs, w, id)
			}
		}
		if rs.model.Windows == nil {
			rs.model.Windows = []*windowModel{}
		}
		s.rsessions = append(s.rsessions, rs)
		s.adopt(rs, started)
	}
}
