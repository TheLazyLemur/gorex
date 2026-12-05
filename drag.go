package main

import (
	"slices"
	"time"

	"github.com/egoist/mygo/ui"
)

// Rearranging by hand, as Rex's app: a pane dragged by its header onto a
// tab, the tab bar or beside another pane; tabs, the one dragged or those
// shift-click picked, along the tab bar or the sidebar, onto another
// session or out of the window into one of their own; sessions along the
// sidebar. Escape gives a drag up (mygo).

// dragged is a value being dragged: an element takes them all, as mygo
// lets an element take values of one type.
type dragged interface{ isDragged() }

// paneDrag is a pane dragged by its header.
type paneDrag struct{ pane *Pane }

// tabDrag is tabs dragged, of one session, in their order.
type tabDrag struct {
	session string
	wids    []string
}

// sessionDrag is a session dragged by its row in the sidebar.
type sessionDrag struct{ id string }

func (*paneDrag) isDragged()    {}
func (*tabDrag) isDragged()     {}
func (*sessionDrag) isDragged() {}

// DragCount is how many tabs go, which the copy under the pointer shows.
func (d *tabDrag) DragCount() int { return len(d.wids) }

// springDelay is how long a pane dragged over a tab waits on it before
// the tab shows, so that the pane can go beside one of its panes.
// shortcut: Rex's delay is not published; macOS's spring-loading default
// is taken, upgrade if Rex's is found.
const springDelay = 500 * time.Millisecond

// pickTab adds a tab to the tabs picked to drag together, or takes it
// off, as shift-click does; the selected tab is picked with the first.
func (a *App) pickTab(t *Tab) {
	if a.picked == nil {
		a.picked = map[string]bool{}
	}
	if len(a.picked) == 0 {
		if s := a.tab(); s != nil {
			a.picked[s.WID] = true
		}
	}
	a.picked[t.WID] = !a.picked[t.WID]
	if !a.picked[t.WID] {
		delete(a.picked, t.WID)
	}
}

// dragOf is what dragging a tab of a session drags: the tabs picked, in
// their order, when it is one of them; it alone otherwise.
func (a *App) dragOf(session string, tabs []*Tab, t *Tab) *tabDrag {
	d := &tabDrag{session: session}
	if session != a.session || !a.picked[t.WID] {
		d.wids = []string{t.WID}
		return d
	}
	for _, o := range tabs {
		if a.picked[o.WID] {
			d.wids = append(d.wids, o.WID)
		}
	}
	return d
}

// tabDragged makes e, tab t of session (whose tabs are tabs), something
// to drag and to drop tabs and panes on, and shows both: picked tabs and
// tabs a drop would go to outlined, the tab being dragged faded. A pane
// held over a tab of the window's session shows the tab after
// springDelay. Every change waits for the frame to end.
func (a *App) tabDragged(c *ui.Context, k *colors, e ui.Element, session string, tabs []*Tab, t *Tab) {
	own := session == a.session
	outline := func() { e.Border(1.5, k.busy.Alpha(0.6)) }
	e.Drag(a.dragOf(session, tabs, t))
	if own && a.picked[t.WID] {
		outline()
	}
	if e.Dragging() {
		e.Opacity(0.4)
	}
	if x, y, ok := e.DraggedOut(); ok && own {
		wids := a.dragOf(session, tabs, t).wids
		a.later(c, func() { a.tearOffAll(wids, x, y) })
	}
	switch d := a.dropOn(e).(type) {
	case *tabDrag:
		a.later(c, func() { a.dropTabs(d, session, t.WID) })
	case *paneDrag:
		if own && d.pane.Tab != t {
			a.later(c, func() { a.movePaneTo(d.pane, t) })
		}
	}
	over, _ := ui.DragOver[dragged](e)
	switch d := over.(type) {
	case *tabDrag:
		if !slices.Contains(d.wids, t.WID) && a.sameHost(d.session, session) {
			outline()
		}
	case *paneDrag:
		if !own || d.pane.Tab == t {
			return
		}
		outline()
		if a.spring.wid != t.WID {
			a.spring.wid, a.spring.since = t.WID, time.Now()
		}
		if time.Since(a.spring.since) < springDelay {
			// Keep frames coming so the hover is looked at again.
			c.Invalidate()
			return
		}
		if a.tab() != t {
			if i := slices.Index(a.tabs, t); i >= 0 {
				a.later(c, func() { a.selectTab(i) })
			}
		}
	}
}

// dropOn makes e take dragged values and returns the one dropped on it,
// nil when none was.
func (a *App) dropOn(e ui.Element) dragged {
	d, _ := ui.Drop[dragged](e)
	return d
}

// dropTabs moves dragged tabs to the place of a tab of a session, onto
// ("" for the end): along their own session as moveTab does, before it
// from another, their blocks running on. A window whose tabs all left
// shows the session they went to, unless another window does.
//
// Tabs stay on their host: one dropped on another host's session goes
// nowhere (inferred: Rex's app refuses it, by how it is unchecked).
func (a *App) dropTabs(d *tabDrag, to, onto string) {
	if slices.Contains(d.wids, onto) || !a.sameHost(d.session, to) {
		return
	}
	c := a.hostOf(to).client
	before := onto
	if d.session == to {
		tabs, _ := a.sessionTabs(to)
		i := slices.IndexFunc(tabs, func(t *Tab) bool { return t.WID == onto })
		order := slices.DeleteFunc(slices.Clone(tabs), func(t *Tab) bool { return slices.Contains(d.wids, t.WID) })
		before = ""
		if i >= 0 && i < len(order) {
			before = order[i].WID
		}
	}
	for _, wid := range d.wids {
		if d.session != to && c.Call("session.transfer_window", map[string]any{"session_id": d.session, "window_id": wid, "to_session_id": to, "focus": true}, nil) != nil {
			return
		}
		if before != "" || d.session == to {
			c.Call("session.move_window", map[string]any{"session_id": to, "window_id": wid, "before_window_id": before}, nil)
		}
	}
	a.picked = nil
	a.left(d.session, to)
}

// left shows what tabs leaving the window's session for another left: the
// other session when none stay and no other window shows it.
func (a *App) left(from, to string) {
	if from != a.session {
		return
	}
	a.sync()
	if from != to && len(a.tabs) == 0 && a.shownIn(to) == nil {
		a.showSession(to)
	}
}

// dropSession moves a session to the place of another in the sidebar's
// order, as moveTab moves tabs.
func (a *App) dropSession(id, onto string) {
	if id == onto || !a.sameHost(id, onto) {
		return
	}
	list := a.worldSessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == onto })
	order := slices.DeleteFunc(slices.Clone(list), func(s sessionInfo) bool { return s.ID == id })
	params := map[string]any{"session_id": id}
	if i >= 0 && i < len(order) {
		params["before_session_id"] = order[i].ID
	}
	a.hostOf(id).client.Call("session.move", params, nil)
}

// movePaneTo moves a pane beside the focused pane of another tab, which
// shows.
func (a *App) movePaneTo(p *Pane, to *Tab) {
	if to.Focus == nil || to.Focus == p {
		return
	}
	a.call("session.move_block", map[string]any{"block_id": p.Block, "anchor_block_id": to.Focus.Block}, nil)
	a.sync()
	if i := slices.IndexFunc(a.tabs, func(t *Tab) bool { return t.WID == to.WID }); i >= 0 {
		a.selectTab(i)
	}
}

// dropZone is where on a pane another pane dropped goes: beside it, on the
// side the pointer is nearest, or in its place, swapping, in its middle.
type dropZone int

const (
	zoneCenter dropZone = iota
	zoneLeft
	zoneRight
	zoneTop
	zoneBottom
)

// zoneAt is the zone of a pane of size w x h at (x, y) in it: the edge
// nearest, within a quarter of the pane of it, else the middle.
func zoneAt(x, y, w, h float32) dropZone {
	fx, fy := x/w, y/h
	z, d := zoneCenter, float32(0.25)
	for _, e := range []struct {
		z dropZone
		d float32
	}{{zoneLeft, fx}, {zoneRight, 1 - fx}, {zoneTop, fy}, {zoneBottom, 1 - fy}} {
		if e.d < d {
			z, d = e.z, e.d
		}
	}
	return z
}

// zoneRect is the part of a pane's card a zone shows over.
func zoneRect(r ui.Rect, z dropZone) ui.Rect {
	switch z {
	case zoneLeft:
		r.W /= 2
	case zoneRight:
		r.X, r.W = r.X+r.W/2, r.W/2
	case zoneTop:
		r.H /= 2
	case zoneBottom:
		r.Y, r.H = r.Y+r.H/2, r.H/2
	}
	return r
}

// paneDropped makes a pane's card take panes dragged onto it, showing
// where one would go, and moves one dropped there.
func (a *App) paneDropped(c *ui.Context, k *colors, card ui.Element, p *Pane) {
	zone := func() dropZone {
		x, y, _ := card.PointerPosition()
		r := card.Bounds()
		return zoneAt(x, y, r.W, r.H)
	}
	if d, ok := a.dropOn(card).(*paneDrag); ok && d.pane != p {
		z := zone()
		a.later(c, func() { a.dropPane(d.pane, p, z) })
	}
	if v, _ := ui.DragOver[dragged](card); v != nil {
		if d, ok := v.(*paneDrag); ok && d.pane != p {
			z := zone()
			card.DrawOver(func(pt *ui.Painter, r ui.Rect) {
				zr := zoneRect(r, z)
				pt.Fill(ui.Rect{X: zr.X + 4, Y: zr.Y + 4, W: zr.W - 8, H: zr.H - 8}, k.busy.Alpha(0.22), cardR-4)
			})
		}
	}
}

// dropPane puts a pane beside another, on a zone's side, or swaps the two.
func (a *App) dropPane(p, onto *Pane, z dropZone) {
	if z == zoneCenter {
		a.call("session.swap_blocks", map[string]any{"block_id": p.Block, "other_block_id": onto.Block}, nil)
	} else {
		dir, side := "horizontal", "after"
		if z == zoneTop || z == zoneBottom {
			dir = "vertical"
		}
		if z == zoneLeft || z == zoneTop {
			side = "before"
		}
		a.call("session.move_block", map[string]any{"block_id": p.Block, "anchor_block_id": onto.Block, "direction": dir, "side": side}, nil)
	}
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// paneDragNewTab moves a pane into a tab of its own at the end of the
// window's, as dropping it on the tab bar between tabs does.
func (a *App) paneDragNewTab(p *Pane) { a.paneToNewTab(p, len(a.tabs)) }
