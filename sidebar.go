package main

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
)

const (
	sidebarW = 236
	rowH     = 30
)

// sidebarState is a window's sidebar: whether it is hidden, Activity in
// place of the tabs and how Activity groups, the tab filter, and the
// sessions folded. A window's sidebar shows until it is hidden, in either
// toolbar layout, as Rex's does; its width, fold and folded sessions
// come back after a relaunch (workspace.go).
type sidebarState struct {
	noSidebar, activity, bySession bool
	// width is the sidebar's width dragged to, 0 for the default.
	width       float32
	filter      string
	filterFocus bool
	collapsed   map[string]bool
}

// toggleSidebar shows or hides the sidebar, as client.sidebar.toggle does.
func (a *App) toggleSidebar() {
	a.noSidebar = !a.noSidebar
	// With Preserve Width When Resizing Sidebar off, the window grows or
	// shrinks by the sidebar, which leaves the panes their width.
	if !on(prefs.KeepWindowWidth) && a.win != nil && !a.win.IsFullScreen() && !a.win.IsMaximized() {
		r, d := a.win.Bounds(), int(a.sidebarWidth()+a.paneGap())
		if a.noSidebar {
			d = -d
		}
		if prefs.SidebarPosition != "right" || tabsOnTop() {
			r.X -= d
		}
		r.Width += d
		a.win.SetBounds(r)
	}
	if a.noSidebar {
		a.refocus()
	}
}

// toggleActivity shows Activity in the sidebar, showing the sidebar
// first, or goes back to the tabs, as client.sidebar.activity.toggle does.
func (a *App) toggleActivity() {
	a.activity = a.noSidebar || !a.activity
	a.noSidebar = false
}

// showActivity shows Activity grouped by session or by priority.
func (a *App) showActivity(bySession bool) {
	a.noSidebar, a.activity, a.bySession = false, true, bySession
}

// focusFilter puts the keyboard in the tab filter, as
// client.sidebar.filter.focus does.
func (a *App) focusFilter() { a.noSidebar, a.filterFocus = false, true }

// refocus gives the keyboard back to the focused pane.
func (a *App) refocus() {
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// matches reports whether the filter, in any case, is in any of texts.
func (a *App) matches(texts ...string) bool {
	q := strings.ToLower(strings.TrimSpace(a.filter))
	return q == "" || strings.Contains(strings.ToLower(strings.Join(texts, " ")), q)
}

// sidebarToggle is the title bar's button that shows or hides the
// sidebar, with a dot while it is hidden and a pane needs the user.
func (a *App) sidebarToggle(c *ui.Context, k *colors) {
	label := map[bool]string{false: "Hide Sidebar", true: "Show Sidebar"}[a.noSidebar]
	b := iconButton(c, k, "panel-left", label, 30, 17).Tooltip(a.tip(label, "client.sidebar.toggle"))
	if a.noSidebar && a.wantsAttention() {
		b.Draw(func(p *ui.Painter, r ui.Rect) {
			p.Fill(ui.Rect{X: r.X + r.W - 9, Y: r.Y + 5, W: 6, H: 6}, k.attention, 3)
		})
	}
	if b.Clicked() {
		a.toggleSidebar()
	}
}

// wantsAttention reports whether a pane of any session is blocked, done
// or failed, or marked unread, in a tab that is not muted.
func (a *App) wantsAttention() bool {
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		for _, t := range tabs {
			if muted(t.WID) {
				continue
			}
			if r, ok := a.world.tabStatus(t); ok && rank(r.State) <= rank("done") || t.unread() {
				return true
			}
		}
	}
	return false
}

// sidebarView draws the sidebar: the sessions and their tabs, or
// Activity, and below them the tab filter and the Activity button. In
// place of the title bar (inSidebar), it has the title bar's controls
// above it and the host at its top.
func (a *App) sidebarView(c *ui.Context, k *colors, inSidebar bool) {
	ui.Column(c).Width(a.sidebarWidth()).Shrink(0).MinHeight(0).Children(func() {
		if inSidebar {
			a.sidebarTitleRow(c, k)
		}
		a.sidebarCard(c, k, inSidebar)
	})
}

func (a *App) sidebarCard(c *ui.Context, k *colors, inSidebar bool) {
	ui.Column(c).Grow(1).MinHeight(0).Radius(cardR).Clip().
		Background(k.track).Border(0.5, k.trackBorder).Role(ui.RoleGroup).Label("Sidebar").Children(func() {
		if inSidebar {
			ui.Row(c).Padding(6, 6, 0, 6).Children(func() { a.hostChip(c, k) })
		}
		ui.Scroll(c).Grow(1).MinHeight(0).Padding(6).Children(func() {
			if a.activity {
				a.activityList(c, k)
			} else {
				a.sessionList(c, k)
			}
		})
		a.sidebarFooter(c, k)
	})
}

// sidebarFooter draws the tab filter and the button that shows Activity,
// whose menu groups it.
func (a *App) sidebarFooter(c *ui.Context, k *colors) {
	ui.Row(c).Height(40).Padding(0, 6, 0, 10).Gap(6).AlignItems(ui.Center).BorderWidth(1, 0, 0, 0).BorderColor(k.tabSep).Children(func() {
		ui.Icon(c, icon("list-filter")).Size(14, 14).TextColor(k.textFaint)
		in := ui.TextInputBase(c, &a.filter).Grow(1).MinWidth(0).FontSize(12.5).Placeholder("Filter").Label("Tab Filter")
		if a.filterFocus {
			a.filterFocus = false
			in.Focus()
			c.Invalidate()
		}
		if in.Shortcut(0, ui.KeyEscape) {
			a.filter = ""
			a.refocus()
		}
		if in.Submitted() {
			a.openFirstMatch()
		}
		label := map[bool]string{true: "Hide Activity", false: "Show Activity"}[a.activity]
		b := iconButton(c, k, "activity", label, 28, 15).Tooltip(a.tip(label, "client.sidebar.activity.toggle"))
		if a.activity {
			b.Background(k.panelSel)
		}
		if b.Clicked() {
			a.toggleActivity()
		}
		b.ContextMenu(func(m *ui.Menu) { a.groupingMenu(m) })
	})
}

func (a *App) groupingMenu(m *ui.Menu) {
	if m.Item("Group by Priority").Checked(!a.bySession).Chosen() {
		a.showActivity(false)
	}
	if m.Item("Group by Session").Checked(a.bySession).Chosen() {
		a.showActivity(true)
	}
}

// sessionList draws each session, its tabs below it unless it is
// folded or the filter matches none of them.
func (a *App) sessionList(c *ui.Context, k *colors) {
	ui.Row(c).Height(26).Padding(0, 4, 0, 8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "Sessions").FontSize(11.5).FontWeight(600).TextColor(k.textFaint).Grow(1)
		if iconButton(c, k, "plus", "New Session", 22, 14).Tooltip(a.tip("New Session", "session.new")).Clicked() {
			a.later(c, a.newSession)
		}
	})
	shown := 0
	for _, ss := range a.worldSessions() {
		tabs, active := a.sessionTabs(ss.ID)
		var rows []int
		for i, t := range tabs {
			name, detail := t.label()
			if a.matches(ss.Label, name, detail) {
				rows = append(rows, i)
			}
		}
		if len(rows) == 0 && a.filter != "" {
			continue
		}
		shown++
		folded := a.collapsed[ss.ID] && a.filter == ""
		a.sessionHeader(c, k, ss, tabs, folded)
		if folded {
			continue
		}
		for _, i := range rows {
			a.tabRow(c, k, ss.ID, tabs, tabs[i], ss.ID == a.session && i == active)
		}
	}
	if shown == 0 {
		ui.Text(c, "No Results").FontSize(12.5).TextColor(k.textFaint).Padding(10)
	}
}

// sessionHeader draws a session's row: its fold, its name, the state of
// its tabs while folded, and a button that opens a tab in it.
func (a *App) sessionHeader(c *ui.Context, k *colors, ss sessionInfo, tabs []*Tab, folded bool) {
	h := ui.Row(c.Key("session "+ss.ID)).Height(rowH).Padding(0, 4, 0, 4).Gap(4).Radius(8).AlignItems(ui.Center).Cursor(ui.CursorPointer)
	if h.Hovered() {
		h.Background(k.hover)
	}
	// Sessions drag along the sidebar; tabs dropped on one go to its end.
	h.Drag(&sessionDrag{ss.ID})
	if h.Dragging() {
		h.Opacity(0.4)
	}
	switch d := a.dropOn(h).(type) {
	case *sessionDrag:
		a.later(c, func() { a.dropSession(d.id, ss.ID) })
	case *tabDrag:
		a.later(c, func() { a.dropTabs(d, ss.ID, "") })
	}
	switch v, _ := ui.DragOver[dragged](h); d := v.(type) {
	case *sessionDrag:
		if d.id != ss.ID {
			h.Border(1.5, k.busy.Alpha(0.6))
		}
	case *tabDrag:
		if d.session != ss.ID {
			h.Border(1.5, k.busy.Alpha(0.6))
		}
	}
	hovered := h.Hovered()
	if h.Clicked() {
		a.setCollapsed(ss.ID, !folded)
	}
	h.ContextMenu(func(m *ui.Menu) {
		if m.Item(map[bool]string{true: "Expand Session", false: "Collapse Session"}[folded]).Chosen() {
			a.setCollapsed(ss.ID, !folded)
		}
		if m.Item("Collapse Other Sessions").Chosen() {
			a.collapseOthers(ss.ID)
		}
		m.Separator()
		if m.Item("New Tab").Chosen() {
			a.laterService(func() { a.newTabIn(ss.ID) })
		}
	})
	h.Children(func() {
		ui.Icon(c, icon(map[bool]string{true: "chevron-right", false: "chevron-down"}[folded])).Size(13, 13).TextColor(k.textFaint)
		weight := 500
		if ss.ID == a.session {
			weight = 650
		}
		ui.Text(c, ss.Label).FontSize(sideName()).FontWeight(weight).TextColor(k.text).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
		if folded {
			var best *statusRecord
			for _, t := range tabs {
				if r, ok := a.world.tabStatus(t); ok && (best == nil || r.urgent(*best)) {
					best = &r
				}
			}
			if best != nil && best.State != "idle" && inTabs(best.State) {
				statusIcon(c, k, *best, 13)
			}
			ui.Text(c, fmt.Sprint(len(tabs))).FontSize(11.5).TextColor(k.textFaint).Padding(0, 4)
		}
		// New Tab's key opens a tab in the window's own session alone.
		tip := "New Tab"
		if ss.ID == a.session {
			tip = a.tip(tip, "client.tab.new")
		}
		if hovered && iconButton(c, k, "plus", "New Tab", 22, 14).Tooltip(tip).Clicked() {
			a.later(c, func() { a.newTabIn(ss.ID) })
		}
	})
}

// collapseOthers folds every session in the sidebar but id, which it
// unfolds.
func (a *App) collapseOthers(id string) {
	for _, o := range a.worldSessions() {
		a.setCollapsed(o.ID, o.ID != id)
	}
}

func (a *App) setCollapsed(id string, on bool) {
	if a.collapsed == nil {
		a.collapsed = map[string]bool{}
	}
	a.collapsed[id] = on
}

// newTabIn opens a tab in a session and shows it.
func (a *App) newTabIn(id string) {
	if id == a.session {
		a.newTab(a.currentDir())
		return
	}
	var w struct {
		WindowID string `json:"window_id"`
	}
	if err := a.client.Call("session.new_window", map[string]any{"session_id": id, "layout": shell(a.currentDir(), 0, 0)}, &w); err != nil {
		a.err = err.Error()
		return
	}
	a.selectSession(map[string]any{"session_id": id, "window_id": w.WindowID})
}

// tabRow draws a tab of a session: its tiles, its name and what its
// panes need.
func (a *App) tabRow(c *ui.Context, k *colors, session string, tabs []*Tab, t *Tab, selected bool) {
	e := ui.Row(c.Key("tab "+t.WID)).Height(rowH).Padding(0, 8, 0, 20).Gap(8).Radius(8).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).Role(ui.RoleTab).Selected(selected)
	name, detail := t.label()
	e.Label(name + " " + detail)
	if selected {
		e.Background(k.tabActive).Shadow(0, 1, 2, 0, k.shadow)
	} else if e.Hovered() {
		e.Background(k.hover)
	}
	a.tabDragged(c, k, e, session, tabs, t)
	torn := session == a.session && a.torn[t.WID] != nil
	if torn {
		e.Opacity(0.5).Tooltip("In its own window")
	}
	switch {
	case e.Clicked() && e.ClickModifiers()&ui.Shift != 0 && session == a.session:
		a.pickTab(t)
	case e.Clicked():
		a.picked = nil
		a.later(c, func() { a.openTab(session, t.WID, "") })
	}
	e.ContextMenu(func(m *ui.Menu) {
		if torn {
			a.tornMenu(m, t.WID)
			return
		}
		a.sidebarTabMenu(m, session, t)
	})
	a.tabHover(c, k, e, session, t, true)
	hovered := e.Hovered()
	e.Children(func() {
		a.tiles(c, k, t, selected, true)
		// Rename Tab names the window's own tab here when the tabs are not
		// on top.
		if a.renaming == t && !tabsOnTop() {
			a.renameField(c, t, name)
			return
		}
		nameColor := k.text
		if !selected {
			nameColor = k.textMuted
		}
		// Sidebar Text Size sizes the names, the tab's half a point larger
		// than the session's, as GoRex had them.
		size := sideName()
		spans := tabLabel(name, detail, nameColor, k.textFaint)
		for i := range spans {
			spans[i].Size = size + 0.5
		}
		ui.Box(c).Grow(1).MinWidth(0).Height(size + 5).Draw(func(p *ui.Painter, r ui.Rect) {
			fadeText(p, r, spans)
		})
		if hovered {
			if iconButton(c, k, "x", "Close Tab", 18, 12).Tooltip(a.tip("Close Tab", "client.tab.close")).Clicked() {
				a.later(c, func() { a.closeSidebarTab(session, t) })
			}
		} else {
			a.tabIndicator(c, k, t)
		}
	})
}

func (a *App) sidebarTabMenu(m *ui.Menu, session string, t *Tab) {
	if m.Item(map[bool]string{true: "Unmute Tab", false: "Mute Tab"}[muted(t.WID)]).Chosen() {
		a.muteTab(map[string]any{"window_id": t.WID})
	}
	block := ""
	if t.Focus != nil {
		block = t.Focus.Block
	}
	was := t.unread()
	if m.Item(map[bool]string{true: "Mark as Read", false: "Mark as Unread"}[was]).Disabled(block == "").Chosen() {
		if !was {
			a.markUnread(map[string]any{"block_id": block, "unread": true})
		}
		for _, p := range t.panes() {
			if was {
				markRead(p.Block)
			}
		}
	}
	m.Separator()
	if m.Item("Close Tab").Chosen() {
		a.laterService(func() { a.closeSidebarTab(session, t) })
	}
}

// closeSidebarTab closes a session's tab so that it can be undone,
// asking first as closeTab does.
func (a *App) closeSidebarTab(session string, t *Tab) {
	a.confirmClose("this tab", t.panes(), func() { a.endSidebarTab(session, t) })
}

func (a *App) endSidebarTab(session string, t *Tab) {
	a.client.Call("session.close_window", map[string]any{"session_id": session, "window_id": t.WID, "undoable": a.undoable()}, nil)
	if session == a.session {
		a.sync()
	}
}

// openTab shows a session's tab in the window, or in the window that
// shows the session, and focuses one of its panes when block names one.
func (a *App) openTab(session, wid, block string) {
	w := a
	if session == a.session {
		if i := slices.IndexFunc(a.tabs, func(t *Tab) bool { return t.WID == wid }); i >= 0 && i != a.active {
			a.selectTab(i)
		}
	} else {
		a.selectSession(map[string]any{"session_id": session, "window_id": wid})
		if o := a.shownIn(session); o != nil {
			w = o
		}
	}
	focus := func() {
		if p := w.panes[block]; p != nil {
			w.focus(p)
			w.sync()
		}
		w.refocus()
	}
	if w == a {
		focus()
	} else {
		w.update(focus)
	}
}

// openFirstMatch opens what the filter left first: a tab, or in
// Activity a pane.
func (a *App) openFirstMatch() {
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		for _, t := range tabs {
			if a.activity {
				for _, p := range t.panes() {
					if r, ok := a.world.blockStatus(p.Block); ok && a.activityMatches(ss, p, r) {
						a.openTab(ss.ID, t.WID, p.Block)
						return
					}
				}
				continue
			}
			if name, detail := t.label(); a.matches(ss.Label, name, detail) {
				a.openTab(ss.ID, t.WID, "")
				return
			}
		}
	}
}

// activityRow is a pane whose program reports its status.
type activityRow struct {
	session sessionInfo
	tab     *Tab
	pane    *Pane
	rec     statusRecord
}

// activityRows are the panes whose programs report their status that
// keep holds, in the sessions' and tabs' order.
func (a *App) activityRows(keep func(ss sessionInfo, p *Pane, r statusRecord) bool) []activityRow {
	var rows []activityRow
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		for _, t := range tabs {
			for _, p := range t.panes() {
				if r, ok := a.world.blockStatus(p.Block); ok && inActivity(r.State) && keep(ss, p, r) {
					rows = append(rows, activityRow{ss, t, p, r})
				}
			}
		}
	}
	return rows
}

func (a *App) activityMatches(ss sessionInfo, p *Pane, r statusRecord) bool {
	name, detail := p.label()
	return a.matches(ss.Label, name, detail, r.say(), r.App)
}

// activityList draws Activity: a row for each pane whose program reports
// its status, grouped by priority, those that need the user first, or
// by session.
func (a *App) activityList(c *ui.Context, k *colors) {
	rows := a.activityRows(a.activityMatches)
	if len(rows) == 0 {
		ui.Text(c, "No processes are reporting activity").FontSize(12.5).TextColor(k.textFaint).Padding(10)
		return
	}
	group := func(r activityRow) string { return states[rank(r.rec.State)].title }
	if a.bySession {
		group = func(r activityRow) string { return r.session.Label }
	}
	// Within a group, those that need the user most come first; a stable
	// sort keeps the sessions', and the tabs', order among equals.
	slices.SortStableFunc(rows, func(x, y activityRow) int {
		if !a.bySession {
			return rank(x.rec.State) - rank(y.rec.State)
		}
		return 0
	})
	for i, r := range rows {
		if i == 0 || group(rows[i-1]) != group(r) {
			ui.Text(c.Key("group "+group(r)), group(r)).Height(26).Padding(8, 8, 0, 8).FontSize(11.5).FontWeight(600).TextColor(k.textFaint).SingleLine().Ellipsis("…")
		}
		a.activityItem(c, k, r)
	}
}

// activityItem draws a pane of Activity: its state, its name, its
// progress, and what it says; by priority, the session it is in.
func (a *App) activityItem(c *ui.Context, k *colors, r activityRow) {
	e := ui.Column(c.Key("pane "+r.pane.Block)).Padding(6, 8).Gap(2).Radius(8).Cursor(ui.CursorPointer).Role(ui.RoleButton)
	name, _ := r.pane.label()
	if r.rec.App != "" && r.pane.name == "" {
		name = r.rec.App
	}
	e.Label(name + " " + states[rank(r.rec.State)].title)
	if r.session.ID == a.session && a.tab() == r.tab && r.tab.Focus == r.pane {
		e.Background(k.tabActive)
	} else if e.Hovered() {
		e.Background(k.hover)
	}
	if e.Clicked() {
		a.later(c, func() { a.openTab(r.session.ID, r.tab.WID, r.pane.Block) })
	}
	e.Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			statusIcon(c, k, r.rec, 14)
			ui.Text(c, name).FontSize(13).FontWeight(500).TextColor(k.text).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
			if p := r.rec.Progress; p != nil {
				ui.Text(c, fmt.Sprintf("%d%%", *p)).FontSize(11.5).TextColor(k.textFaint).Shrink(0)
			}
		})
		say := r.rec.say()
		if !a.bySession {
			say = strings.TrimPrefix(say+" · "+r.session.Label, " · ")
		}
		if say != "" {
			ui.Text(c, say).FontSize(12).TextColor(k.textFaint).SingleLine().Ellipsis("…").Padding(0, 0, 0, 21).MinWidth(0)
		}
	})
}

// tabIndicator shows what a tab's panes need: the state of the one that
// needs the user most, else a dot for one rung, finished or marked
// unread, else the pulse of one printing, else that the tab is muted.
func (a *App) tabIndicator(c *ui.Context, k *colors, t *Tab) {
	switch r, ok := a.world.tabStatus(t); {
	case ok && r.State != "idle" && inTabs(r.State):
		e := statusIcon(c, k, r, 13).Margin(0, 3, 0, 0)
		// Animate Blocked Tabs: a blocked tab's hand pulses.
		if r.State == "blocked" && !prefs.StillBlockedTabs {
			e.Opacity(0.4 + 0.6*e.Loop("blocked", 1200*time.Millisecond, ui.Bounce(ui.EaseInOut)))
		}
	case t.attention() || t.unread():
		ui.Box(c).Size(7, 7).Radius(4).Background(k.attention).Margin(0, 5, 0, 0).Tooltip(map[bool]string{true: "Unread", false: "Needs attention"}[t.unread()])
	case a.tabBusy(c, t):
		activityDot(c, k.busy, 5.5)
	case muted(t.WID):
		ui.Icon(c, icon("bell-off")).Size(12, 12).TextColor(k.textFaint).Margin(0, 3, 0, 0).Tooltip("Muted")
	}
}

// statusIcon draws a program's state: a raised hand while it waits for
// the user, a cross when it failed, a check when done, a ring filling
// with its progress while it works, and an empty ring when idle.
func statusIcon(c *ui.Context, k *colors, r statusRecord, size float32) ui.Element {
	tip := states[rank(r.State)].title
	if s := r.say(); s != "" {
		tip += ": " + s
	}
	switch r.State {
	case "blocked":
		return ui.Icon(c, icon("hand")).Size(size, size).TextColor(k.attention).Tooltip(tip)
	case "error":
		return ui.Icon(c, icon("circle-x")).Size(size, size).TextColor(k.failed).Tooltip(tip)
	case "done":
		return ui.Icon(c, icon("circle-check")).Size(size, size).TextColor(k.busy).Tooltip(tip)
	}
	working := r.State == "working"
	return ui.Box(c).Size(size, size).Shrink(0).Tooltip(tip).Draw(func(p *ui.Painter, b ui.Rect) {
		in := size * 0.14
		ring := ui.Rect{X: b.X + in, Y: b.Y + in, W: b.W - 2*in, H: b.H - 2*in}
		if !working {
			p.Stroke(ring, k.textFaint, ring.W/2, 1.4)
			return
		}
		p.Stroke(ring, k.working.Alpha(0.3), ring.W/2, 1.8)
		if r.Progress == nil {
			p.Fill(ui.Rect{X: ring.X + ring.W*0.3, Y: ring.Y + ring.H*0.3, W: ring.W * 0.4, H: ring.H * 0.4}, k.working, ring.W*0.2)
			return
		}
		p.StrokePath(arc(ring, float32(*r.Progress)/100), 1.8, k.working)
	})
}

// arc is the part of the circle in r that frac of a turn sweeps,
// clockwise from the top.
func arc(r ui.Rect, frac float32) *ui.Path {
	path := &ui.Path{}
	cx, cy, rad := r.X+r.W/2, r.Y+r.H/2, r.W/2
	const steps = 32
	n := max(int(frac*steps+0.5), 1)
	for i := 0; i <= n; i++ {
		a := 2*math.Pi*float64(min(frac, 1))*float64(i)/float64(n) - math.Pi/2
		x, y := cx+rad*float32(math.Cos(a)), cy+rad*float32(math.Sin(a))
		if i == 0 {
			path.MoveTo(x, y)
		} else {
			path.LineTo(x, y)
		}
	}
	return path
}
