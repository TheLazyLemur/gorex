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
	// filterOpen is the tab filter's field open, hostFilterOpen its host
	// popover.
	filterOpen, hostFilterOpen bool
	collapsed                  map[string]bool
	// sideRows are the rows the sidebar drew last, in order, for its keys
	// (listkeys.go): sideHi the one highlighted, shown while sideKeys, the
	// filter having the keyboard, and scrolled to on sideReveal; sidePage
	// the rows a page holds; sideAnchor where ⇧ began extending.
	sideRows                           []sideRow
	sideHi, sidePage, sideAnchor       int
	sideKeys, sideReveal, sideAnchored bool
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
// Activity, and below them the tab filter and New Session. In place of
// the title bar (inSidebar), it has the title bar's controls above it.
func (a *App) sidebarView(c *ui.Context, k *colors, inSidebar bool) {
	ui.Column(c).Width(a.sidebarWidth()).Shrink(0).MinHeight(0).Children(func() {
		if inSidebar {
			a.sidebarTitleRow(c, k)
		}
		a.sidebarCard(c, k)
	})
}

// flatSidebar reports whether the sidebar is the window's own backdrop,
// from the window's edge with no card of its own, as Rex's is in its
// sidebar layout (seen in the user's Rex). Glass keeps its card of glass.
func flatSidebar() bool { return !tabsOnTop() && !glassStyle() }

func (a *App) sidebarCard(c *ui.Context, k *colors) {
	card := ui.Column(c).Grow(1).MinHeight(0).Clip().Role(ui.RoleGroup).Label("Sidebar")
	switch {
	case flatSidebar():
	case glassStyle():
		card.Radius(cardR).Border(0.5, k.trackBorder).Material(a.barGlass(k))
	default:
		card.Radius(cardR).Border(0.5, k.trackBorder).Background(k.track)
	}
	card.Children(func() {
		a.sideRows = a.sideRows[:0]
		scroll := ui.Scroll(c).Grow(1).MinHeight(0).Padding(2, 6, 6, 6)
		a.sidePage = max(int(scroll.Bounds().H/32), 1)
		scroll.Children(func() {
			if a.activity {
				a.activityList(c, k)
			} else {
				a.sessionList(c, k)
			}
		})
		a.sidebarFooter(c, k)
	})
}

// sidebarFooter draws Rex's footer of three buttons (seen in the user's
// Rex): the filter button, whose popover filters the hosts, and at the
// right New Session and Add Remote Host. The tab filter's field is the
// space between them (Rex's FilterContainer): it shows under the
// pointer, opens on a click or Focus Tab Filter, and closes when empty
// and left; a query hides Add Remote Host, as Rex's
// hidesRemoteHostButtonForQuery. Inferred from Rex's field names: that
// the filter button opens the popover and the space the field.
func (a *App) sidebarFooter(c *ui.Context, k *colors) {
	f := ui.Row(c).Height(49).Padding(0, 6, 0, 1).Gap(2).AlignItems(ui.Center)
	if !flatSidebar() {
		f.BorderWidth(1, 0, 0, 0).BorderColor(k.tabSep)
	}
	f.Children(func() {
		a.hostFilterButton(c, k)
		a.filterField(c, k)
		if iconButton(c, k, "stack-plus", "New Session", 28, 17).Tooltip(a.tip("New Session", "session.new")).Clicked() {
			a.later(c, a.newSession)
		}
		if a.filter == "" {
			if iconButton(c, k, "globe-plus", "Add Remote Host", 28, 17).Tooltip(a.tip("Add Remote Host", "client.host.add")).Clicked() {
				a.togglePalette(paletteAddHost)
			}
		}
	})
}

// filterField is the tab filter: the space beside the filter button,
// a field while open.
func (a *App) filterField(c *ui.Context, k *colors) {
	box := ui.Row(c).Grow(1).MinWidth(0).Height(26).Radius(13).Padding(0, 2, 0, 9).AlignItems(ui.Center).Cursor(ui.CursorText)
	if box.Clicked() {
		a.filterOpen, a.filterFocus = true, true
	}
	open := a.filterOpen || a.filterFocus || a.filter != ""
	if open || box.Hovered() {
		box.Background(k.hover)
	}
	box.Children(func() {
		if !open {
			if box.Hovered() {
				ui.Text(c, "Filter").FontSize(12.5).TextColor(k.textFaint)
			}
			return
		}
		in := ui.TextInputBase(c, &a.filter).Grow(1).MinWidth(0).FontSize(12.5).Placeholder("Filter").Label("Tab Filter")
		focused := a.filterFocus
		switch {
		case a.filterFocus:
			a.filterFocus, a.filterOpen = false, true
			in.Focus()
			c.Invalidate()
		case !in.Focused() && a.filter == "":
			a.filterOpen = false
		}
		if in.Shortcut(0, ui.KeyEscape) {
			a.filter = ""
			a.refocus()
		}
		a.sidebarKeys(c, in, focused)
		if a.filter != "" && iconButton(c, k, "circle-x", "Clear Filter", 20, 13).Tooltip("Clear Filter").Clicked() {
			a.filter = ""
		}
	})
}

// hostFilterButton is the footer's filter button, filled while the
// filter hides a host, and its popover (Rex's
// SidebarHostFilterPopoverView): All Hosts, Online Hosts, a tick for
// each host, and in Activity its idle processes and grouping.
func (a *App) hostFilterButton(c *ui.Context, k *colors) {
	glyph := "filter-circle"
	if prefs.ShownHosts != nil || prefs.OnlineHosts {
		glyph = "filter-circle-fill"
	}
	b := iconButton(c, k, glyph, "Filter Hosts", 28, 17).Tooltip("Filter Hosts")
	if b.Clicked() {
		a.hostFilterOpen = !a.hostFilterOpen
	}
	ui.PopoverBase(c, b, &a.hostFilterOpen, func(panel ui.Element) {
		panel.Margin(6, 0, 0, 0).Width(220).Padding(5).Radius(12).Background(k.panel).Border(1, k.panelBorder).
			Shadow(0, 12, 32, 0, k.shadowFocused).Gap(1)
		row := func(label, text string, checked bool) bool {
			r := ui.Row(c.Key("host filter "+label)).Height(26).Padding(0, 8, 0, 6).Gap(6).Radius(7).AlignItems(ui.Center).
				Cursor(ui.CursorPointer).Role(ui.RoleCheckBox).Checked(checked).Label(label)
			if r.Hovered() {
				r.Background(k.hover)
			}
			r.Children(func() {
				ui.Box(c).Size(14, 14).Center().Children(func() {
					if checked {
						ui.Icon(c, icon("check")).Size(13, 13).TextColor(k.text)
					}
				})
				ui.Text(c, text).FontSize(13).TextColor(k.text).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
			})
			return r.Clicked()
		}
		if row("All Hosts", "All Hosts", prefs.ShownHosts == nil && !prefs.OnlineHosts) {
			setHostFilter(nil, false)
		}
		if row("Online Hosts", "Online Hosts", prefs.OnlineHosts) {
			setHostFilter(prefs.ShownHosts, !prefs.OnlineHosts)
		}
		ui.Divider(c)
		ids, names := a.filterHosts()
		for i, id := range ids {
			if row("Show "+names[i], names[i], prefs.ShownHosts == nil || slices.Contains(prefs.ShownHosts, id)) {
				setHostFilter(toggled(prefs.ShownHosts, ids, id), prefs.OnlineHosts)
			}
		}
		if !a.activity {
			return
		}
		ui.Divider(c)
		if row("Show Idle Processes", "Show Idle Processes", on(prefs.IdleInActivity)) {
			v := !on(prefs.IdleInActivity)
			prefs.IdleInActivity = &v
			saveSettings()
		}
		ui.Divider(c)
		if row("Group by Priority", "Group by Priority", !a.bySession) {
			a.showActivity(false)
		}
		if row("Group by Session", "Group by Session", a.bySession) {
			a.showActivity(true)
		}
	})
}

// filterHosts are the hosts the host filter offers, by ID and name: this
// machine and every remote host.
func (a *App) filterHosts() (ids, names []string) {
	ids, names = []string{localHost}, []string{thisMachine()}
	for _, h := range a.hosts {
		ids, names = append(ids, h.ID), append(names, h.Label)
	}
	return ids, names
}

// toggled is shown, all of all when nil, with id ticked or unticked,
// nil again once it holds all of them.
func toggled(shown, all []string, id string) []string {
	if shown == nil {
		shown = slices.Clone(all)
	}
	if i := slices.Index(shown, id); i >= 0 {
		shown = slices.Delete(shown, i, i+1)
	} else {
		shown = append(shown, id)
	}
	if !slices.ContainsFunc(all, func(h string) bool { return !slices.Contains(shown, h) }) {
		return nil
	}
	return shown
}

func setHostFilter(shown []string, online bool) {
	prefs.ShownHosts, prefs.OnlineHosts = shown, online
	saveSettings()
}

// hostShown reports whether the host filter shows the host id, online
// or not.
func hostShown(id string, online bool) bool {
	return (prefs.ShownHosts == nil || slices.Contains(prefs.ShownHosts, id)) && (online || !prefs.OnlineHosts)
}

// hostFilterEmpty is what the sidebar says when the host filter shows
// none of the hosts, as Rex's says it, or "" when it shows some.
func (a *App) hostFilterEmpty() string {
	for _, h := range a.conns {
		if hostShown(hostKey(h), h.client != nil) {
			return ""
		}
	}
	switch {
	case prefs.ShownHosts != nil && len(prefs.ShownHosts) == 0:
		return "No hosts are selected"
	case prefs.ShownHosts == nil:
		return "All hosts are offline"
	}
	return "The selected hosts are offline"
}

// activityButton is the title row's eye that shows Activity, as Rex's
// ActivityButton: its badge a dot at its top right, knocked out of the
// eye, while a program wants the user (Rex's AttentionBadge, a dot with
// no count), and its menu groups Activity.
func (a *App) activityButton(c *ui.Context, k *colors) {
	label := map[bool]string{true: "Hide Activity", false: "Show Activity"}[a.activity]
	b := iconButton(c, k, "eye", label, 30, 19).Tooltip(a.tip(label, "client.sidebar.activity.toggle"))
	if a.activity {
		b.Background(k.panelSel)
	}
	if a.wantsAttention() {
		// Rex's badge (user's shot 01): 7 across, 7 right of and 5 above
		// the eye's centre, in the theme's info colour; working is
		// GoRex's nearest until the chrome takes the theme's (S5).
		b.Draw(func(p *ui.Painter, r ui.Rect) {
			x, y := r.X+r.W/2+7, r.Y+r.H/2-5
			p.Fill(ui.Rect{X: x - 5, Y: y - 5, W: 10, H: 10}, k.bgTop, 5)
			p.Fill(ui.Rect{X: x - 3.5, Y: y - 3.5, W: 7, H: 7}, k.working, 3.5)
		})
	}
	if b.Clicked() {
		a.toggleActivity()
	}
	b.ContextMenu(func(m *ui.Menu) { a.groupingMenu(m) })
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
	// With remote hosts, each host's sessions are under its name, a
	// connected one without any shows New Session, and the hosts let go
	// are listed below, to connect, as Rex's sidebar lists them.
	all := a.worldSessions()
	off := a.disconnectedHosts()
	headed := len(a.conns) > 1 || len(off) > 0
	if say := a.hostFilterEmpty(); say != "" {
		ui.Text(c, say).FontSize(12.5).TextColor(k.textFaint).Padding(10)
	}
	off = slices.DeleteFunc(off, func(h hostEntry) bool { return !hostShown(h.ID, false) })
	shown, first := 0, true
	for _, h := range a.conns {
		if !hostShown(hostKey(h), h.client != nil) {
			continue
		}
		var mine []sessionInfo
		for _, ss := range all {
			if ss.host == h {
				mine = append(mine, ss)
			}
		}
		if headed {
			folded := a.collapsed[hostKey(h)] && a.filter == ""
			a.hostHeader(c, k, h, folded, first)
			first = false
			if folded {
				continue
			}
			if h.client != nil && len(mine) == 0 && a.filter == "" {
				a.newSessionRow(c, k, h)
			}
		}
		shown += a.hostSessions(c, k, mine)
	}
	if shown == 0 && !headed && a.hostFilterEmpty() == "" {
		ui.Text(c, "No Results").FontSize(12.5).TextColor(k.textFaint).Padding(10)
	}
	if len(off) > 0 {
		a.disconnectedList(c, k, off)
	}
}

// hostSessions draws a host's sessions, returning how many it drew.
func (a *App) hostSessions(c *ui.Context, k *colors, list []sessionInfo) int {
	shown := 0
	for _, ss := range list {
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
	return shown
}

// sessionHeader draws a session's heading, as Rex's is a section label
// over its tabs, not a row (ui-audit.md 1.1): its name, small and dim on
// the tabs' icons' edge, the state of its tabs while folded, and, under
// the pointer, its fold and a button that opens a tab in it (Rex's
// SessionHeaderView has both; where they sit is inferred). A click on it
// folds it.
func (a *App) sessionHeader(c *ui.Context, k *colors, ss sessionInfo, tabs []*Tab, folded bool) {
	// 32 tall with the name 1.5 below its middle, as Rex's measure.
	h := ui.Row(c.Key("session "+ss.ID)).Height(32).Padding(3, 8, 0, 10).Gap(4).Radius(8).AlignItems(ui.Center).Cursor(ui.CursorPointer)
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
		if d.id != ss.ID && a.sameHost(d.id, ss.ID) {
			h.Border(1.5, k.busy.Alpha(0.6))
		}
	case *tabDrag:
		if d.session != ss.ID && a.sameHost(d.session, ss.ID) {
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
		if m.Item("New Tab in Session").Chosen() {
			a.laterService(func() { a.newTabIn(ss.ID) })
		}
	})
	h.Children(func() {
		ui.Text(c, ss.Label).FontSize(sideName() - 2).FontWeight(600).TextColor(k.textFaint).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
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
		if hovered && iconButton(c, k, "plus", "New Tab", 22, 13).Tooltip(tip).Clicked() {
			a.later(c, func() { a.newTabIn(ss.ID) })
		}
		if hovered || folded {
			ui.Icon(c, icon(map[bool]string{true: "chevron-right", false: "chevron-down"}[folded])).Size(12, 12).TextColor(k.textFaint)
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
	if err := a.hostOf(id).client.Call("session.new_window", map[string]any{"session_id": id, "layout": shell(a.currentDir(), 0, 0)}, &w); err != nil {
		a.err = err.Error()
		return
	}
	a.selectSession(map[string]any{"session_id": id, "window_id": w.WindowID})
}

// tabRow draws a tab of a session: its icon, its name and what its
// panes need. As Rex's, it is 30 tall every 32, on the session's edge,
// its icon 10 in and its name 37, selected a capsule with a light edge
// and a dark rim (ui-audit.md 1.2, 1.4).
func (a *App) tabRow(c *ui.Context, k *colors, session string, tabs []*Tab, t *Tab, selected bool) {
	e := ui.Row(c.Key("tab "+t.WID)).Height(rowH).Margin(1, 0).Padding(0, 8, 0, 10).Gap(7).Radius(rowH / 2).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).Role(ui.RoleTab).Selected(selected)
	name, detail := t.label()
	e.Label(name + " " + detail)
	hi := a.sideRowShown(sideRow{session, t.WID, "", selected})
	if hi && a.sideReveal {
		e.ScrollIntoView()
	}
	if selected {
		e.Background(k.tabActive).Border(1, k.hover).Shadow(0, 0, 0, 0.7, k.shadow)
	} else if hi || e.Hovered() {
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
		// Sidebar Text Size sizes the names, as Rex's sidebarTextPointSize,
		// in its regular weight.
		size := sideName()
		spans := tabLabel(name, detail, nameColor, k.textFaint)
		for i := range spans {
			spans[i].Size, spans[i].Weight = size, 400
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
	a.hostOf(session).client.Call("session.close_window", a.closing(t.panes(), map[string]any{"session_id": session, "window_id": t.WID}), nil)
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
	return hostShown(hostKey(ss.host), ss.host.client != nil) && a.matches(ss.Label, name, detail, r.say(), r.App)
}

// activityList draws Activity: a row for each pane whose program reports
// its status, grouped by priority, those that need the user first, or
// by session.
func (a *App) activityList(c *ui.Context, k *colors) {
	rows := a.activityRows(a.activityMatches)
	if say := a.hostFilterEmpty(); say != "" {
		ui.Text(c, say).FontSize(12.5).TextColor(k.textFaint).Padding(10)
		return
	}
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
	selected := r.session.ID == a.session && a.tab() == r.tab && r.tab.Focus == r.pane
	hi := a.sideRowShown(sideRow{r.session.ID, r.tab.WID, r.pane.Block, selected})
	if hi && a.sideReveal {
		e.ScrollIntoView()
	}
	if selected {
		e.Background(k.tabActive)
	} else if hi || e.Hovered() {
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
	case ok && r.State == "working" && r.Progress == nil && inTabs(r.State):
		workingDots(c, k)
	case ok && r.State != "idle" && inTabs(r.State):
		e := statusIcon(c, k, r, 13).Margin(0, 3, 0, 0)
		// Animate Blocked Tabs: a blocked tab's hand pulses.
		if r.State == "blocked" && !prefs.StillBlockedTabs {
			e.Opacity(blockedPulse(c))
		}
	case t.attention() || t.unread():
		ui.Box(c).Size(7, 7).Radius(4).Background(k.attention).Margin(0, 5, 0, 0).Tooltip(map[bool]string{true: "Unread", false: "Needs attention"}[t.unread()])
	case a.tabBusy(c, t):
		activityDot(c, k.busy, 5.5)
	case muted(t.WID):
		ui.Icon(c, icon("bell-off")).Size(12, 12).TextColor(k.textFaint).Margin(0, 3, 0, 0).Tooltip("Muted")
	}
}

// blockedPulse is the opacity of a blocked tab's hand now, which fades out
// and back, and asks for the frame of its next step: a dozen a second, as
// a frame on every refresh of the display kept a core busy.
func blockedPulse(c *ui.Context) float32 {
	const period, step = 1200, 80 * time.Millisecond
	c.After(step)
	return 0.4 + 0.6*ui.Bounce(ui.EaseInOut)(float32(c.Now().UnixMilli()%period)/period)
}

// workingDots are Rex's three dots at the end of a tab whose program is
// working, a brighter one travelling along them (TabStatusIndicatorView;
// seen in the user's Rex, the middle dot lit). Which states show them is
// inferred: working without a progress, which keeps its ring.
func workingDots(c *ui.Context, k *colors) {
	const d, pitch = 4, 5.5
	const period, step = 1200, 80 * time.Millisecond
	ui.Box(c).Size(2*pitch+d, d).Shrink(0).Label("Working").Tooltip("Working").Draw(func(p *ui.Painter, r ui.Rect) {
		// Painted again a dozen times a second, the view not built: a
		// frame built anew on every refresh kept a core busy.
		p.After(step)
		at := float32(p.Now().UnixMilli()%period) / period * 3
		for i := range 3 {
			lit := max(0, 1-abs(at-float32(i)-0.5))
			p.Fill(ui.Rect{X: r.X + float32(i)*pitch, Y: r.Y, W: d, H: d}, k.textMuted.Alpha(0.4+0.6*lit), d/2)
		}
	})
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
