package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
)

// A tab's height and its natural width's bounds, and the size of its
// program tiles, each behind the front one peeking out by tileStep.
const (
	tabH     = 28
	tabMaxW  = 214
	tabMinW  = 120
	tileW    = 21
	tileH    = 16
	tileStep = 5
)

// tabStrip draws the window's tabs in a pill-shaped track.
func (a *App) tabStrip(c *ui.Context, k *colors) {
	tabs := slices.Clone(a.tabs) // the tabs can change while they are drawn
	widths := make([]float32, len(tabs))
	basis := float32(4 + max(len(tabs)-1, 0))
	for i, t := range tabs {
		widths[i] = tabWidth(c, t)
		basis += widths[i]
	}
	track := ui.Row(c).Basis(basis).Shrink(1).MinWidth(0).Height(tabH + 4).Padding(2).Radius((tabH + 4) / 2).
		AlignItems(ui.Center).ClipX().DragWindow().Role(ui.RoleTabList).Label("Tabs")
	border := k.trackBorder
	switch {
	case prefs.TabsFill && len(tabs) < 2:
		// A lone tab filling the bar needs no track around it.
		track.Background(ui.Transparent)
		border = ui.Transparent
	case glassStyle():
		track.Material(a.barGlass(k))
	default:
		track.Background(k.track)
	}
	track.Border(0.5, border)
	if prefs.TabsFill {
		track.Grow(1)
		clear(widths) // 0: the tabs share the room equally
	}
	switch d := a.dropOn(track).(type) {
	case *paneDrag:
		a.later(c, func() { a.paneDragNewTab(d.pane) })
	case *tabDrag:
		a.later(c, func() { a.dropTabs(d, d.session, "") })
	}
	track.Children(func() {
		for i, t := range tabs {
			if i > 0 {
				sep := k.tabSep
				if i == a.active || i-1 == a.active {
					sep = ui.Transparent
				}
				ui.Box(c).Size(1, 16).Shrink(0).Background(sep)
			}
			a.tabItem(c, k, i, t, widths[i])
		}
	})
}

// tabWidth is how wide a tab would like to be.
func tabWidth(c *ui.Context, t *Tab) float32 {
	name, detail := t.label()
	label, _ := c.MeasureText(0, tabLabel(name, detail, ui.Color{}, ui.Color{})...)
	var tiles float32
	if n := tileCount(); n > 0 {
		tiles = tileW + tileStep*float32(max(min(len(t.panes())-1, n-1), 0)) + 2
	}
	return min(max(6+tiles+9+label+9+18+10, tabMinW), tabMaxW)
}

// tabLabel is a tab's name and, fainter, its detail.
func tabLabel(name, detail string, nameColor, detailColor ui.Color) []ui.Span {
	return []ui.Span{
		{Text: name, Font: titleFamily, Size: 13.5, Weight: 500, Color: nameColor},
		{Text: " " + detail, Font: titleFamily, Size: 13.5, Weight: 400, Color: detailColor},
	}
}

// titleFree is the room the title bar keeps after the tabs, to drag the
// window by.
const titleFree = 56

// tabItem draws the window's tab i, width wide or growing when 0.
func (a *App) tabItem(c *ui.Context, k *colors, i int, t *Tab, width float32) {
	name, detail := t.label()
	active := i == a.active
	e := ui.Row(c.Key(t.ID)).Height(tabH).Basis(width).Shrink(1).MinWidth(64).Padding(0, 10, 0, 6).Gap(9).
		AlignItems(ui.Center).Radius(tabH / 2).Role(ui.RoleTab).Selected(active).Label(name + " " + detail)
	if width == 0 {
		e.Grow(1)
	}
	if active {
		e.Background(k.tabActive).Shadow(0, 1, 2, 0, k.shadow).Shadow(0, 2, 8, 0, k.shadow)
	} else if e.Hovered() {
		e.Background(k.hover)
	}
	// Colors only: a tab sliding to a new place would lie over its
	// neighbour, which then misses presses meant for it (#68).
	e.Transition(ui.ElementTransition{Duration: 160 * time.Millisecond, Colors: true})
	a.tabDragged(c, k, e, a.session, a.tabs, t)
	torn := a.torn[t.WID] != nil
	if torn {
		e.Opacity(0.5).Tooltip("In its own window")
	}
	switch {
	case e.Clicked() && e.ClickModifiers()&ui.Shift != 0:
		a.pickTab(t)
	case e.Clicked():
		a.picked = nil
		if !active || torn {
			a.selectTab(i)
		}
	}
	if e.DoubleClicked() {
		a.selectTab(i)
		a.startRename()
	}
	e.ContextMenu(func(m *ui.Menu) {
		if torn {
			a.tornMenu(m, t.WID)
			return
		}
		a.tabMenu(m, t)
	})
	a.tabHover(c, k, e, a.session, t, false)
	// Read before the children: pressing the close button keeps it shown.
	hovered := e.Hovered()
	e.Children(func() {
		a.tiles(c, k, t, active, false)
		if a.renaming == t {
			a.renameField(c, t, name)
			return
		}
		nameColor := k.textMuted
		if active {
			nameColor = k.text
		}
		spans := tabLabel(name, detail, nameColor, k.textFaint)
		ui.Box(c).Grow(1).MinWidth(0).Height(18).Draw(func(p *ui.Painter, r ui.Rect) { fadeText(p, r, spans) })
		if hovered && len(a.tabs) > 1 {
			if iconButton(c, k, "x", "Close Tab", 18, 12).Tooltip(a.tip("Close Tab", "client.tab.close")).Clicked() {
				a.later(c, func() { a.closeTab(t) })
			}
		} else {
			a.tabIndicator(c, k, t)
		}
	})
}

// renameField is the field a tab is renamed in, in its place.
func (a *App) renameField(c *ui.Context, t *Tab, name string) {
	in := ui.TextInput(c, &a.renameText).Placeholder(name).Grow(1).MinWidth(0).Height(22).FontSize(13).AutoFocus()
	end := func(keep bool) {
		if keep {
			a.setTabName(t, strings.TrimSpace(a.renameText)) // "" goes back to the automatic name
		}
		a.renaming, a.renameFocus = nil, false
		a.focusReq = t.Focus
	}
	switch {
	case in.Shortcut(0, ui.KeyEscape):
		end(false)
	case in.Submitted():
		end(true)
	case in.Focused():
		a.renameFocus = true
	case a.renameFocus:
		// The field had the focus and lost it: clicking away keeps the name.
		end(true)
	}
}

// attention reports whether a pane of the tab needs attention.
func (t *Tab) attention() bool {
	return slices.ContainsFunc(t.panes(), func(p *Pane) bool { return p.attention })
}

// tabBusy reports whether a program in the tab is printing.
func (a *App) tabBusy(c *ui.Context, t *Tab) bool {
	return slices.ContainsFunc(t.panes(), func(p *Pane) bool { return a.statusOf(c, p) == statusRunning })
}

// tabMenu is a tab's context menu.
func (a *App) tabMenu(m *ui.Menu, t *Tab) {
	i := slices.Index(a.tabs, t)
	withKey := func(it *ui.MenuItem, action string) *ui.MenuItem {
		if mods, key, ok := uiKeyOf(a.keyOf(action, nil)); ok {
			it.Shortcut(mods, key)
		}
		return it
	}
	if m.Item("Rename Tab…").Chosen() {
		a.selectTab(i)
		a.startRename()
	}
	if t.Name != "" && m.Item("Reset Name").Chosen() {
		a.setTabName(t, "")
	}
	m.Separator()
	if m.Item("Move Left").Disabled(i <= 0).Chosen() {
		a.moveTab(t, i-1)
	}
	if m.Item("Move Right").Disabled(i >= len(a.tabs)-1).Chosen() {
		a.moveTab(t, i+1)
	}
	m.Separator()
	mute := "Mute Tab"
	if muted(t.WID) {
		mute = "Unmute Tab"
	}
	if m.Item(mute).Chosen() {
		a.muteTab(map[string]any{"window_id": t.WID})
	}
	wasUnread := t.unread()
	mark := "Mark as Unread"
	if wasUnread {
		mark = "Mark as Read"
	}
	if withKey(m.Item(mark), "client.tab.unread").Chosen() {
		a.markUnread(map[string]any{"window_id": t.WID, "unread": !wasUnread})
	}
	m.Separator()
	if withKey(m.Item("New Tab"), "client.tab.new").Chosen() {
		a.newTab(a.currentDir())
	}
	if m.Item("Close Tab").Chosen() {
		a.laterService(func() { a.closeTab(t) })
	}
	if m.Item("Close Other Tabs").Disabled(len(a.tabs) < 2).Chosen() {
		a.laterService(func() { a.closeOtherTabs(t) })
	}
}

// tiles draws a tab's program tiles: its focused pane's in front, and
// its other panes' stacked behind.
func (a *App) tiles(c *ui.Context, k *colors, t *Tab, active, inSidebar bool) {
	n := tileCount()
	if n == 0 {
		return
	}
	front := t.Focus
	mode := cmpOr(prefs.TabIconColor, "always")
	tile := func(p *Pane) program {
		coloured := mode == "always" || mode == "active_tabs" && active || mode == "active_panes" && active && p == front
		return tileOf(p, themeOf(a.dark), coloured)
	}
	// The sidebar shows one tile, rim included in its 20 by 20, as Rex's.
	if inSidebar {
		ui.Box(c).Size(20, 20).Shrink(0).Draw(func(pt *ui.Painter, r ui.Rect) {
			if front != nil {
				drawTile(pt, k.shadow, ui.Rect{X: r.X + 1, Y: r.Y + 1, W: r.W - 2, H: r.H - 2}, tile(front), true)
			}
		})
		return
	}
	var back []*Pane
	for _, p := range t.panes() {
		if p != front && len(back) < n-1 {
			back = append(back, p)
		}
	}
	w := tileW + tileStep*float32(len(back)) + 2
	ui.Box(c).Size(w, tileH+4).Shrink(0).Draw(func(pt *ui.Painter, r ui.Rect) {
		y := r.Y + 2
		for i := len(back) - 1; i >= 0; i-- {
			in := 0.8 * float32(i+1)
			drawTile(pt, k.tileRim, ui.Rect{X: r.X + 1 + tileStep*float32(i+1), Y: y + in, W: tileW, H: tileH - 2*in}, tile(back[i]), false)
		}
		if front != nil {
			drawTile(pt, k.tileRim, ui.Rect{X: r.X + 1, Y: y, W: tileW, H: tileH}, tile(front), true)
		}
	})
}

// tileCount is how many tiles a tab shows in the tab bar, as Show Tab
// Icons says; 0 hides them in the sidebar too.
func tileCount() int { return int(num(prefs.TabIconCount, 3)) }

// tileOf is the program whose tile a pane shows, a shell's coloured as
// Shell Icon Theme says, grey when not coloured.
func tileOf(p *Pane, th theme, coloured bool) program {
	prog := paneProgram(p)
	if prog.Shell {
		switch prefs.ShellIconTheme {
		case "theme":
			prog.TileBg, prog.TileFg = ui.Hex(th.Background), ui.Hex(th.Foreground)
		case "theme_accent":
			prog.TileBg, prog.TileFg = ui.Hex(th.Background), ui.Hex(th.ANSI[4])
		}
	}
	if !coloured {
		prog.TileBg, prog.TileFg, prog.TileBorder = ui.Hex("#8e8e93"), ui.Hex("#ffffff"), false
	}
	return prog
}

// paneProgram is the program a pane shows: its shell's while nothing
// runs in it.
func paneProgram(p *Pane) program {
	if p.info.Idle || p.info.Program == "" {
		return programOf(p.info.Shell)
	}
	return programOf(p.info.Program)
}

// drawTile draws a program's tile in r, ringed in rimColor, with its
// glyph when glyph is set.
func drawTile(p *ui.Painter, rimColor ui.Color, r ui.Rect, prog program, glyph bool) {
	const radius = 4.5
	p.Shadow(r, radius, 0, 0.5, 1.5, 0, ui.RGBA(0, 0, 0, 0.18))
	p.Fill(ui.Rect{X: r.X - 1, Y: r.Y - 1, W: r.W + 2, H: r.H + 2}, rimColor, radius+1)
	p.Fill(r, prog.TileBg, radius)
	if prog.TileBorder {
		p.Stroke(r, ui.RGBA(0, 0, 0, 0.12), radius, 0.5)
	}
	p.FillGradient(r, ui.LinearGradient{From: ui.RGBA(255, 255, 255, 0.18), To: ui.RGBA(255, 255, 255, 0), Angle: 180, End: 0.6}, radius)
	if glyph {
		s := max(11, r.H*0.6)
		p.Icon(icon(cmpOr(prog.TileGlyph, prog.Glyph)), ui.Rect{X: r.X + (r.W-s)/2, Y: r.Y + (r.H-s)/2, W: s, H: s}, prog.TileFg)
	}
}

// fadeText draws spans on one line, centred in r, fading out at the
// right where they are too wide rather than ending in an ellipsis.
func fadeText(p *ui.Painter, r ui.Rect, spans []ui.Span) {
	key := fmt.Sprintf("%.0f %v", r.W, spans)
	l, ok := fades[key]
	if !ok {
		l = layoutFade(p, r.W, spans)
		if len(fades) > 512 {
			clear(fades)
		}
		fades[key] = l
	}
	p.RichText(r.X, r.Y+(r.H-l.h)/2, 0, l.spans...)
}

// fades caches fadeText's layouts; only the UI thread uses it.
var fades = map[string]fadeLayout{}

// fadeLayout is text laid out to fade: the spans to draw, and its height.
type fadeLayout struct {
	spans []ui.Span
	h     float32
}

// layoutFade lays spans out to fit width, each character in the last 30
// of it its own span, fainter the further right it is.
func layoutFade(p *ui.Painter, width float32, spans []ui.Span) fadeLayout {
	w, h := p.MeasureText(0, spans...)
	if w <= width {
		return fadeLayout{spans, h}
	}
	const zone = 30
	from := width - zone
	var out []ui.Span
	var x float32
	for _, s := range spans {
		kept := 0 // where the part of s not yet in out starts
		for i, r := range s.Text {
			ch := s
			ch.Text = string(r)
			cw, _ := p.MeasureText(0, ch)
			if x+cw > from {
				if i > kept {
					run := s
					run.Text = s.Text[kept:i]
					out = append(out, run)
				}
				f := max(1-(x+cw/2-from)/zone, 0)
				ch.Color = s.Color.Alpha(f * f)
				// A colour of alpha 0 is no colour, drawn in the default.
				if ch.Color.A < 4 {
					return fadeLayout{out, h}
				}
				out = append(out, ch)
				kept = i + utf8.RuneLen(r)
			}
			x += cw
		}
		if kept < len(s.Text) {
			rest := s
			rest.Text = s.Text[kept:]
			out = append(out, rest)
		}
	}
	return fadeLayout{out, h}
}
