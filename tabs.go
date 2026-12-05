package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/ui"
)

const (
	tabH     = 28
	tabMaxW  = 214
	tabMinW  = 120
	tileW    = 21
	tileH    = 16
	tileStep = 5 // how far each tile behind peeks out
)

// tabStrip draws the tabs, in a track as wide as they are, which shrinks
// with them when the title bar has no room for them all. The track is part
// of the title bar: its edges and the gaps between tabs drag the window.
func (a *App) tabStrip(c *ui.Context, k *colors) {
	widths := make([]float32, len(a.tabs))
	total := float32(4 + max(len(a.tabs)-1, 0)) // the padding and separators
	for i, t := range a.tabs {
		widths[i] = tabWidth(c, t)
		total += widths[i]
	}
	track := ui.Row(c).Basis(total).Shrink(1).MinWidth(0).Height(tabH+4).Padding(2).Radius((tabH+4)/2).
		Background(k.track).Border(0.5, k.trackBorder).AlignItems(ui.Center).ClipX().
		DragWindow().Role(ui.RoleTabList).Label("Tabs")
	// Tabs Fill Available Space stretches the tabs equally over the bar,
	// whose track shows only behind two tabs or more.
	if prefs.TabsFill {
		track.Grow(1)
		for i := range widths {
			widths[i] = 0
		}
		if len(a.tabs) < 2 {
			track.Background(ui.Transparent).Border(0, ui.Transparent)
		}
	}
	tabs := slices.Clone(a.tabs)
	// Dropped on the bar beside the tabs, a pane opens a tab of its own
	// and tabs go to the end.
	switch d := a.dropOn(track).(type) {
	case *paneDrag:
		a.later(c, func() { a.paneDragNewTab(d.pane) })
	case *tabDrag:
		a.later(c, func() { a.dropTabs(d, d.session, "") })
	}
	track.Children(func() {
		for i, t := range tabs {
			if i > 0 {
				sep := ui.Box(c).Size(1, 16).Shrink(0)
				if i != a.active && i-1 != a.active {
					sep.Background(k.tabSep)
				}
			}
			a.tabItem(c, k, i, t, widths[i])
		}
	})
}

// tabWidth returns the width a tab takes when the title bar has room: its
// tiles and its label, the label faded out past tabMaxW, and room for its
// close button or its dot.
func tabWidth(c *ui.Context, t *Tab) float32 {
	name, detail := t.label()
	w, _ := c.MeasureText(0, tabLabel(name, detail, ui.Color{}, ui.Color{})...)
	tiles := float32(0)
	if n := tileCount(false); n > 0 {
		tiles = float32(tileW + tileStep*min(len(t.panes())-1, n-1) + 2)
	}
	return min(max(6+tiles+9+w+9+18+10, tabMinW), tabMaxW)
}

// tabLabel is the label of a tab: the name and, fainter, the detail.
func tabLabel(name, detail string, nameColor, detailColor ui.Color) []ui.Span {
	return []ui.Span{
		{Text: name, Size: 13.5, Weight: 500, Color: nameColor},
		{Text: " " + detail, Size: 13.5, Weight: 400, Color: detailColor},
	}
}

// titleFree is how much of the title bar the tabs leave free, after
// them, to drag the window by.
const titleFree = 56

// tabItem draws a tab: the tiles of its panes' programs and its label.
func (a *App) tabItem(c *ui.Context, k *colors, i int, t *Tab, width float32) {
	active := i == a.active
	e := ui.Row(c.Key(t.ID)).Height(tabH).Basis(width).Shrink(1).MinWidth(64).
		Padding(0, 10, 0, 6).Gap(9).AlignItems(ui.Center).Radius(tabH / 2).Role(ui.RoleTab).Selected(active)
	if width == 0 {
		e.Grow(1)
	}
	name, detail := t.label()
	e.Label(name + " " + detail)
	if active {
		e.Background(k.tabActive).Shadow(0, 1, 2, 0, k.shadow).Shadow(0, 2, 8, 0, k.shadow)
	} else if e.Hovered() {
		e.Background(k.hover)
	}
	e.Transition(ui.ElementTransition{Colors: true, Position: true, Duration: 160 * time.Millisecond})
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
	// The tab stays hovered while its close button is pressed, which it
	// shows then.
	hovered := e.Hovered()
	e.Children(func() {
		a.tiles(c, k, t, i == a.active, false)
		if a.renaming == t {
			a.renameField(c, t, name)
			return
		}
		nameColor, detailColor := k.text, k.textFaint
		if !active {
			nameColor = k.textMuted
		}
		label := ui.Box(c).Grow(1).MinWidth(0).Height(18)
		label.Draw(func(p *ui.Painter, r ui.Rect) {
			fadeText(p, r, tabLabel(name, detail, nameColor, detailColor))
		})
		if hovered && len(a.tabs) > 1 {
			x := iconButton(c, k, "x", "Close Tab", 18, 12).Tooltip(a.tip("Close Tab", "client.tab.close"))
			if x.Clicked() {
				a.later(c, func() { a.closeTab(t) })
			}
		} else {
			a.tabIndicator(c, k, t)
		}
	})
}

// renameField edits the name of a tab in place: Enter or moving the focus
// away keeps it, Escape goes back, and an empty name follows the panes
// again.
func (a *App) renameField(c *ui.Context, t *Tab, name string) {
	in := ui.TextInput(c, &a.renameText).Placeholder(name).Grow(1).MinWidth(0).Height(22).FontSize(13).AutoFocus()
	done := func(keep bool) {
		if keep {
			a.setTabName(t, strings.TrimSpace(a.renameText))
		}
		a.renaming, a.renameFocus = nil, false
		a.focusReq = t.Focus
	}
	switch {
	case in.Shortcut(0, ui.KeyEscape):
		done(false)
	case in.Submitted():
		done(true)
	case in.Focused():
		a.renameFocus = true
	case a.renameFocus:
		done(true) // the focus went elsewhere
	}
}

func (t *Tab) attention() bool {
	for _, p := range t.panes() {
		if p.attention {
			return true
		}
	}
	return false
}

func (a *App) tabBusy(c *ui.Context, t *Tab) bool {
	for _, p := range t.panes() {
		if a.statusOf(c, p) == statusRunning {
			return true
		}
	}
	return false
}

func (a *App) tabMenu(m *ui.Menu, t *Tab) {
	if m.Item("Rename Tab…").Chosen() {
		a.selectTab(slices.Index(a.tabs, t))
		a.startRename()
	}
	if t.Name != "" && m.Item("Reset Name").Chosen() {
		a.setTabName(t, "")
	}
	m.Separator()
	i := slices.Index(a.tabs, t)
	if m.Item("Move Left").Disabled(i <= 0).Chosen() {
		a.moveTab(t, i-1)
	}
	if m.Item("Move Right").Disabled(i >= len(a.tabs)-1).Chosen() {
		a.moveTab(t, i+1)
	}
	m.Separator()
	if m.Item(map[bool]string{true: "Unmute Tab", false: "Mute Tab"}[muted(t.WID)]).Chosen() {
		a.muteTab(map[string]any{"window_id": t.WID})
	}
	was := t.unread()
	mods, key, _ := uiKeyOf(a.keyOf("client.tab.unread", nil))
	if m.Item(map[bool]string{true: "Mark as Read", false: "Mark as Unread"}[was]).Shortcut(mods, key).Chosen() {
		a.markUnread(map[string]any{"window_id": t.WID, "unread": !was})
	}
	m.Separator()
	mods, key, _ = uiKeyOf(a.keyOf("client.tab.new", nil))
	if m.Item("New Tab").Shortcut(mods, key).Chosen() {
		a.newTab(a.currentDir())
	}
	if m.Item("Close Tab").Chosen() {
		a.laterService(func() { a.closeTab(t) })
	}
	if m.Item("Close Other Tabs").Disabled(len(a.tabs) < 2).Chosen() {
		a.laterService(func() { a.closeOtherTabs(t) })
	}
}

// tiles draws the tiles of a tab's programs: the focused pane's in front,
// the others peeking out behind it, as many as Show Tab Icons says, up to
// three in the sidebar; coloured as Use Color for Tab Icons says, a
// shell's as Shell Icon Theme says.
func (a *App) tiles(c *ui.Context, k *colors, t *Tab, active, inSidebar bool) {
	n := tileCount(inSidebar)
	if n == 0 {
		return
	}
	panes := t.panes()
	front := t.Focus
	var back []*Pane
	for _, p := range panes {
		if p != front {
			back = append(back, p)
		}
	}
	if len(back) > n-1 {
		back = back[:n-1]
	}
	mode := cmpOr(prefs.TabIconColor, "always")
	coloured := func(p *Pane) bool {
		return mode == "always" || mode == "active_tabs" && active || mode == "active_panes" && active && p == front
	}
	th := themeOf(a.dark)
	w := float32(tileW + tileStep*len(back) + 2)
	ui.Box(c).Size(w, tileH+4).Shrink(0).Draw(func(p *ui.Painter, r ui.Rect) {
		y := r.Y + 2
		for i := len(back) - 1; i >= 0; i-- {
			x := r.X + 1 + float32(tileStep*(i+1))
			inset := float32(i+1) * 0.8
			drawTile(p, k, ui.Rect{X: x, Y: y + inset, W: tileW, H: tileH - 2*inset}, tileOf(back[i], th, coloured(back[i])), false)
		}
		if front != nil {
			drawTile(p, k, ui.Rect{X: r.X + 1, Y: y, W: tileW, H: tileH}, tileOf(front, th, coloured(front)), true)
		}
	})
}

// tileCount is how many tiles a tab shows, as Show Tab Icons says.
func tileCount(inSidebar bool) int {
	n := int(num(prefs.TabIconCount, 3))
	if inSidebar {
		n = min(n, 3)
	}
	return n
}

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

func paneProgram(p *Pane) program {
	if p.info.Idle || p.info.Program == "" {
		return programOf(p.info.Shell)
	}
	return programOf(p.info.Program)
}

// drawTile draws a program's tile: a rounded card of its color with a
// light rim, and its glyph when it is in front.
func drawTile(p *ui.Painter, k *colors, r ui.Rect, prog program, glyph bool) {
	const rad = 4.5
	p.Shadow(r, rad, 0, 0.5, 1.5, 0, ui.RGBA(0, 0, 0, 0.18))
	rim := ui.Rect{X: r.X - 1, Y: r.Y - 1, W: r.W + 2, H: r.H + 2}
	p.Fill(rim, k.tileRim, rad+1)
	p.Fill(r, prog.TileBg, rad)
	if prog.TileBorder {
		p.Stroke(r, ui.RGBA(0, 0, 0, 0.12), rad, 0.5)
	}
	// A sheen along the top, as on the app icons of macOS.
	p.FillGradient(r, ui.LinearGradient{From: ui.RGBA(255, 255, 255, 0.18), To: ui.RGBA(255, 255, 255, 0), Angle: 180, End: 0.6}, rad)
	if !glyph {
		return
	}
	g := prog.TileGlyph
	if g == "" {
		g = prog.Glyph
	}
	s := float32(11)
	p.Icon(icon(g), ui.Rect{X: r.X + (r.W-s)/2, Y: r.Y + (r.H-s)/2, W: s, H: s}, prog.TileFg)
}

// fadeText draws spans on a line, fading the end out when they do not
// fit, rather than cutting them with an ellipsis.
func fadeText(p *ui.Painter, r ui.Rect, spans []ui.Span) {
	key := fmt.Sprintf("%.0f|%v", r.W, spans)
	f, ok := fades[key]
	if !ok {
		f = layoutFade(p, r.W, spans)
		if len(fades) > 512 {
			clear(fades)
		}
		fades[key] = f
	}
	p.RichText(r.X, r.Y+(r.H-f.h)/2, 0, f.spans...)
}

// fades caches the spans of faded texts, by their width and spans.
var fades = map[string]fadeLayout{}

type fadeLayout struct {
	spans []ui.Span
	h     float32
}

func layoutFade(p *ui.Painter, width float32, spans []ui.Span) fadeLayout {
	w, h := p.MeasureText(0, spans...)
	if w <= width {
		return fadeLayout{spans, h}
	}
	r := ui.Rect{W: width}
	const fade = 30
	// Characters are measured one by one; those past the start of the
	// fade lose their opacity as they near the edge.
	var out []ui.Span
	x := float32(0)
	for _, s := range spans {
		start := 0
		for i := 0; i < len(s.Text); {
			_, n := utf8.DecodeRuneInString(s.Text[i:])
			ch := s
			ch.Text = s.Text[i : i+n]
			cw, _ := p.MeasureText(0, ch)
			if x+cw > r.W-fade {
				if start < i {
					head := s
					head.Text = s.Text[start:i]
					out = append(out, head)
				}
				f := 1 - (x+cw/2-(r.W-fade))/fade
				// A color of no alpha is the text's own color: stop
				// before.
				ch.Color = ch.Color.Alpha(max(f, 0) * max(f, 0))
				if ch.Color.A < 4 {
					return fadeLayout{out, h}
				}
				out = append(out, ch)
				start = i + n
			}
			x += cw
			i += n
		}
		if start < len(s.Text) {
			tail := s
			tail.Text = s.Text[start:]
			out = append(out, tail)
		}
	}
	return fadeLayout{out, h}
}
