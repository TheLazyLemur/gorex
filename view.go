package main

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

const (
	gap     = 8  // between the panes, and around them
	titleH  = 44 // the title bar's height
	cardR   = 12 // a pane's corner radius
	headerH = 33 // a pane header's height
	// activeFor is how long after it last printed a program counts as
	// printing.
	activeFor = 1500 * time.Millisecond
)

// view builds the workspace window, each frame.
func (a *App) view(c *ui.Context) {
	a.services = c.Services()
	a.followLayout()
	a.focusedWin = appFocused(a)
	if a.focusedWin && a.win != nil {
		a.winMu.Lock()
		a.focused = a
		a.winMu.Unlock()
	}
	a.runPosted()
	// The menus' keys depend on whether the find bar is open.
	if a.focusedWin && a.findOpen() != a.menuFind {
		a.menuFind = a.findOpen()
		a.keysChanged()
	}
	k := colorsOf(c)
	if f := a.fade(); f < 1 {
		k = faded(k, f)
	}
	if dark := c.Theme().Dark; !a.themed || dark != a.dark {
		a.themed, a.dark = true, dark
		for _, t := range a.tabs {
			for _, p := range t.panes() {
				if p.term != nil {
					a.setTheme(p, dark)
				}
			}
		}
	}
	a.seeFocused()
	a.notePlace()
	a.badge()
	root := k.bgBottom
	if a.fade() != 1 {
		root = ui.Transparent
	}
	// The theme's font is also that of the names tabs paint.
	t := *c.Theme()
	t.Font = titleFamily
	c.SetTheme(&t)
	c.Root().Background(root)

	right := !tabsOnTop() && prefs.SidebarPosition == "right"
	sidebar := !a.noSidebar
	// The sidebar's top row takes the title bar's place.
	inSidebar := !tabsOnTop() && sidebar && !right && c.TitleBar().Right == 0 && !ownControls
	below := tabsOnTop() && prefs.TabBarEdge == "bottom"
	toolbar := a.toolbarShown(a.toolbarHot)
	a.toolbarHot = false
	g := a.paneGap()
	padL, padR := g, g
	if flatSidebar() && !a.noSidebar {
		if right {
			padR = 0
		} else {
			padL = 0
		}
	}
	tab := a.tab()
	ui.Column(c).Fill().Draw(func(p *ui.Painter, r ui.Rect) { paintBackground(p, r, k) }).HandleInput(a.gestureInput).Children(func() {
		switch {
		case !toolbar:
			a.toolbarHot = ui.Box(c.Key("toolbar strip")).Height(g).Shrink(0).DragWindow().Hovered()
		case !inSidebar:
			a.toolbarHot = a.titleBar(c, k, !below).Hovered()
		}
		ui.Row(c).Grow(1).MinHeight(0).Padding(0, padR, g, padL).AlignItems(ui.Stretch).Children(func() {
			if sidebar && !right {
				a.sidebarView(c, k, inSidebar && toolbar)
				a.sidebarEdge(c, false)
			}
			content := ui.Column(c).Grow(1).MinWidth(0).MinHeight(0)
			if inSidebar && toolbar {
				content.Padding(g, 0, 0, 0)
			}
			content.Children(func() {
				switch {
				case tab != nil:
					a.tabContent(c, k, tab)
				case !a.quick:
					a.emptySession(c, k)
				}
			})
			if sidebar && right {
				a.sidebarEdge(c, true)
				a.sidebarView(c, k, false)
			}
		})
		if below && toolbar {
			ui.Row(c).Height(titleH).Shrink(0).PaddingX(g).AlignItems(ui.Center).Children(func() { a.tabStrip(c, k) })
		}
	})

	if a.err != "" {
		a.errorBanner(c, k)
	}
	a.noticeBanner(c, k)
	a.keyHints(c, k)
	if a.recording == nil {
		a.shortcuts(c)
		a.catchKeys(c)
	}
	a.palette(c, k)
	a.recordShortcut(c, k)
	a.closeAlert(c)
	a.pasteAlert(c)
	if !a.quick {
		a.keepWorkspace()
	}
	if a.win != nil {
		if title := a.windowTitle(); title != "" && title != a.title {
			a.title = title
			a.win.SetTitle(title)
		}
	}
}

// windowTitle is the window's title, which the Dock, the Window menu and
// the window switchers show: the selected tab's and the session's names,
// as Rex's windows' are ("tab - session", read from Rex's windows).
func (a *App) windowTitle() string {
	t := a.tab()
	if t == nil {
		return ""
	}
	name, detail := t.label()
	title := strings.TrimSpace(name + " " + detail)
	for _, ss := range a.worldSessions() {
		if ss.ID == a.session && ss.Label != "" {
			return title + " - " + ss.Label
		}
	}
	return title
}

// ownControls is whether the title bar draws the window's minimise,
// maximise and close buttons itself, as on Windows.
var ownControls = runtime.GOOS == "windows"

// titleBar is the row along the window's top.
func (a *App) titleBar(c *ui.Context, k *colors, tabs bool) ui.Element {
	bar := c.TitleBar()
	left := float32(12) // no traffic lights: full screen, or no controls
	if bar.Left > 0 {
		left = bar.Left + 14
	}
	row := ui.Row(c).Height(titleH).Padding(0, max(bar.Right, 10), 0, left).Gap(14).AlignItems(ui.Center).DragWindow()
	row.Children(func() {
		a.sidebarToggle(c, k)
		a.hostChip(c, k)
		if tabsOnTop() && tabs {
			a.tabStrip(c, k)
		}
		ui.Spacer(c).MinWidth(titleFree - 14).DragWindow() // to drag by, and double-click to zoom
		a.toolbarButtons(c, k)
		a.windowControls(c, k)
	})
	return row
}

// sidebarTitleRow is the sidebar layout's title bar: the sidebar's top
// row, beside the window's controls, with the sidebar's button and the
// buttons of the command palette and a new tab.
func (a *App) sidebarTitleRow(c *ui.Context, k *colors) {
	left := float32(4)
	if bar := c.TitleBar(); bar.Left > 0 {
		left = bar.Left + 14
		if !flatSidebar() {
			left -= gap
		}
	}
	row := ui.Row(c).Height(titleH).Shrink(0).Padding(0, 0, 0, left).AlignItems(ui.Center).DragWindow()
	row.Children(func() {
		a.sidebarToggle(c, k)
		ui.Spacer(c)
		a.toolbarButtons(c, k)
	})
	a.toolbarHot = a.toolbarHot || row.Hovered()
}

// toolbarButtons are the buttons of Activity, the command palette and a
// new tab.
func (a *App) toolbarButtons(c *ui.Context, k *colors) {
	ui.Row(c).Gap(0).AlignItems(ui.Center).Shrink(0).Children(func() {
		a.activityButton(c, k)
		if iconButton(c, k, "command", "Command Palette", 30, 17).Tooltip(a.tip("Command Palette", "client.palette.toggle")).Clicked() {
			a.togglePalette(paletteActions)
		}
		if iconButton(c, k, "plus", "New Tab", 30, 19).Tooltip(a.tip("New Tab", "client.tab.new")).Clicked() {
			a.newTab(a.currentDir())
		}
	})
}

// windowControls are the window's minimise, maximise and close buttons,
// where the title bar draws its own.
func (a *App) windowControls(c *ui.Context, k *colors) {
	win := a.win
	if !ownControls || win == nil || win.IsFullScreen() {
		return
	}
	ui.Row(c).Shrink(0).Gap(2).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(1, 16).MarginX(6).Background(k.tabSep)
		if iconButton(c, k, "minus", "Minimize", 30, 16).Tooltip("Minimize").Clicked() {
			win.Minimize()
		}
		maximized := win.IsMaximized()
		glyph, label := "square", "Maximize"
		if maximized {
			glyph, label = "copy", "Restore"
		}
		if iconButton(c, k, glyph, label, 30, 13).Tooltip(label).Clicked() {
			if maximized {
				win.Unmaximize()
			} else {
				win.Maximize()
			}
		}
		b := ui.Box(c).Size(30, 30).Center().Radius(30 / 2.6).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("Close").
			Tooltip(a.tip("Close", "client.window.close")).Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
		ink := k.iconMuted
		switch {
		case b.Pressed():
			b.Background(closeRed.Alpha(0.8))
			ink = ui.RGB(255, 255, 255)
		case b.Hovered():
			b.Background(closeRed)
			ink = ui.RGB(255, 255, 255)
		}
		b.Children(func() { ui.Icon(c, icon("x")).Size(17, 17).TextColor(ink) })
		if b.Clicked() {
			win.Close()
		}
	})
}

// closeRed is Windows 11's close button's red.
var closeRed = ui.Hex("#c42b1c")

// tip is the tooltip of a button that runs an action: its label and its
// first key.
func (a *App) tip(label, name string) string {
	if k := a.firstKey(name); k != "" {
		return label + "  " + k
	}
	return label
}

// iconButton is a borderless button showing an icon; the caller reads
// its clicks and adds its tooltip.
func iconButton(c *ui.Context, k *colors, name, label string, size, iconSize float32) ui.Element {
	b := ui.Box(c).Size(size, size).Center().Radius(size / 2.6).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label(label).
		Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
	ink := k.iconMuted
	switch {
	case b.Pressed():
		b.Background(k.pressed)
	case b.Hovered():
		b.Background(k.hover)
	}
	if b.Hovered() {
		ink = k.text
	}
	b.Children(func() { ui.Icon(c, icon(name)).Size(iconSize, iconSize).TextColor(ink) })
	return b
}

// tabContent draws a tab's panes, tiled and floating.
func (a *App) tabContent(c *ui.Context, k *colors, t *Tab) {
	col := ui.Column(c).Grow(1).MinHeight(0)
	a.area = col.Bounds() // the last frame's
	col.Children(func() {
		switch {
		case a.torn[t.WID] != nil:
			a.tornPlace(c, k, t)
		case t.Zoom != nil:
			a.paneCard(c, k, t, t.Zoom).Grow(1)
		case t.Root != nil:
			a.node(c, k, t, t.Root).Grow(1)
		}
		if z := t.FloatZoom; z != nil {
			a.paneCard(c, k, t, z).Absolute().Left(0).Top(0).Right(0).Bottom(0)
			return
		}
		for _, f := range t.Floats {
			if !f.Minimized {
				a.floatLayer(c, k, t, f)
			}
		}
		a.minimizedFloats(c, k, t)
	})
}

// node lays out a node of a tab's splits: a pane, or two nodes either
// side of a divider that resizes them.
func (a *App) node(c *ui.Context, k *colors, t *Tab, n *Node) ui.Element {
	if n.Pane != nil {
		return a.paneCard(c, k, t, n.Pane)
	}
	// Building the panes can change the tree: keep what this frame shows.
	first, second, ratio, vertical := n.A, n.B, n.Ratio, n.Vertical
	var e ui.Element
	if vertical {
		e = ui.Column(c.Key(n.ID))
	} else {
		e = ui.Row(c.Key(n.ID))
	}
	e.MinWidth(0).MinHeight(0).AlignItems(ui.Stretch)
	e.Children(func() {
		a.node(c, k, t, first).Grow(ratio).Basis(0).MinWidth(0).MinHeight(0)
		g := a.paneGap()
		d := ui.Box(c.Key("divider")).Role(ui.RoleSplitter).Label("Divider")
		if vertical {
			d.Height(g).Cursor(ui.CursorResizeRow)
		} else {
			d.Width(g).Cursor(ui.CursorResizeColumn)
		}
		if dx, dy, ok := d.Dragged(); ok {
			b := e.Bounds()
			total, delta := b.W-g, dx
			if vertical {
				total, delta = b.H-g, dy
			}
			if total > 0 {
				a.setRatio(n, min(max(n.Ratio+delta/total, 0.08), 0.92))
			}
		}
		if d.DoubleClicked() {
			a.setRatio(n, 0.5)
		}
		if d.Hovered() || d.Dragging() || d.Pressed() {
			grip := k.iconMuted.Alpha(0.6)
			d.Draw(func(p *ui.Painter, r ui.Rect) {
				w, h := float32(3), float32(36)
				if vertical {
					w, h = h, w
				}
				p.Fill(ui.Rect{X: r.X + (r.W-w)/2, Y: r.Y + (r.H-h)/2, W: w, H: h}, grip, 1.5)
			})
		}
		a.node(c, k, t, second).Grow(1 - ratio).Basis(0).MinWidth(0).MinHeight(0)
	})
	return e
}

// paneCard draws a pane as a card: its header and its terminal.
func (a *App) paneCard(c *ui.Context, k *colors, t *Tab, p *Pane) ui.Element {
	focused := t.Focus == p
	card := ui.Column(c.Key(p.ID)).Radius(a.cardRadius()).Clip().MinWidth(0).MinHeight(0)
	bg, border, shadow := k.cardFocused, k.cardBorderFocused, k.shadowFocused
	if !focused {
		bg, border, shadow = k.card.Alpha(float32(num(prefs.InactiveSurface, 100)/100)), k.cardBorder, k.shadow
	} else if col, ok := a.highlight(k); ok {
		border = col
	}
	th := themeOf(a.dark)
	paneGlass := glassStyle() && on(prefs.PaneGlass)
	switch {
	case paneGlass && th.ID != "":
		// The theme's background, as translucent as the card would be.
		tint := termColour(th.Background).Alpha(0.85 * float32(bg.A) / float32(max(k.cardFocused.A, 1)))
		card.Material(glass.Glass{Tint: tint, Light: a.specular(k)})
	case paneGlass:
		card.Material(glass.Glass{Tint: bg, Light: a.specular(k)})
	default:
		card.Background(bg)
	}
	fill, filled := programFill(p)
	if filled && prefs.ProgramHeader {
		card.Background(fill)
	}
	card.Border(1, border).Shadow(0, 1, 2, 0, shadow).Shadow(0, 6, 22, -2, shadow)
	d := motion(160 * time.Millisecond)
	if prefs.ActiveBorder && prefs.ActiveBorderMotion == "off" {
		d = 0
	}
	if d > 0 { // MyGo takes 0 as its default duration
		card.Transition(ui.ElementTransition{Colors: true, Duration: d})
	}
	hovered := card.Hovered()
	if prefs.FocusFollowsMouse && hovered && !focused && p.hoverFocus != hovered {
		a.focus(p)
		a.focusReq = p
	}
	p.hoverFocus = hovered
	always, header := a.headerShown(hovered, focused)
	padX, padY := float32(num(prefs.PaddingX, defaultPadX)), float32(num(prefs.PaddingY, defaultPadY))
	top := padY
	if always {
		top = 0
	}
	card.Children(func() {
		if always {
			a.paneHeader(c, k, t, p, focused, hovered)
		}
		body := ui.Box(c).Grow(1).MinHeight(0).Padding(top, padX, padY, padX)
		if filled {
			body.Background(fill)
		}
		if !focused {
			body.Opacity(float32(num(prefs.InactiveContent, 100) / 100))
		}
		body.Children(func() {
			if p.Creator == rex.OnboardingCreator {
				a.walkView(c, k, p)
				return
			}
			var v ui.Element
			if p.term == nil {
				// It takes the keyboard too: the pane that had it would
				// keep it, and the focus with it. It takes the keys, as Tab
				// would give the keyboard to another pane. Without a key, it
				// is to MyGo the element terminal.View makes in its place,
				// so the keyboard stays as one follows the other.
				v = ui.Box(c).Fill().Focusable().FocusRing(false).HandleInput(func(e ui.InputEvent) bool { return e.Kind == ui.InputKeyDown })
				why := ""
				switch {
				case p.away != nil:
					// The server's own words, to be shown as they are.
					why = cmpOr(p.away.Message, p.away.Reason)
				case p.bare:
					why = "GoRex cannot show " + p.Creator + " blocks."
				}
				v.Children(func() {
					ui.Text(c, why).FontSize(12.5).TextColor(k.text.Alpha(0.6)).Margin(10)
				})
			} else {
				v = terminal.View(c, p.term).Fill()
				if files := v.DroppedFiles(); len(files) > 0 {
					a.sendFiles(p, files)
				}
				if th.ID != "" && !paneGlass {
					v.Background(termColour(th.Background).Alpha(a.fade()))
				}
				a.findView(c, k, p)
				if p.owner != "" && p.owner != a.client.ID {
					a.sizedNotice(c, k, p)
				}
			}
			if a.focusReq == p && t == a.tab() {
				v.Focus()
				a.focusReq = nil
				// Redraw knowing the focus, so the cursor blinks before a key.
				c.Invalidate()
			}
			if v.Focused() {
				if t.Focus != p {
					a.focus(p)
				}
				p.attention = false
			}
		})
		// Drawn after the body, over it, so the text keeps its size.
		if header && !always {
			h := ui.Box(c.Key("header")).Absolute().Left(0).Top(0).Right(0)
			if glassStyle() {
				solid := k.cardFocused
				solid.A = 255
				h.Material(glass.ScrollEdge{Hard: true, Background: solid})
			} else {
				h.Background(k.cardFocused)
			}
			h.Children(func() { a.paneHeader(c, k, t, p, focused, hovered) })
		}
	})
	p.bounds = card.Bounds()
	a.paneDropped(c, k, card, p)
	if card.Pressed() && t.Focus != p {
		a.focus(p)
		a.focusReq = p
	}
	return card
}

// sizedNotice is Rex's notice on a pane whose block another client owns
// (TerminalSurfaceSupport.swift): the size that client gives the
// terminal, and a click takes the block, which then takes this window's
// size. Rex's capsule, text and insets; its corner, the bottom right, is
// GoRex's, where a pane header shown on hover does not cover it.
func (a *App) sizedNotice(c *ui.Context, k *colors, p *Pane) {
	cols, rows := p.term.Size()
	size := fmt.Sprintf("%d×%d", cols, rows)
	n := ui.Box(c.Key("sized")).Absolute().Bottom(8).Right(8).Padding(6, 9, 6, 9).Radius(999).
		Background(k.cardFocused).Border(0.5, k.cardBorder).
		Tooltip("Another client resized this terminal to " + size + ". Click to resize it to fit this window.")
	n.Children(func() {
		ui.Text(c, "Sized by another client · "+size).FontSize(11).FontWeight(500).TextColor(k.textMuted).SingleLine()
	})
	if n.Clicked() {
		a.call("session.own_block", map[string]any{"block_ids": []string{p.Block}, "mode": "take"}, nil)
	}
}

// paneHeader is a pane's header: its program and label, and while the
// pane is focused or hovered, its buttons.
func (a *App) paneHeader(c *ui.Context, k *colors, t *Tab, p *Pane, focused, hovered bool) {
	name, detail := p.label()
	prog := paneProgram(p)
	h := ui.Row(c).Height(a.headerHeight()).Padding(0, 8, 0, 12).Gap(7).AlignItems(ui.Center).MinWidth(0)
	if f := p.Float; f != nil {
		if dx, dy, ok := h.Dragged(); ok {
			a.moveFloat(f, dx, dy, 0, 0)
		}
	} else {
		h.Drag(&paneDrag{p})
		if x, y, ok := h.DraggedOut(); ok && len(t.panes()) == 1 && (tabsOnTop() || a.noSidebar) {
			a.later(c, func() { a.tearOff(t, x, y) })
		}
	}
	if h.DoubleClicked() {
		a.focus(p)
		a.toggleZoom()
	} else if h.Clicked() {
		a.focus(p)
		a.focusReq = p
	}
	h.Children(func() {
		ui.Icon(c, icon(prog.Glyph)).Size(14.5, 14.5).TextColor(k.text)
		ui.Row(c).Grow(1).MinWidth(0).Gap(5).AlignItems(ui.Center).ClipX().Children(func() {
			ui.Text(c, name).FontSize(12.5).FontWeight(600).TextColor(k.text).SingleLine().Ellipsis("…").Shrink(0).MaxWidthPercent(80)
			if detail != "" {
				ui.Text(c, detail).FontSize(12.5).FontWeight(500).TextColor(k.text.Alpha(0.86)).SingleLine().Ellipsis("…").Shrink(1).MinWidth(0)
			}
			a.activityBadge(c, k, p)
			a.statusBadge(c, k, p)
		})
		shown := focused || hovered
		opacity := float32(0)
		if shown {
			opacity = 1
		}
		ui.Row(c).Gap(1).AlignItems(ui.Center).Opacity(opacity).Children(func() {
			if !shown {
				return
			}
			if iconButton(c, k, "columns-2", "Split Right", 26, 16).Tooltip(a.tip("Split Right", "pane.split.right")).Clicked() {
				a.focus(p)
				a.split(false)
			}
			if iconButton(c, k, "rows-2", "Split Down", 26, 16).Tooltip(a.tip("Split Down", "pane.split.down")).Clicked() {
				a.focus(p)
				a.split(true)
			}
			glyph, tip := "maximize-2", "Zoom"
			if t.zoomed(p) == p {
				glyph, tip = "minimize-2", "Unzoom"
			}
			if iconButton(c, k, glyph, "Zoom", 26, 16).Tooltip(a.tip(tip, "pane.zoom")).Clicked() {
				a.focus(p)
				a.toggleZoom()
			}
			if iconButton(c, k, "x", "Close Pane", 26, 17).Tooltip(a.tip("Close Pane", "pane.close")).Clicked() {
				a.later(c, func() { a.closePane(p) })
			}
		})
	})
}

// status is what a pane is doing.
type status int

const (
	statusIdle      status = iota // a shell at its prompt
	statusRunning                 // a program printing
	statusQuiet                   // a program running without printing
	statusAttention               // finished or rang the bell out of sight
)

// statusOf is what a pane is doing.
func (a *App) statusOf(c *ui.Context, p *Pane) status {
	switch {
	case p.attention:
		return statusAttention
	case p.info.Idle || p.info.Program == "" || programOf(p.info.Program).Shell:
		return statusIdle
	}
	if since := c.Now().Sub(time.Unix(0, p.lastData.Load())); since < activeFor {
		c.After(activeFor - since) // to show it stopped
		return statusRunning
	}
	return statusQuiet
}

// activityBadge shows that a pane's program is printing, or that the
// pane needs attention.
func (a *App) activityBadge(c *ui.Context, k *colors, p *Pane) {
	switch a.statusOf(c, p) {
	case statusRunning:
		activityDot(c, k.busy, 6)
	case statusAttention:
		ui.Box(c).Size(7, 7).Radius(4).Background(k.attention).Margin(0, 0, 0, 2).Tooltip("Needs attention")
	}
}

// statusBadge shows the state the pane's program reports, but idle,
// what it says and how far along it is.
func (a *App) statusBadge(c *ui.Context, k *colors, p *Pane) {
	r, ok := a.world.blockStatus(p.Block)
	if !ok || r.State == "idle" {
		return
	}
	statusIcon(c, k, r, 13).Margin(0, 0, 0, 2)
	if r.Progress != nil {
		ui.Text(c, fmt.Sprintf("%d%%", *r.Progress)).FontSize(11.5).TextColor(k.textFaint).Shrink(0)
	}
	if say := r.say(); say != "" {
		ui.Text(c, say).FontSize(12).TextColor(k.textFaint).SingleLine().Ellipsis("…").Shrink(1).MinWidth(0)
	}
}

// activityDot is a dot in a halo. It stays still: animating it would
// draw every frame.
func activityDot(c *ui.Context, col ui.Color, size float32) ui.Element {
	return ui.Box(c).Size(size+6, size+6).Margin(0, 0, 0, 1).Tooltip("Printing").Draw(func(p *ui.Painter, r ui.Rect) {
		cx, cy := r.X+r.W/2, r.Y+r.H/2
		halo := size/2 + 2.5
		p.Fill(ui.Rect{X: cx - halo, Y: cy - halo, W: 2 * halo, H: 2 * halo}, col.Alpha(0.22), halo)
		p.Fill(ui.Rect{X: cx - size/2, Y: cy - size/2, W: size, H: size}, col, size/2)
	})
}

// errorBanner shows a.err at the window's foot.
func (a *App) errorBanner(c *ui.Context, k *colors) {
	ui.Overlay(c, func() {
		ui.Row(c).Absolute().Left(0).Right(0).Bottom(18).Justify(ui.Center).PassThrough().Children(func() {
			ui.Row(c).Gap(10).Padding(8, 10, 8, 14).Radius(12).Background(k.panel).Border(1, k.panelBorder).
				Shadow(0, 8, 24, 0, k.shadowFocused).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Size(8, 8).Radius(4).Background(ui.Hex("#ef4444"))
				ui.Text(c, a.err).FontSize(12.5).TextColor(k.text).MaxWidth(520)
				if iconButton(c, k, "x", "Dismiss", 22, 14).Tooltip(a.tip("Dismiss", "client.notice.dismiss")).Clicked() {
					a.err = ""
				}
			})
		})
	})
}
