package main

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

const (
	gap       = 8  // between panes, and around them
	titleH    = 44 // the title bar
	cardR     = 12 // the panes' corners
	headerH   = 33 // the panes' headers
	activeFor = 1500 * time.Millisecond
)

func (a *App) view(c *ui.Context) {
	a.services = c.Services()
	// What is posted, as an announcement, asks whether the window has
	// the keyboard now.
	a.focusedWin = appFocused(a)
	if a.focusedWin && a.win != nil {
		a.winMu.Lock()
		a.focused = a
		a.winMu.Unlock()
	}
	a.runPosted()
	// The menus show a key on the action it runs now (action.when).
	if a.focusedWin && a.findOpen() != a.menuFind {
		a.menuFind = a.findOpen()
		a.keysChanged()
	}
	k := colorsOf(c)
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
	c.Root().Background(k.bgBottom)
	// The sidebar layout's sidebar on the left takes the title bar's place,
	// and its top row the title bar's controls, where the window's own
	// controls leave the panes room beside it.
	right := !tabsOnTop() && prefs.SidebarPosition == "right"
	inSidebar := !tabsOnTop() && !right && !a.noSidebar && c.TitleBar().Right == 0 && !ownControls
	below := tabsOnTop() && prefs.TabBarEdge == "bottom"
	// A toolbar that hides shows while the pointer is in the strip at the
	// top of the window, or over the toolbar.
	toolbar := a.toolbarShown(a.toolbarHot)
	a.toolbarHot = false
	g := a.paneGap()
	ui.Column(c).Fill().Draw(func(p *ui.Painter, r ui.Rect) { paintBackground(p, r, k) }).Children(func() {
		switch {
		case !toolbar:
			a.toolbarHot = ui.Box(c.Key("toolbar strip")).Height(g).Shrink(0).DragWindow().Hovered()
		case !inSidebar:
			bar := a.titleBar(c, k, !below)
			a.toolbarHot = bar.Hovered()
		}
		ui.Row(c).Grow(1).MinHeight(0).Padding(0, g, g, g).AlignItems(ui.Stretch).Children(func() {
			if !a.noSidebar && !right {
				a.sidebarView(c, k, inSidebar && toolbar)
				a.sidebarEdge(c, false)
			}
			content := ui.Column(c).Grow(1).MinWidth(0).MinHeight(0)
			if inSidebar && toolbar {
				content.Padding(g, 0, 0, 0)
			}
			content.Children(func() {
				if t := a.tab(); t != nil {
					a.tabContent(c, k, t)
				} else if !a.quick {
					a.emptySession(c, k)
				}
			})
			if !a.noSidebar && right {
				a.sidebarEdge(c, true)
				a.sidebarView(c, k, false)
			}
		})
		if below && toolbar {
			ui.Row(c).Height(titleH).Shrink(0).Padding(0, g, 0, g).AlignItems(ui.Center).Children(func() { a.tabStrip(c, k) })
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
	if title := a.windowTitle(); a.win != nil && title != "" && title != a.title {
		a.title = title
		a.win.SetTitle(title)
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
	if a.world == nil {
		return title
	}
	for _, ss := range a.worldSessions() {
		if ss.ID == a.session && ss.Label != "" {
			return title + " - " + ss.Label
		}
	}
	return title
}

// ownControls tells that the title bar draws the window's controls: on
// Windows, whose own would look like none of the rest of it.
var ownControls = runtime.GOOS == "windows"

// titleBar draws the title bar under the window's controls: the host,
// the tabs when they are on top and above the panes, and the buttons of
// the command palette and a new tab.
func (a *App) titleBar(c *ui.Context, k *colors, tabs bool) ui.Element {
	bar := c.TitleBar()
	left := bar.Left
	if left == 0 {
		left = 12 // in full screen, or beside no controls
	} else {
		left += 14
	}
	row := ui.Row(c).Height(titleH).Padding(0, max(bar.Right, 10), 0, left).Gap(14).AlignItems(ui.Center).DragWindow()
	row.Children(func() {
		a.sidebarToggle(c, k)
		a.hostChip(c, k)
		if tabsOnTop() && tabs {
			a.tabStrip(c, k)
		}
		// The title bar between the tabs and the buttons, which drags the
		// window, and a double click on which zooms it.
		ui.Spacer(c).MinWidth(titleFree - 14)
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
		left = bar.Left + 14 - gap
	}
	row := ui.Row(c).Height(titleH).Shrink(0).Padding(0, 0, 0, left).AlignItems(ui.Center).DragWindow()
	row.Children(func() {
		a.sidebarToggle(c, k)
		ui.Spacer(c)
		a.toolbarButtons(c, k)
	})
	a.toolbarHot = a.toolbarHot || row.Hovered()
}

// toolbarButtons are the buttons of the command palette and a new tab.
func (a *App) toolbarButtons(c *ui.Context, k *colors) {
	ui.Row(c).Gap(2).AlignItems(ui.Center).Shrink(0).Children(func() {
		if iconButton(c, k, "command", "Command Palette", 30, 17).Tooltip(a.tip("Command Palette", "client.palette.toggle")).Clicked() {
			a.togglePalette(paletteActions)
		}
		if iconButton(c, k, "plus", "New Tab", 30, 19).Tooltip(a.tip("New Tab", "client.tab.new")).Clicked() {
			a.newTab(a.currentDir())
		}
	})
}

// windowControls draws the buttons that minimize, maximize and close the
// window, when it has none of its own: they are the title bar's other
// buttons, and close's face turns red, as Windows has it.
func (a *App) windowControls(c *ui.Context, k *colors) {
	win := a.win
	if !ownControls || win == nil || win.IsFullScreen() {
		return
	}
	maximized := win.IsMaximized()
	ui.Row(c).Gap(2).AlignItems(ui.Center).Shrink(0).Children(func() {
		ui.Box(c).Size(1, 16).Margin(0, 6).Background(k.tabSep)
		if iconButton(c, k, "minus", "Minimize", 30, 16).Tooltip("Minimize").Clicked() {
			win.Minimize()
		}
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
		b := ui.Box(c).Size(30, 30).Center().Radius(30 / 2.6).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("Close").Tooltip(a.tip("Close", "client.window.close"))
		col := k.iconMuted
		if b.Pressed() {
			b.Background(closeRed.Alpha(0.8))
			col = ui.Hex("#ffffff")
		} else if b.Hovered() {
			b.Background(closeRed)
			col = ui.Hex("#ffffff")
		}
		b.Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
		b.Children(func() {
			ui.Icon(c, icon("x")).Size(17, 17).TextColor(col)
		})
		if b.Clicked() {
			win.Close()
		}
	})
}

// closeRed is the face of the close button under the pointer: Windows 11's.
var closeRed = ui.Hex("#c42b1c")

// tip is the tooltip of a button that runs an action: its label and its
// first key.
func (a *App) tip(label, name string) string {
	if k := a.firstKey(name); k != "" {
		return label + "  " + k
	}
	return label
}

// iconButton is a borderless button of an icon, with a face on hover;
// label names it for screen readers and its tooltip.
func iconButton(c *ui.Context, k *colors, name, label string, size, iconSize float32) ui.Element {
	b := ui.Box(c).Size(size, size).Center().Radius(size / 2.6).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label(label)
	if b.Pressed() {
		b.Background(k.pressed)
	} else if b.Hovered() {
		b.Background(k.hover)
	}
	b.Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
	col := k.iconMuted
	if b.Hovered() {
		col = k.text
	}
	b.Children(func() {
		ui.Icon(c, icon(name)).Size(iconSize, iconSize).TextColor(col)
	})
	return b
}

// tabContent lays out the tiled panes of a tab, or the one zoomed, and
// its floating layers above them, or the floating pane zoomed in front.
func (a *App) tabContent(c *ui.Context, k *colors, t *Tab) {
	area := ui.Column(c).Grow(1).MinHeight(0)
	a.area = area.Bounds()
	area.Children(func() {
		switch {
		case a.torn[t.WID] != nil:
			a.tornPlace(c, k, t)
		case t.Zoom != nil:
			a.paneCard(c, k, t, t.Zoom).Grow(1)
		case t.Root != nil:
			a.node(c, k, t, t.Root).Grow(1)
		}
		if t.FloatZoom != nil {
			a.paneCard(c, k, t, t.FloatZoom).Absolute().Left(0).Top(0).Right(0).Bottom(0)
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

// node lays out a node of the tree of splits.
func (a *App) node(c *ui.Context, k *colors, t *Tab, n *Node) ui.Element {
	if n.Pane != nil {
		return a.paneCard(c, k, t, n.Pane)
	}
	var box ui.Element
	if n.Vertical {
		box = ui.Column(c.Key(n.ID))
	} else {
		box = ui.Row(c.Key(n.ID))
	}
	box.MinWidth(0).MinHeight(0).AlignItems(ui.Stretch)
	bounds := box.Bounds()
	// The tree may change as its panes build, as a split: build the
	// children it has now.
	first, second, ratio := n.A, n.B, n.Ratio
	box.Children(func() {
		a.node(c, k, t, first).Grow(ratio).Basis(0).MinWidth(0).MinHeight(0)
		g := a.paneGap()
		div := ui.Box(c.Key("divider")).Role(ui.RoleSplitter).Label("Divider")
		if n.Vertical {
			div.Height(g).Cursor(ui.CursorResizeRow)
		} else {
			div.Width(g).Cursor(ui.CursorResizeColumn)
		}
		if dx, dy, ok := div.Dragged(); ok {
			total := bounds.W - g
			d := dx
			if n.Vertical {
				total, d = bounds.H-g, dy
			}
			if total > 0 {
				a.setRatio(n, min(max(n.Ratio+d/total, 0.08), 0.92))
			}
		}
		if div.DoubleClicked() {
			a.setRatio(n, 0.5)
		}
		if div.Hovered() || div.Dragging() || div.Pressed() {
			div.Draw(func(p *ui.Painter, r ui.Rect) {
				if n.Vertical {
					p.Fill(ui.Rect{X: r.X + r.W/2 - 18, Y: r.Y + r.H/2 - 1.5, W: 36, H: 3}, k.iconMuted.Alpha(0.6), 1.5)
				} else {
					p.Fill(ui.Rect{X: r.X + r.W/2 - 1.5, Y: r.Y + r.H/2 - 18, W: 3, H: 36}, k.iconMuted.Alpha(0.6), 1.5)
				}
			})
		}
		a.node(c, k, t, second).Grow(1 - ratio).Basis(0).MinWidth(0).MinHeight(0)
	})
	return box
}

// paneCard draws a pane: a card with a header over its terminal.
func (a *App) paneCard(c *ui.Context, k *colors, t *Tab, p *Pane) ui.Element {
	focused := t.Focus == p
	card := ui.Column(c.Key(p.ID)).Radius(a.cardRadius()).Clip().MinWidth(0).MinHeight(0)
	bg, border, shadow := k.card, k.cardBorder, k.shadow
	if focused {
		bg, border, shadow = k.cardFocused, k.cardBorderFocused, k.shadowFocused
	} else {
		// Inactive Panes' Surface opacity fades the card of a pane without
		// the focus.
		bg = bg.Alpha(float32(num(prefs.InactiveSurface, 100) / 100))
	}
	if col, ok := a.highlight(k); ok && focused {
		border = col
	}
	card.Background(bg).Border(1, border).
		Shadow(0, 1, 2, 0, shadow).
		Shadow(0, 6, 22, -2, shadow)
	fade := motion(160 * time.Millisecond)
	if prefs.ActiveBorder && prefs.ActiveBorderMotion == "off" {
		fade = 0
	}
	card.Transition(ui.ElementTransition{Colors: true, Duration: fade})
	hovered := card.Hovered()
	// Focus Follows Mouse focuses the pane the pointer moves onto.
	if prefs.FocusFollowsMouse && hovered && !focused && p.hoverFocus != hovered {
		a.focus(p)
		a.focusReq = p
	}
	p.hoverFocus = hovered
	// A header that hides shows over the pane's text, which keeps its
	// size.
	always, header := a.headerShown(hovered, focused)
	padX, padY := float32(num(prefs.PaddingX, defaultPadX)), float32(num(prefs.PaddingY, defaultPadY))
	card.Children(func() {
		top := padY
		if always {
			a.paneHeader(c, k, t, p, focused, hovered)
			top = 0
		}
		defer func() {
			if header && !always {
				ui.Box(c.Key("header")).Absolute().Left(0).Top(0).Right(0).Background(k.cardFocused).Children(func() {
					a.paneHeader(c, k, t, p, focused, hovered)
				})
			}
		}()
		body := ui.Box(c).Grow(1).MinHeight(0).Padding(top, padX, padY, padX)
		if !focused {
			body.Opacity(float32(num(prefs.InactiveContent, 100) / 100))
		}
		body.Children(func() {
			if p.Creator == rex.OnboardingCreator {
				a.walkView(c, k, p)
				return
			}
			if p.Creator != rex.TerminalCreator {
				ui.Text(c, "GoRex cannot show "+p.Creator+" blocks.").FontSize(12.5).TextColor(k.text.Alpha(0.6)).Margin(10)
				return
			}
			if p.term == nil {
				return
			}
			tv := terminal.View(c, p.term).Fill()
			if files := tv.DroppedFiles(); files != nil {
				a.sendFiles(p, files)
			}
			// A theme chosen shows its background, as in Rex; the Default
			// one is the card's.
			if th := themeOf(a.dark); th.ID != "" {
				tv.Background(ui.Hex(th.Background))
			}
			a.findView(c, k, p)
			if a.focusReq == p && a.tab() == t {
				tv.Focus()
				a.focusReq = nil
				// The view read its focus as it was built, before this: draw
				// again so that it knows, and blinks its cursor, without
				// waiting for a key.
				c.Invalidate()
			}
			if tv.Focused() && t.Focus != p {
				a.focus(p)
			}
			if tv.Focused() {
				p.attention = false
			}
		})
	})
	p.bounds = card.Bounds()
	a.paneDropped(c, k, card, p)
	if card.Pressed() && t.Focus != p {
		a.focus(p)
		a.focusReq = p
	}
	return card
}

// paneHeader draws a pane's program, title and directory, its activity,
// and its buttons.
func (a *App) paneHeader(c *ui.Context, k *colors, t *Tab, p *Pane, focused, hovered bool) {
	name, detail := p.label()
	prog := programOf(p.info.Program)
	if p.info.Idle || p.info.Program == "" {
		prog = programOf(p.info.Shell)
	}
	h := ui.Row(c).Height(a.headerHeight()).Padding(0, 8, 0, 12).Gap(7).AlignItems(ui.Center).MinWidth(0)
	// A floating pane's header moves its layer; a tiled one's drags the
	// pane onto a tab, the tab bar or beside another pane (drag.go). A
	// tab's only pane dragged out of the window tears the tab off, but
	// not with the tabs in the sidebar showing, as Rex's build 650 has it.
	if p.Float != nil {
		if dx, dy, ok := h.Dragged(); ok {
			a.moveFloat(p.Float, dx, dy, 0, 0)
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
	}
	if h.Clicked() {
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
		show := focused || hovered
		ui.Row(c).Gap(1).AlignItems(ui.Center).Opacity(map[bool]float32{true: 1, false: 0}[show]).Children(func() {
			if !show {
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
			zoom, label := "maximize-2", "Zoom"
			if t.zoomed(p) == p {
				zoom, label = "minimize-2", "Unzoom"
			}
			if iconButton(c, k, zoom, "Zoom", 26, 16).Tooltip(a.tip(label, "pane.zoom")).Clicked() {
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
	statusQuiet                   // a program running quietly
	statusAttention               // done or ringing out of sight
)

func (a *App) statusOf(c *ui.Context, p *Pane) status {
	if p.attention {
		return statusAttention
	}
	if p.info.Idle || p.info.Program == "" || programOf(p.info.Program).Shell {
		return statusIdle
	}
	last := time.Unix(0, p.lastData.Load())
	if since := c.Now().Sub(last); since < activeFor {
		c.After(activeFor - since)
		return statusRunning
	}
	return statusQuiet
}

// activityBadge shows what a pane does: a pulse while its program
// prints, a dot when it asks for attention.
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

// activityDot is the dot of a program printing: a solid dot in a soft
// halo. It does not animate, as drawing frames all along would cost more
// than it tells.
func activityDot(c *ui.Context, col ui.Color, size float32) ui.Element {
	e := ui.Box(c).Size(size+6, size+6).Margin(0, 0, 0, 1).Tooltip("Printing")
	e.Draw(func(p *ui.Painter, r ui.Rect) {
		cx, cy := r.X+r.W/2, r.Y+r.H/2
		halo := size/2 + 2.5
		p.Fill(ui.Rect{X: cx - halo, Y: cy - halo, W: 2 * halo, H: 2 * halo}, col.Alpha(0.22), halo)
		p.Fill(ui.Rect{X: cx - size/2, Y: cy - size/2, W: size, H: size}, col, size/2)
	})
	return e
}

// errorBanner shows what went wrong with the server.
func (a *App) errorBanner(c *ui.Context, k *colors) {
	ui.Overlay(c, func() {
		ui.Row(c).Absolute().Bottom(18).Left(0).Right(0).Justify(ui.Center).PassThrough().Children(func() {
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
