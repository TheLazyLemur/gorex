package main

import (
	"fmt"
	"time"

	"github.com/egoist/mygo/ui"
	"gorex/internal/rex"
)

// A tab's hover card: the pointer resting on a tab, in the tab bar or the
// sidebar, shows a card of its panes, each with its name, its program and
// directory and what its program reports, and a click on one goes to it,
// as Rex's app's hover cards do. Their delay and look are GoRex's own,
// Rex's being unpublished.

const (
	// cardDelay is how long the pointer rests on a tab before its card
	// shows, and cardGrace how long the card stays once the pointer has
	// left the tab and the card, to cross the gap between them.
	cardDelay = 500 * time.Millisecond
	cardGrace = 300 * time.Millisecond
)

// tabCard is a window's hover card: the tab under the pointer and since
// when, the tab whose card shows, the one a click hid it on until the
// pointer leaves, and when the pointer was last on the tab or the card.
type tabCard struct {
	over      string
	since     time.Time
	shown     string
	dismissed string
	lastOn    time.Time
	leaving   bool
}

// tabHover shows the card of tab t, of session, by e, the tab's element:
// below it in the tab bar, beside it in the sidebar.
func (a *App) tabHover(c *ui.Context, k *colors, e ui.Element, session string, t *Tab, beside bool) {
	h := &a.card
	key := cardKey(session, t, beside)
	now := time.Now()
	hovered := e.Hovered() && !e.Dragging() && a.renaming != t
	switch {
	case hovered && h.over != key:
		h.over, h.since = key, now
		time.AfterFunc(cardDelay, func() { a.update(func() {}) })
	case !hovered && h.over == key:
		h.over = ""
		if h.dismissed == key {
			h.dismissed = ""
		}
	}
	// A click or a drag hides it until the pointer leaves the tab.
	if e.Clicked() || e.Dragging() {
		h.shown, h.dismissed = "", key
	}
	if hovered && now.Sub(h.since) >= cardDelay && h.dismissed != key && h.shown != key {
		h.shown, h.lastOn = key, now
	}
	if h.shown != key {
		return
	}
	// An overlay, not a popover, which would take Escape from the
	// terminal for as long as the pointer rests on the tab.
	var panel ui.Element
	ui.Overlay(c, func() {
		panel = ui.Column(c.Key("card "+key)).Width(300).Padding(6).Radius(12).Background(k.panel).Border(1, k.panelBorder).
			Shadow(0, 12, 32, 0, k.shadowFocused).Gap(2).Role(ui.RoleGroup).Label(t.cardLabel())
		if beside {
			panel.AttachTo(e, ui.AnchorTopRight, ui.AnchorTopLeft).Margin(0, 0, 0, 8)
		} else {
			panel.AttachTo(e, ui.AnchorBottomLeft, ui.AnchorTopLeft).Margin(6, 0, 0, 0)
		}
		panel.Children(func() {
			for _, p := range t.panes() {
				a.cardPane(c, k, session, t, p)
			}
		})
	})
	switch {
	case hovered || panel.Hovered():
		h.lastOn, h.leaving = now, false
	case now.Sub(h.lastOn) >= cardGrace:
		h.shown = ""
	case !h.leaving:
		h.leaving = true
		time.AfterFunc(cardGrace, func() { a.update(func() {}) })
	}
}

// cardKey tells the cards apart: a tab's in the tab bar from its own in
// the sidebar, which both show with the tabs on top.
func cardKey(session string, t *Tab, beside bool) string {
	return fmt.Sprint(beside, " ", session, " ", t.WID)
}

// cardLabel names a tab's card for assistive technology.
func (t *Tab) cardLabel() string {
	name, _ := t.label()
	return "Panes of " + name
}

// cardPane draws a pane in a tab's card: its name and progress, its
// program and directory, and its program's state and what it says,
// wrapped; a click shows the pane.
func (a *App) cardPane(c *ui.Context, k *colors, session string, t *Tab, p *Pane) {
	name, _ := p.label()
	e := ui.Column(c.Key("card "+p.Block)).Padding(6, 8).Gap(3).Radius(8).Cursor(ui.CursorPointer).
		Role(ui.RoleButton).Label("Go to " + name)
	if t.Focus == p {
		e.Background(k.tabActive)
	} else if e.Hovered() {
		e.Background(k.hover)
	}
	if e.Clicked() {
		a.card.shown = ""
		a.later(c, func() { a.openTab(session, t.WID, p.Block) })
	}
	rec, reports := a.world.blockStatus(p.Block)
	prog := paneProgram(p).Name
	dir := p.info.Dir
	if dir == "" {
		dir = p.startDir
	}
	if p.Creator != rex.TerminalCreator {
		prog, dir = p.Creator, ""
	}
	e.Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(tileW, tileH).Shrink(0).Draw(func(pt *ui.Painter, r ui.Rect) {
				drawTile(pt, k.tileRim, r, paneProgram(p), true)
			})
			ui.Text(c, name).FontSize(13).FontWeight(600).TextColor(k.text).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
			if reports && rec.Progress != nil {
				ui.Text(c, fmt.Sprintf("%d%%", *rec.Progress)).FontSize(11.5).TextColor(k.textFaint).Shrink(0)
			}
		})
		line := prog
		if d := shortDir(dir); d != "" {
			line += " · " + d
		}
		ui.Text(c, line).FontSize(12).TextColor(k.textFaint).SingleLine().Ellipsis("…").MinWidth(0)
		if !reports {
			return
		}
		ui.Row(c).Gap(6).AlignItems(ui.Start).Children(func() {
			statusIcon(c, k, rec, 13).Margin(1, 0, 0, 0)
			say := states[rank(rec.State)].title
			if s := rec.say(); s != "" {
				say += ": " + s
			}
			ui.Text(c, say).FontSize(12).TextColor(k.textMuted).Grow(1).MinWidth(0)
		})
	})
}
