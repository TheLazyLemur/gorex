package main

import "github.com/egoist/mygo/ui"

// pinchZoom is how far two fingers spread, or pinch, over a pane to zoom
// it or restore it, as a fraction of the size: GoRex's, Rex's being
// unpublished.
const pinchZoom = 0.15

// gesture is a pinch so far, and whether it zoomed or restored a pane.
type gesture struct {
	pinch   float32
	pinched bool
}

// gestureInput takes the trackpad's gestures while Use Trackpad Gestures
// is on: spreading two fingers over a pane zooms it and pinching them
// restores it, once per pinch, and a swipe shows or hides the sidebar, as
// Use a Gesture to Toggle the Sidebar has it.
func (a *App) gestureInput(ev ui.InputEvent) bool {
	if !on(prefs.UsesGestures) {
		return false
	}
	switch ev.Kind {
	case ui.InputMagnify:
		g := &a.gesture
		if ev.Phase == ui.PhaseBegan {
			*g = gesture{}
		}
		g.pinch += ev.Magnification
		if t := a.tab(); t != nil && !g.pinched && (g.pinch >= pinchZoom || g.pinch <= -pinchZoom) {
			g.pinched = true
			p := a.paneAt(ev.X, ev.Y)
			switch {
			case g.pinch > 0 && p != nil && t.zoomed(p) == nil:
				a.focus(p)
				a.toggleZoom()
			case g.pinch < 0 && t.Focus != nil && t.zoomed(t.Focus) != nil:
				a.toggleZoom()
			}
		}
		return true
	case ui.InputSwipe:
		return a.swipeSidebar(ev)
	}
	return false
}

// swipeSidebar shows the sidebar as a swipe pulls it in, and hides it as
// one pushes it out, with the sidebar layout: with Swipe unless ⌥ is held,
// which leaves the scroll to the content, and with Option-Swipe only while
// it is.
func (a *App) swipeSidebar(ev ui.InputEvent) bool {
	mode := cmpOr(prefs.SidebarSwipe, "swipe")
	alt := ev.Mods&ui.Alt != 0
	if tabsOnTop() || ev.DX == 0 || mode == "off" || alt != (mode == "option_swipe") {
		return false
	}
	show := ev.DX > 0
	if prefs.SidebarPosition == "right" {
		show = !show
	}
	if show == a.noSidebar {
		a.toggleSidebar()
	}
	return true
}

// paneAt is the pane of the selected tab at x, y in the window, nil for
// none.
func (a *App) paneAt(x, y float32) *Pane {
	t := a.tab()
	if t == nil {
		return nil
	}
	for _, p := range t.panes() {
		if p.bounds.Contains(x, y) {
			return p
		}
	}
	return nil
}
