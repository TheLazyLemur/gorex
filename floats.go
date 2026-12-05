package main

import (
	"log"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
)

// The floating panes: layers of the server's above a tab's tiled panes.

// newFloatBounds is where a new floating layer goes in tab t: centred,
// each new one a step down and right of the one before.
// shortcut: Rex's app's own placement is unpublished and its app cannot be
// driven here; take Rex's once known.
func (t *Tab) newFloatBounds() []float64 {
	d := 0.03 * float64(len(t.Floats)%5)
	return []float64{0.15 + d, 0.12 + d, 0.6, 0.65}
}

// afterFloat shows what a floating action changed, the keyboard on the
// focused pane.
func (a *App) afterFloat() {
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// newFloating opens a shell in a floating layer of its own, focused, as
// pane.new_floating does.
func (a *App) newFloating() {
	t := a.tab()
	if t == nil {
		return
	}
	if a.call("session.new_layer", map[string]any{"bounds": t.newFloatBounds(), "focus": true, "layout": shell(a.currentDir(), 0, 0)}, nil) == nil {
		a.afterFloat()
	}
}

// floatPane floats the focused pane over the tiled ones, or puts a
// floating pane back beside the last tiled one, as pane.float does.
func (a *App) floatPane() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	p := t.Focus
	if p.Float == nil {
		a.call("session.float_block", map[string]any{"block_id": p.Block, "bounds": t.newFloatBounds()}, nil)
		a.afterFloat()
		return
	}
	tiled := t.Root.panes()
	if len(tiled) == 0 {
		log.Printf("pane.float: no tiled pane to put the pane beside")
		return
	}
	a.call("session.move_block", map[string]any{"block_id": p.Block, "anchor_block_id": tiled[len(tiled)-1].Block}, nil)
	a.afterFloat()
}

// minimizeFloating minimizes the focused pane's floating layer, or, from
// a tiled pane, shows the frontmost minimized one again, focused, as
// pane.minimize_floating does.
func (a *App) minimizeFloating() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	if f := t.Focus.Float; f != nil {
		a.call("session.set_layer_state", map[string]any{"layer_id": f.ID, "state": "minimized"}, nil)
		a.afterFloat()
		return
	}
	for i := len(t.Floats) - 1; i >= 0; i-- {
		if t.Floats[i].Minimized {
			a.showFloat(t.Floats[i])
			return
		}
	}
}

// minimizeAllFloating minimizes every floating layer of the tab, or,
// when none shows, shows them all again, as pane.minimize_all_floating
// does. A tab whose tiled layout is empty keeps its front layer showing.
func (a *App) minimizeAllFloating() {
	t := a.tab()
	if t == nil {
		return
	}
	var shown []*Float
	for _, f := range t.Floats {
		if !f.Minimized {
			shown = append(shown, f)
		}
	}
	if t.Root == nil && len(shown) > 0 {
		shown = shown[:len(shown)-1]
	}
	state, layers := "minimized", shown
	if len(shown) == 0 {
		state, layers = "normal", t.Floats
	}
	for _, f := range layers {
		a.call("session.set_layer_state", map[string]any{"layer_id": f.ID, "state": state}, nil)
	}
	a.afterFloat()
}

// showFloat shows a minimized floating layer again, in front, focused.
func (a *App) showFloat(f *Float) {
	a.call("session.set_layer_state", map[string]any{"layer_id": f.ID, "state": "normal", "focus": true}, nil)
	a.afterFloat()
}

// moveFloat moves a floating layer by dx, dy points and sizes it by dw,
// dh, kept inside the tab and at least a tenth of it either way.
func (a *App) moveFloat(f *Float, dx, dy, dw, dh float32) {
	if a.area.W <= 0 || a.area.H <= 0 {
		return
	}
	b := f.Bounds
	w := min(max(b[2]+float64(dw/a.area.W), 0.1), 1)
	h := min(max(b[3]+float64(dh/a.area.H), 0.1), 1)
	x := min(max(b[0]+float64(dx/a.area.W), 0), 1-w)
	y := min(max(b[1]+float64(dy/a.area.H), 0), 1-h)
	f.Bounds = [4]float64{x, y, w, h}
	a.call("session.resize_layer", map[string]any{"layer_id": f.ID, "bounds": f.Bounds[:]}, nil)
}

// floatLayer draws a floating layer where its bounds put it in the tab,
// with a handle at its corner that sizes it.
func (a *App) floatLayer(c *ui.Context, k *colors, t *Tab, f *Float) {
	b := f.Bounds
	box := ui.Column(c.Key(a.key(f.ID))).Absolute().
		LeftPercent(float32(b[0] * 100)).TopPercent(float32(b[1] * 100)).WidthPercent(float32(b[2] * 100)).HeightPercent(float32(b[3] * 100))
	box.Children(func() {
		a.node(c, k, t, f.Root).Grow(1)
		grip := ui.Box(c.Key("resize")).Absolute().Right(0).Bottom(0).Size(16, 16).Cursor(ui.CursorResizeNWSE).Role(ui.RoleSplitter).Label("Resize Floating Window")
		if dx, dy, ok := grip.Dragged(); ok {
			a.moveFloat(f, 0, 0, dx, dy)
		}
	})
}

// minimizedFloats draws the tab's minimized floating layers as capsules
// at its bottom right corner, each showing its layer again when clicked.
func (a *App) minimizedFloats(c *ui.Context, k *colors, t *Tab) {
	var mins []*Float
	for _, f := range t.Floats {
		if f.Minimized {
			mins = append(mins, f)
		}
	}
	if len(mins) == 0 {
		return
	}
	// Minimized Floating Windows names the corner they line up in.
	row := ui.Row(c).Absolute().Gap(6)
	vert, side, _ := strings.Cut(cmpOr(prefs.MinimizedCorner, "bottom_right"), "_")
	if vert == "top" {
		row.Top(12)
	} else {
		row.Bottom(12)
	}
	if side == "left" {
		row.Left(12)
	} else {
		row.Right(12)
	}
	row.Children(func() {
		for _, f := range mins {
			name, _ := f.Root.panes()[0].label()
			cap := ui.Row(c.Key(a.key(f.ID))).Padding(5, 12, 5, 12).Radius(13).Background(k.panel).Border(1, k.panelBorder).
				Shadow(0, 4, 12, 0, k.shadow).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("Show " + name).Tooltip(a.tip("Show Floating Window", "pane.minimize_floating"))
			if cap.Hovered() {
				cap.Background(k.hover)
			}
			cap.Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
			cap.Children(func() {
				ui.Text(c, name).FontSize(12).FontWeight(500).TextColor(k.text).SingleLine().Ellipsis("…").MaxWidth(180)
			})
			if cap.Clicked() {
				a.later(c, func() { a.showFloat(f) })
			}
		}
	})
}
