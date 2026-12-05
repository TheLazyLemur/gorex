package main

import (
	"fmt"
	"slices"
	"testing"
)

// floatState tells a tab's floating layers, each shown or minimized with
// its number of panes, and whether the focused pane floats.
func floatState(t *Tab) string {
	s := fmt.Sprintf("tiled %d", len(t.Root.panes()))
	for _, f := range t.Floats {
		s += fmt.Sprintf(" float %d", len(f.Root.panes()))
		if f.Minimized {
			s += " minimized"
		}
	}
	if t.FloatZoom != nil {
		s += " zoomed"
	}
	return s + fmt.Sprintf(", focus floats %v", t.Focus.Float != nil)
}

// TestFloatingPanes checks Rex's floating pane actions: New Floating Pane
// opens a focused shell above the tiled pane, which Zoom Pane zooms and
// unzooms; Minimize Floating Window
// hides the focused one and, from a tiled pane, shows it again; Float Pane
// puts a floating pane back among the tiled ones and floats a tiled one;
// Minimize All Floating Windows hides every one, then shows them again.
func TestFloatingPanes(t *testing.T) {
	// given
	// ... a tab of one pane
	a, _ := newTestApp(t)
	var got []string
	step := func(name string) {
		run(a, name, nil)
		got = append(got, name+": "+floatState(a.tab()))
	}

	// when
	// ... each floating action runs in turn
	step("pane.new_floating")
	step("pane.zoom")
	step("pane.zoom")
	step("pane.minimize_floating")
	step("pane.minimize_floating")
	step("pane.float")
	step("pane.float")
	step("pane.new_floating")
	step("pane.minimize_all_floating")
	step("pane.minimize_all_floating")

	// then
	// ... the tab's layers and focus follow Rex's actions
	want := []string{
		"pane.new_floating: tiled 1 float 1, focus floats true",
		"pane.zoom: tiled 1 float 1 zoomed, focus floats true",
		"pane.zoom: tiled 1 float 1, focus floats true",
		"pane.minimize_floating: tiled 1 float 1 minimized, focus floats false",
		"pane.minimize_floating: tiled 1 float 1, focus floats true",
		"pane.float: tiled 2, focus floats false",
		"pane.float: tiled 1 float 1, focus floats true",
		"pane.new_floating: tiled 1 float 1 float 1, focus floats true",
		"pane.minimize_all_floating: tiled 1 float 1 minimized float 1 minimized, focus floats false",
		"pane.minimize_all_floating: tiled 1 float 1 float 1, focus floats false",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

// TestFloatDrag checks that dragging a floating pane's header moves its
// layer on the server, and dragging its corner sizes it, by the points
// the pointer went as fractions of the tab.
func TestFloatDrag(t *testing.T) {
	// given
	// ... a floating pane over a tab's pane, drawn
	a, tt := newTestApp(t)
	run(a, "pane.new_floating", nil)
	tt.Frame()
	tt.Frame()
	f := a.tab().Floats[0]
	start, card, area := f.Bounds, a.tab().Focus.bounds, a.area
	drag := func(x, y, dx, dy float32) {
		tt.Press(x, y)
		tt.Move(x+dx/2, y+dy/2)
		tt.Move(x+dx, y+dy)
		tt.Release(x+dx, y+dy)
		tt.Frame()
	}

	// when
	// ... its header is dragged 60 points right and 30 down, then its corner 40 right and 20 down
	drag(card.X+card.W/2, card.Y+headerH/2, 60, 30)
	moved := a.tab().Floats[0].Bounds
	end := a.tab().Focus.bounds
	drag(end.X+end.W-4, end.Y+end.H-4, 40, 20)
	a.sync()
	sized := a.tab().Floats[0].Bounds

	// then
	// ... the layer moved, then grew, by those points over the tab's size
	near := func(got, want float64) bool { return got-want < 0.002 && want-got < 0.002 }
	if !near(moved[0], start[0]+60/float64(area.W)) || !near(moved[1], start[1]+30/float64(area.H)) || moved[2] != start[2] || moved[3] != start[3] {
		t.Errorf("moved from %v to %v in a tab of %vx%v", start, moved, area.W, area.H)
	}
	if !near(sized[2], start[2]+40/float64(area.W)) || !near(sized[3], start[3]+20/float64(area.H)) || sized[0] != moved[0] || sized[1] != moved[1] {
		t.Errorf("sized from %v to %v in a tab of %vx%v", moved, sized, area.W, area.H)
	}
}
