//go:build darwin || freebsd || linux || windows

package rex

import (
	"time"

	"go.mitchellh.com/libghostty"
)

// The left button selects text in a terminal whose program does not take
// the mouse, or with shift held in one that does, and clicks the links
// programs print, as in Rex: the server keeps the selection and tells the
// clients what was selected or clicked, which they copy or open.

// repeatClick is the longest a click may follow the one before at the
// same place to count with it, as a double or triple click.
const repeatClick = 500 * time.Millisecond

// serverStart is when the server started, which gestures' times count from.
var serverStart = time.Now()

// selects reports whether a press of the left button at a cell selects,
// or clicks a link, rather than going to the program.
func (b *block) selects(m libghostty.Mods, x, y int) bool {
	tracking, _ := b.vt.MouseTracking()
	return !tracking || m&libghostty.ModShift != 0 || b.link(x, y) != ""
}

// link returns the URL of the link a program printed at a cell, if any.
func (b *block) link(x, y int) string {
	ref, err := b.vt.GridRef(libghostty.Point{Tag: libghostty.PointTagViewport, X: uint16(x), Y: uint32(y)})
	if err != nil {
		return ""
	}
	uri, _ := ref.HyperlinkURI()
	return uri
}

// gestureEvent makes a gesture's event at a cell, on the screen. The
// pointer is at the cell's middle, but for a drag, at its far side from
// where the press was, so that the cell is selected, as in Rex.
func (b *block) gestureEvent(typ libghostty.SelectionGestureEventType, x, y int) (*libghostty.SelectionGestureEvent, error) {
	x, y = max(0, min(x, b.cols-1)), max(0, min(y, b.rows-1))
	ev, err := libghostty.NewSelectionGestureEvent(typ)
	if err != nil {
		return nil, err
	}
	ref, err := b.vt.GridRef(libghostty.Point{Tag: libghostty.PointTagViewport, X: uint16(x), Y: uint32(y)})
	if err == nil {
		err = ev.SetRef(ref)
	}
	px := x*b.cellW + b.cellW/2
	if typ == libghostty.SelectionGestureEventTypeDrag {
		switch at := [2]int{y, x}; {
		case at[0] > b.pressAt[0] || at[0] == b.pressAt[0] && at[1] > b.pressAt[1]:
			px = (x+1)*b.cellW - 1
		case at != b.pressAt:
			px = x * b.cellW
		}
	}
	if err == nil && typ != libghostty.SelectionGestureEventTypeRelease {
		err = ev.SetPosition(libghostty.SurfacePosition{X: float64(px), Y: float64(y*b.cellH + b.cellH/2)})
	}
	if err != nil {
		ev.Close()
		return nil, err
	}
	return ev, nil
}

// selectPress starts a selection, or a click, at a cell.
func (b *block) selectPress(x, y int) error {
	if b.gesture == nil {
		g, err := libghostty.NewSelectionGesture()
		if err != nil {
			return err
		}
		b.gesture = g
	}
	ev, err := b.gestureEvent(libghostty.SelectionGestureEventTypePress, x, y)
	if err != nil {
		return err
	}
	defer ev.Close()
	for _, set := range []error{ev.SetTimeNS(uint64(time.Since(serverStart))), ev.SetRepeatIntervalNS(uint64(repeatClick)), ev.SetRepeatDistance(1)} {
		if set != nil {
			return set
		}
	}
	sel, err := b.gesture.Event(b.vt, ev)
	if err != nil {
		return err
	}
	b.selecting, b.clicked, b.pressAt = true, b.link(x, y), [2]int{y, x}
	return b.keepSelection(sel)
}

// selectDrag moves a selection's end to a cell; alt selects a rectangle.
func (b *block) selectDrag(m libghostty.Mods, x, y int) error {
	ev, err := b.gestureEvent(libghostty.SelectionGestureEventTypeDrag, x, y)
	if err != nil {
		return err
	}
	defer ev.Close()
	geometry := libghostty.SelectionGestureGeometry{Columns: uint32(b.cols), CellWidth: uint32(b.cellW), ScreenHeight: uint32(b.rows * b.cellH)}
	if err := ev.SetGeometry(geometry); err != nil {
		return err
	}
	if err := ev.SetRectangle(m&libghostty.ModAlt != 0); err != nil {
		return err
	}
	sel, err := b.gesture.Event(b.vt, ev)
	if err != nil {
		return err
	}
	return b.keepSelection(sel)
}

// selectRelease ends a selection, sending what it selected; a click
// that selected nothing on a link sends the link.
func (b *block) selectRelease(x, y int) error {
	b.selecting = false
	ev, err := b.gestureEvent(libghostty.SelectionGestureEventTypeRelease, x, y)
	if err != nil {
		return err
	}
	defer ev.Close()
	if _, err := b.gesture.Event(b.vt, ev); err != nil {
		return err
	}
	dragged, _ := b.gesture.Dragged(b.vt)
	clicks, _ := b.gesture.ClickCount(b.vt)
	switch {
	case b.selected != nil && (dragged || clicks > 1):
		text := b.selected
		b.send("selection_copied", copiedPayload(text, 0, func() uint64 { return b.results.keep(text) }))
	case !dragged && b.clicked != "":
		b.send("url_clicked", urlClicked{URL: b.clicked})
	}
	return nil
}

// keepSelection keeps the text a selection holds, nil for none. It is
// read at once: a selection's place in the terminal holds only until
// the terminal changes.
func (b *block) keepSelection(sel *libghostty.Selection) error {
	b.selected = nil
	if sel == nil {
		return nil
	}
	text, err := format(b.vt, libghostty.WithFormatterSelection(sel))
	if err != nil {
		return err
	}
	b.selected = text
	return nil
}
