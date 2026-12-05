package terminal

import (
	"time"

	"github.com/egoist/mygo/ui"
)

// Selection is how selecting text behaves and looks.
type Selection struct {
	// Copy copies the selection as the pointer lets go of it, as
	// Ghostty's copy-on-select = clipboard.
	Copy bool
	// Shine plays a light across the selection as it is copied.
	Shine bool
	// Rounded rounds the corners of the selection's rows.
	Rounded bool
	// Foreground colors selected text, and Background the selection,
	// with each cell's own colors rather than the theme's SelectionText
	// and Selection, as Ghostty's selection-foreground and
	// selection-background = cell-foreground or cell-background.
	Foreground, Background SelectionColor
}

// SelectionColor is where a selection takes a color from.
type SelectionColor int

const (
	SelectionTheme SelectionColor = iota
	CellForeground
	CellBackground
)

// SetSelection changes how selecting behaves and looks, as
// Options.Selection.
func (t *Terminal) SetSelection(s Selection) {
	t.mu.Lock()
	t.opts.Selection = s
	t.mu.Unlock()
	t.redraw()
}

// shineTime is how long the light of a copy takes to cross the
// selection.
const shineTime = 450 * time.Millisecond

// copied writes text to the clipboard, the selection shining when it
// should.
func (v *view) copied(text string) {
	v.services.WriteClipboard(text)
	if v.sel.Shine {
		v.shineAt = time.Now()
		v.services.Invalidate()
	}
}

// spans are the runs of equal colors of cols from column a to b.
func spans(cols []ui.Color, a, b int) []bgSpan {
	var out []bgSpan
	for x := a; x < b && x < len(cols); x++ {
		if n := len(out); n > 0 && out[n-1].c == cols[x] {
			out[n-1].x1 = x + 1
		} else {
			out = append(out, bgSpan{x, x + 1, cols[x]})
		}
	}
	return out
}

// selectionRect is a row's selection, rounded as Selection says.
func (v *view) selectionRect(line *rowCache, ox, ry, cw, ch float32) (ui.Rect, float32) {
	r := ui.Rect{X: ox + float32(line.selA)*cw, Y: ry, W: float32(line.selB-line.selA+1) * cw, H: ch}
	if v.sel.Rounded {
		return r, min(cw, ch) * 0.35
	}
	return r, 0
}

// drawSelection fills a row's selection with the theme's color, or its
// cells' own.
func (v *view) drawSelection(p *ui.Painter, line *rowCache, ox, ry, cw, ch float32, theme ui.Color) {
	r, radius := v.selectionRect(line, ox, ry, cw, ch)
	cols := map[SelectionColor][]ui.Color{CellForeground: line.fgs, CellBackground: line.bgcs}[v.sel.Background]
	if cols == nil {
		p.Fill(r, theme, radius)
		return
	}
	p.Clip(r, radius, func() {
		for _, s := range spans(cols, line.selA, line.selB+1) {
			p.Fill(ui.Rect{X: ox + float32(s.x0)*cw, Y: ry, W: float32(s.x1-s.x0) * cw, H: ch}, s.c, 0)
		}
	})
}

// selectedText is the colors of a row's selected text, from column to
// column: none to keep the text's own.
func (v *view) selectedText(line *rowCache) []bgSpan {
	switch v.sel.Foreground {
	case CellForeground:
		return nil
	case CellBackground:
		return spans(line.bgcs, line.selA, line.selB+1)
	}
	if v.theme.SelectionText.A == 0 {
		return nil
	}
	return []bgSpan{{line.selA, line.selB + 1, v.themed(v.theme.SelectionText)}}
}

// drawShine draws the light crossing a row's selection after a copy.
func (v *view) drawShine(p *ui.Painter, line *rowCache, ox, ry, cw, ch float32) {
	f := float32(time.Since(v.shineAt)) / float32(shineTime)
	if f >= 1 {
		return
	}
	r, radius := v.selectionRect(line, ox, ry, cw, ch)
	band := max(3*cw, r.W/4)
	x := r.X - band + f*(r.W+band)
	p.Clip(r, radius, func() {
		p.Fill(ui.Rect{X: x, Y: r.Y, W: band, H: r.H}, ui.RGBA(255, 255, 255, 0.35*(1-f)), band/2)
	})
}
