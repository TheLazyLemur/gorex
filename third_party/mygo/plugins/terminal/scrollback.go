package terminal

import (
	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// GoRex's fork: what an app needs to scroll, search, select and mark the
// scrollback itself. Rows are rows of the screen, the scrollback's oldest
// row 0, which the active screen's rows follow; they hold until the
// scrollback drops its oldest rows or the screen reflows.

// Span is the cells from column Col of row Row to column EndCol of row
// EndRow, inclusive.
type Span struct{ Row, Col, EndRow, EndCol int }

// MarkKind is how the view draws a mark.
type MarkKind int

const (
	// MarkMatch is a match of a search, MarkCurrent the one chosen.
	MarkMatch MarkKind = iota
	MarkCurrent
	// MarkCursor is a cursor of the app's own, as copy mode's.
	MarkCursor
)

// Mark is a span the view highlights over the text.
type Mark struct {
	Span
	Kind MarkKind
}

// Viewport returns the first row the view shows, how many it shows, and
// how many rows the screen and its scrollback have.
func (t *Terminal) Viewport() (top, rows, total int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return 0, 0, 0
	}
	sb := t.term.Scrollbar()
	return int(sb.Offset), int(sb.Len), int(sb.Total)
}

// AltScreen reports whether a full-screen program's alternate screen
// shows, which has no scrollback.
func (t *Terminal) AltScreen() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.term != nil && t.term.AltScreen()
}

// ScrollBy scrolls the view by rows, up when negative.
func (t *Terminal) ScrollBy(rows int) { t.scroll(func(vt *vt.Terminal) { vt.ScrollBy(rows) }) }

// ScrollToRow scrolls the view to show row first.
func (t *Terminal) ScrollToRow(row int) { t.scroll(func(vt *vt.Terminal) { vt.ScrollToRow(row) }) }

// ScrollToTop scrolls the view to the top of the scrollback.
func (t *Terminal) ScrollToTop() { t.scroll((*vt.Terminal).ScrollToTop) }

// ScrollToBottom scrolls the view back to the active screen, which it
// then follows.
func (t *Terminal) ScrollToBottom() { t.scroll((*vt.Terminal).ScrollToBottom) }

func (t *Terminal) scroll(f func(*vt.Terminal)) {
	t.mu.Lock()
	if t.term != nil {
		f(t.term)
	}
	t.mu.Unlock()
	t.redraw()
}

// CursorRow returns the row and column of the terminal's cursor.
func (t *Terminal) CursorRow() (row, col int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return 0, 0
	}
	x, y := t.term.Cursor()
	sb := t.term.Scrollbar()
	_, rows := t.term.Size()
	return int(sb.Total) - rows + y, x
}

// Line returns the text of a row and the column of each of its runes.
func (t *Terminal) Line(row int) (text []rune, cols []int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return nil, nil
	}
	return t.term.ScreenText(row)
}

// Prompt reports whether a row is the first of a shell's prompt, as the
// shell marks it with OSC 133.
func (t *Terminal) Prompt(row int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.term != nil && t.term.Prompt(row)
}

// Find returns the matches of text in the screen and its scrollback, the
// oldest first; ASCII letters match either case.
func (t *Terminal) Find(text string) []Span {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return nil
	}
	var out []Span
	for _, m := range t.term.Search(text) {
		a, b := m.Ends()
		x0, y0, ok0 := t.term.ScreenPoint(a)
		x1, y1, ok1 := t.term.ScreenPoint(b)
		if ok0 && ok1 {
			out = append(out, Span{y0, x0, y1, x1})
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Select selects a span, or the rectangle its ends are the corners of,
// or nothing when s is nil.
func (t *Terminal) Select(s *Span, rect bool) {
	t.mu.Lock()
	if t.term != nil {
		var sel *vt.Selection
		if s != nil {
			a, okA := t.term.ScreenRef(s.Col, s.Row)
			b, okB := t.term.ScreenRef(s.EndCol, s.EndRow)
			if okA && okB {
				v := vt.NewSelection(a, b, rect)
				sel = &v
			}
		}
		t.term.SetSelection(sel)
	}
	t.mu.Unlock()
	t.redraw()
}

// SelectionText returns the selected text, as copying it gives it.
func (t *Terminal) SelectionText() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return ""
	}
	s, _ := t.term.SelectionText()
	return s
}

// SetMarks sets the spans the view highlights.
func (t *Terminal) SetMarks(marks []Mark) {
	t.mu.Lock()
	t.marks = append([]Mark(nil), marks...)
	t.mu.Unlock()
	t.redraw()
}

// drawMarks draws the marks on the rows the view shows, the first of
// which is row top.
func (v *view) drawMarks(p *ui.Painter, marks []Mark, top int, ox, oy, cw, ch float32) {
	fg := v.color(v.colors.Foreground)
	for _, m := range marks {
		for row := max(m.Row, top); row <= m.EndRow && row < top+len(v.lines); row++ {
			x0, x1 := 0, v.cols-1
			if row == m.Row {
				x0 = m.Col
			}
			if row == m.EndRow {
				x1 = m.EndCol
			}
			r := ui.Rect{X: ox + float32(x0)*cw, Y: oy + float32(row-top)*ch, W: float32(x1-x0+1) * cw, H: ch}
			switch m.Kind {
			case MarkMatch:
				p.Fill(r, ui.RGB(0xf5, 0xc5, 0x18).Alpha(0.35), 0)
			case MarkCurrent:
				p.Fill(r, ui.RGB(0xff, 0x8c, 0x00).Alpha(0.6), 0)
			case MarkCursor:
				p.Fill(r, fg.Alpha(0.45), 0)
			}
		}
	}
}
