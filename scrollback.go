package main

import (
	"fmt"
	"math"
	"slices"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
)

// focusedTerm is the focused pane and its terminal, nil when it has none.
func (a *App) focusedTerm() (*Pane, *terminal.Terminal) {
	if t := a.tab(); t != nil && t.Focus != nil && t.Focus.term != nil {
		return t.Focus, t.Focus.term
	}
	return nil, nil
}

// scrollLines scrolls the focused pane by rows, back through the
// scrollback when negative, as client.scroll.lines does with its count.
func (a *App) scrollLines(args map[string]any) {
	n, ok := args["count"].(float64)
	if _, term := a.focusedTerm(); term != nil && ok {
		term.ScrollBy(int(n))
	}
}

// scrollPages scrolls the focused pane by pages, 0.5 being half a page, as
// client.scroll.pages does with its count.
func (a *App) scrollPages(args map[string]any) {
	n, ok := args["count"].(float64)
	if !ok {
		return
	}
	a.scrollPagesBy(n)
}

func (a *App) scrollPagesBy(pages float64) {
	if _, term := a.focusedTerm(); term != nil {
		_, rows, _ := term.Viewport()
		term.ScrollBy(int(math.Round(pages * float64(rows))))
	}
}

// scrollEnd scrolls the focused pane to the top of its scrollback, or
// back to its latest output.
func (a *App) scrollEnd(top bool) {
	if _, term := a.focusedTerm(); term != nil {
		if top {
			term.ScrollToTop()
		} else {
			term.ScrollToBottom()
		}
	}
}

// jumpPrompt scrolls the focused pane to put the shell's prompt before or
// after the one the view starts at at its top, as OSC 133 marks them, or
// to its latest output when no prompt is after it.
func (a *App) jumpPrompt(step int) {
	_, term := a.focusedTerm()
	if term == nil || term.AltScreen() {
		return
	}
	top, rows, total := term.Viewport()
	for row := top + step; row >= 0 && row < total; row += step {
		if term.Prompt(row) {
			if row > total-rows {
				term.ScrollToBottom()
			} else {
				term.ScrollToRow(row)
			}
			return
		}
	}
	if step > 0 {
		term.ScrollToBottom()
	}
}

// findBar is a pane's find bar: what it looks for and the matches, the
// chosen one cur; for copy mode's search, the direction it searches.
type findBar struct {
	pane    *Pane
	query   string
	matches []terminal.Span
	cur     int
	focus   bool // the field takes the keyboard in the next frame
	typing  bool // the field has the keyboard
	copy    bool
	back    bool
}

// openFind opens the focused pane's find bar, or gives its field the
// keyboard again, as Find… does.
func (a *App) openFind() {
	p, _ := a.focusedTerm()
	if p == nil {
		return
	}
	if a.find == nil || a.find.pane != p || a.find.copy {
		a.closeFind()
		a.find = &findBar{pane: p, cur: -1}
	}
	a.find.focus = true
}

// findOpen reports whether the find bar is open for Find, not copy mode.
func (a *App) findOpen() bool { return a.find != nil && !a.find.copy }

// closeFind puts the find bar away, and its marks.
func (a *App) closeFind() {
	if a.find == nil {
		return
	}
	if a.find.pane.term != nil && !a.find.copy {
		a.find.pane.term.SetMarks(nil)
	}
	a.find = nil
}

// search looks for the find bar's text again, and chooses the newest
// match at or above the bottom of the view.
func (a *App) search() {
	f := a.find
	term := f.pane.term
	f.matches, f.cur = term.Find(f.query), -1
	top, rows, _ := term.Viewport()
	for i, m := range f.matches {
		if m.Row < top+rows {
			f.cur = i
		}
	}
	if f.cur < 0 && len(f.matches) > 0 {
		f.cur = 0
	}
	a.showMatch()
}

// findStep chooses the next match, older (1) or newer (-1), going round,
// as Find Next and Find Previous do while the bar is open.
func (a *App) findStep(step int) {
	f := a.find
	if f == nil || f.copy || len(f.matches) == 0 {
		return
	}
	f.cur = (f.cur - step + len(f.matches)) % len(f.matches)
	a.showMatch()
}

// showMatch marks the matches and scrolls the chosen one into view.
func (a *App) showMatch() {
	f := a.find
	term := f.pane.term
	marks := make([]terminal.Mark, len(f.matches))
	for i, m := range f.matches {
		marks[i] = terminal.Mark{Span: m, Kind: terminal.MarkMatch}
	}
	if f.cur >= 0 {
		marks[f.cur].Kind = terminal.MarkCurrent
		reveal(term, f.matches[f.cur].Row)
	}
	term.SetMarks(marks)
}

// reveal scrolls a row into view, to the middle of it when it is out.
func reveal(term *terminal.Terminal, row int) {
	top, rows, _ := term.Viewport()
	if row < top || row >= top+rows {
		term.ScrollToRow(row - rows/2)
	}
}

// findView draws the find bar at the top right of its pane's terminal.
func (a *App) findView(c *ui.Context, k *colors, p *Pane) {
	f := a.find
	if f == nil || f.pane != p {
		return
	}
	ui.Row(c.Key("find")).Absolute().Top(6).Right(10).Height(30).Padding(0, 4, 0, 10).Gap(6).AlignItems(ui.Center).
		Radius(8).Background(k.card).Border(1, k.cardBorder).Shadow(0, 4, 14, -2, k.shadow).Children(func() {
		ui.Icon(c, icon("search")).Size(13, 13).TextColor(k.textFaint)
		placeholder := "Find"
		if f.copy {
			placeholder = map[bool]string{false: "Search Forward", true: "Search Backward"}[f.back]
		}
		in := ui.TextInputBase(c, &f.query).Width(180).FontSize(12.5).Placeholder(placeholder).Label(placeholder)
		f.typing = in.Focused()
		if f.focus {
			f.focus, f.typing = false, true
			in.Focus()
			c.Invalidate()
		}
		if in.Changed() && !f.copy {
			a.search()
		}
		switch {
		case in.Shortcut(0, ui.KeyEscape):
			a.later(c, func() {
				a.closeFind()
				a.refocus()
			})
		case in.Shortcut(ui.Shift, ui.KeyEnter):
			a.findStep(-1)
		case in.Submitted() && f.copy:
			a.later(c, func() { a.copySearched(f.query, f.back) })
		case in.Submitted():
			a.findStep(1)
		}
		if f.copy {
			return
		}
		count := "No Results"
		if len(f.matches) > 0 {
			count = fmt.Sprintf("%d of %d", len(f.matches)-f.cur, len(f.matches))
		}
		if f.query != "" {
			ui.Text(c, count).FontSize(11.5).TextColor(k.textFaint).SingleLine()
		}
		if iconButton(c, k, "chevron-up", "Find Next", 24, 14).Tooltip(a.tip("Find Next", "client.find.next")).Clicked() {
			a.findStep(1)
		}
		if iconButton(c, k, "chevron-down", "Find Previous", 24, 14).Tooltip(a.tip("Find Previous", "client.find.previous")).Clicked() {
			a.findStep(-1)
		}
		if iconButton(c, k, "x", "Close", 24, 14).Clicked() {
			a.later(c, func() {
				a.closeFind()
				a.refocus()
			})
		}
	})
}

// copyModeName is the mode copy mode's keys are bound in.
const copyModeName = "copy_mode"

// copyMode is a pane's copy mode: its cursor, the selection's other end
// and shape, the count typed, where the view was, and the last search and
// character find to repeat.
type copyMode struct {
	pane     *Pane
	row, col int
	anchor   *[2]int
	shape    string // char, line or block
	shifted  bool   // the selection began with a motion's select
	count    int
	wasTop   int
	wasBelow bool // the view followed the latest output
	search   string
	back     bool
	char     rune
	charBack bool
	till     bool
	// waiting is a character find waiting for its character.
	waiting bool
}

// enterCopyMode starts copy mode in the focused pane at its cursor.
func (a *App) enterCopyMode() {
	p, term := a.focusedTerm()
	if p == nil {
		return
	}
	a.exitCopyMode()
	top, rows, total := term.Viewport()
	row, col := term.CursorRow()
	a.copy = &copyMode{pane: p, row: row, col: col, wasTop: top, wasBelow: top+rows >= total}
	a.entered = append(a.entered, activeMode{name: copyModeName})
	a.showCopy()
}

// exitCopyMode leaves copy mode, scrolling the view back to where it was.
func (a *App) exitCopyMode() {
	m := a.copy
	if m == nil {
		return
	}
	a.copy = nil
	a.entered = slices.DeleteFunc(a.entered, func(e activeMode) bool { return e.name == copyModeName })
	if a.find != nil && a.find.copy {
		a.find = nil
	}
	term := m.pane.term
	if term == nil {
		return
	}
	term.SetMarks(nil)
	term.Select(nil, false)
	if m.wasBelow {
		term.ScrollToBottom()
	} else {
		term.ScrollToRow(m.wasTop)
	}
}

// inCopyMode is the copy mode of the focused pane, nil when it is not in
// one; copy mode ends when its pane loses the focus.
func (a *App) inCopyMode() *copyMode {
	if a.copy == nil {
		return nil
	}
	if p, _ := a.focusedTerm(); p != a.copy.pane {
		a.exitCopyMode()
		return nil
	}
	return a.copy
}

// showCopy draws copy mode's cursor and selection, the cursor in view.
func (a *App) showCopy() {
	m := a.copy
	term := m.pane.term
	top, rows, _ := term.Viewport()
	if m.row < top {
		term.ScrollToRow(m.row)
	} else if m.row >= top+rows {
		term.ScrollToRow(m.row - rows + 1)
	}
	term.SetMarks([]terminal.Mark{{Span: terminal.Span{Row: m.row, Col: m.col, EndRow: m.row, EndCol: m.col}, Kind: terminal.MarkCursor}})
	if m.anchor == nil {
		term.Select(nil, false)
		return
	}
	s := m.selection(term)
	term.Select(&s, m.shape == "block")
}

// selection is the span between the anchor and the cursor, whole rows
// for a line selection.
func (m *copyMode) selection(term *terminal.Terminal) terminal.Span {
	a, b := *m.anchor, [2]int{m.row, m.col}
	if m.shape == "block" {
		return terminal.Span{Row: a[0], Col: a[1], EndRow: b[0], EndCol: b[1]}
	}
	if b[0] < a[0] || b[0] == a[0] && b[1] < a[1] {
		a, b = b, a
	}
	if m.shape == "line" {
		cols, _ := term.Size()
		return terminal.Span{Row: a[0], Col: 0, EndRow: b[0], EndCol: cols - 1}
	}
	return terminal.Span{Row: a[0], Col: a[1], EndRow: b[0], EndCol: b[1]}
}

// takeCount is the count typed before a motion, 1 when none was, and
// clears it.
func (m *copyMode) takeCount() int {
	n := max(m.count, 1)
	m.count = 0
	return n
}

// copyMove moves copy mode's cursor, as pane.copy_mode.move does.
func (a *App) copyMove(args map[string]any) {
	m := a.inCopyMode()
	if m == nil {
		return
	}
	to, _ := args["to"].(string)
	// 0 is a digit of the count once one is typed, as in vi.
	if to == "line_start" && m.count > 0 {
		m.count *= 10
		return
	}
	n := m.takeCount()
	if c, ok := args["count"].(float64); ok {
		n = max(int(c), 1)
	}
	sel, _ := args["select"].(bool)
	switch {
	case sel && m.anchor == nil:
		m.anchor, m.shape, m.shifted = &[2]int{m.row, m.col}, "char", true
	case !sel && m.shifted:
		m.anchor, m.shifted = nil, false
	}
	term := m.pane.term
	g := &grid{term: term, rows: map[int][]rune{}}
	g.cols, _ = term.Size()
	top, rows, total := term.Viewport()
	g.total = total
	for range n {
		switch to {
		case "left":
			m.col = max(m.col-1, 0)
		case "right":
			m.col = min(m.col+1, g.cols-1)
		case "up":
			m.row = max(m.row-1, 0)
		case "down":
			m.row = min(m.row+1, total-1)
		case "word_forward", "big_word_forward":
			m.row, m.col = g.wordForward(m.row, m.col, to == "big_word_forward")
		case "word_backward", "big_word_backward":
			m.row, m.col = g.wordBackward(m.row, m.col, to == "big_word_backward")
		case "word_end", "big_word_end":
			m.row, m.col = g.wordEnd(m.row, m.col, to == "big_word_end")
		case "line_start":
			m.col = 0
		case "line_first_non_blank":
			m.col = g.firstNonBlank(m.row)
		case "line_end":
			m.col = g.lastNonBlank(m.row)
		case "screen_top":
			m.row = top
		case "screen_middle":
			m.row = top + (rows-1)/2
		case "screen_bottom":
			m.row = top + rows - 1
		case "half_page_up", "half_page_down", "page_up", "page_down":
			d := rows
			if to == "half_page_up" || to == "half_page_down" {
				d = max(rows/2, 1)
			}
			if to == "half_page_up" || to == "page_up" {
				d = -d
			}
			m.row = min(max(m.row+d, 0), total-1)
			term.ScrollToRow(top + d)
		case "scroll_up", "scroll_down":
			// The view moves a row, taking the cursor with it at its edge.
			d := map[string]int{"scroll_up": -1, "scroll_down": 1}[to]
			term.ScrollBy(d)
			top, _, _ = term.Viewport()
			m.row = min(max(m.row, top), top+rows-1)
		case "history_top":
			m.row, m.col = 0, 0
		case "history_bottom":
			m.row, m.col = total-1, 0
		case "paragraph_backward", "paragraph_forward":
			m.row = g.paragraph(m.row, map[bool]int{true: -1, false: 1}[to == "paragraph_backward"])
			m.col = 0
		default:
			return
		}
		top, _, _ = term.Viewport()
	}
	a.showCopy()
}

// copySelect starts, changes or ends the selection, as
// pane.copy_mode.select does with its mode.
func (a *App) copySelect(args map[string]any) {
	m := a.inCopyMode()
	shape, _ := args["mode"].(string)
	if m == nil || !slices.Contains([]string{"char", "line", "block"}, shape) {
		return
	}
	m.count, m.shifted = 0, false
	switch {
	case m.anchor == nil:
		m.anchor, m.shape = &[2]int{m.row, m.col}, shape
	case m.shape == shape:
		m.anchor = nil
	default:
		m.shape = shape
	}
	a.showCopy()
}

// copySwapEnds moves the cursor to the selection's other end.
func (a *App) copySwapEnds() {
	m := a.inCopyMode()
	if m == nil || m.anchor == nil {
		return
	}
	m.row, m.col, m.anchor = m.anchor[0], m.anchor[1], &[2]int{m.row, m.col}
	a.showCopy()
}

// copyYank copies the selection, or with toLineEnd the cursor's line from
// the cursor, to the clipboard, and leaves copy mode.
func (a *App) copyYank(toLineEnd bool) {
	m := a.inCopyMode()
	if m == nil {
		return
	}
	term := m.pane.term
	if toLineEnd {
		cols, _ := term.Size()
		g := &grid{term: term, rows: map[int][]rune{}, cols: cols}
		end := max(g.lastNonBlank(m.row), m.col)
		m.anchor, m.shape = &[2]int{m.row, end}, "char"
		a.showCopy()
	}
	if m.anchor != nil {
		if text := term.SelectionText(); text != "" {
			a.services.WriteClipboard(text)
		}
	}
	a.exitCopyMode()
}

// copyCount adds a digit to the count of copy mode's next motion.
func (a *App) copyCount(args map[string]any) {
	m := a.inCopyMode()
	d, ok := args["digit"].(float64)
	if m == nil || !ok || d < 0 || d > 9 {
		return
	}
	if d == 0 && m.count == 0 {
		a.copyMove(map[string]any{"to": "line_start"})
		return
	}
	m.count = min(m.count*10+int(d), 99999)
}

// copySearch opens the find bar to search the scrollback from copy mode's
// cursor, forward (down) or backward.
func (a *App) copySearch(args map[string]any) {
	m := a.inCopyMode()
	dir, _ := args["direction"].(string)
	if m == nil || dir != "forward" && dir != "backward" {
		return
	}
	a.closeFind()
	a.find = &findBar{pane: m.pane, copy: true, back: dir == "backward", query: m.search, focus: true}
}

// copySearched runs copy mode's search the find bar took, and gives the
// keyboard back to copy mode.
func (a *App) copySearched(query string, back bool) {
	a.find = nil
	m := a.inCopyMode()
	if m == nil {
		return
	}
	m.search, m.back = query, back
	a.copySearchStep(m, back)
}

// copySearchAgain repeats the last search, the same way or the other.
func (a *App) copySearchAgain(args map[string]any) {
	m := a.inCopyMode()
	if m == nil || m.search == "" {
		return
	}
	a.copySearchStep(m, m.back != (args["direction"] == "opposite"))
}

// copySearchStep moves the cursor to the count'th match after it, or
// before it when back, going round.
func (a *App) copySearchStep(m *copyMode, back bool) {
	matches := m.pane.term.Find(m.search)
	n := m.takeCount()
	if len(matches) == 0 {
		return
	}
	after := func(s terminal.Span) bool { return s.Row > m.row || s.Row == m.row && s.Col > m.col }
	for range n {
		i := slices.IndexFunc(matches, after)
		if back {
			i = len(matches) - 1
			for i >= 0 && (matches[i].Row > m.row || matches[i].Row == m.row && matches[i].Col >= m.col) {
				i--
			}
			if i < 0 {
				i = len(matches) - 1
			}
		} else if i < 0 {
			i = 0
		}
		m.row, m.col = matches[i].Row, matches[i].Col
	}
	a.showCopy()
}

// copyFind waits for the character to find in the cursor's line, as
// pane.copy_mode.find does.
func (a *App) copyFind(args map[string]any) {
	m := a.inCopyMode()
	dir, _ := args["direction"].(string)
	if m == nil || dir != "forward" && dir != "backward" {
		return
	}
	till, _ := args["till"].(bool)
	m.waiting, m.charBack, m.till = true, dir == "backward", till
}

// copyFindChar takes the character a character find waits for.
func (a *App) copyFindChar(k combo) {
	m := a.copy
	m.waiting = false
	_, unshifted := clientKeyName(k.key)
	text, _ := typedText(k, unshifted)
	if text == "" {
		m.count = 0
		return
	}
	m.char = []rune(text)[0]
	a.copyFindStep(m, m.charBack)
}

// copyFindAgain repeats the last character find, the same way or the
// other.
func (a *App) copyFindAgain(args map[string]any) {
	m := a.inCopyMode()
	if m == nil || m.char == 0 {
		return
	}
	a.copyFindStep(m, m.charBack != (args["direction"] == "opposite"))
}

func (a *App) copyFindStep(m *copyMode, back bool) {
	cols, _ := m.pane.term.Size()
	g := &grid{term: m.pane.term, rows: map[int][]rune{}, cols: cols}
	line := g.row(m.row)
	n := m.takeCount()
	col := m.col
	step := map[bool]int{false: 1, true: -1}[back]
	// Till stops a cell short, so a repeat starts past that cell.
	if m.till {
		col += step
	}
	for x := col + step; x >= 0 && x < len(line) && n > 0; x += step {
		if line[x] == m.char {
			n--
			col = x
		}
	}
	if n > 0 {
		return
	}
	if m.till {
		col -= step
	}
	m.col = col
	a.showCopy()
}

// grid reads a terminal's rows as cells for copy mode's motions, each
// row once.
type grid struct {
	term        *terminal.Terminal
	rows        map[int][]rune
	cols, total int
}

// row is a row's characters by column, a wide character in both its
// cells and spaces where there are none.
func (g *grid) row(y int) []rune {
	if r, ok := g.rows[y]; ok {
		return r
	}
	cells := make([]rune, g.cols)
	for i := range cells {
		cells[i] = ' '
	}
	text, cols := g.term.Line(y)
	for i, r := range text {
		if i > 0 && cols[i-1] == cols[i] {
			continue // a grapheme's later code points
		}
		// The line has every cell but a wide character's second: fill it.
		end := g.cols
		if j := slices.IndexFunc(cols[i:], func(x int) bool { return x != cols[i] }); j >= 0 {
			end = cols[i+j]
		}
		for x := cols[i]; x < min(end, g.cols); x++ {
			cells[x] = r
		}
	}
	g.rows[y] = cells
	return cells
}

// class is what a cell is to word motions: 0 blank, 1 a word's letter,
// digit or underscore, 2 other; with big, any non-blank is 1.
func (g *grid) class(y, x int, big bool) int {
	r := g.row(y)[x]
	switch {
	case r == ' ' || r == '\t' || r == 0:
		return 0
	case big || r == '_' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r > 0x7f:
		return 1
	}
	return 2
}

// next is the cell after one, reading on into the next row, and whether
// it is in another row; ok is false at the end of the screen.
func (g *grid) next(y, x, step int) (ny, nx int, crossed, ok bool) {
	x += step
	switch {
	case x >= g.cols:
		if y+1 >= g.total {
			return y, x - step, false, false
		}
		return y + 1, 0, true, true
	case x < 0:
		if y == 0 {
			return y, 0, false, false
		}
		return y - 1, g.cols - 1, true, true
	}
	return y, x, false, true
}

// wordForward is the start of the next word, as vi's w and W.
func (g *grid) wordForward(y, x int, big bool) (int, int) {
	c := g.class(y, x, big)
	for {
		ny, nx, crossed, ok := g.next(y, x, 1)
		if !ok {
			return y, x
		}
		y, x = ny, nx
		if crossed || g.class(y, x, big) != c {
			break
		}
	}
	for g.class(y, x, big) == 0 {
		ny, nx, _, ok := g.next(y, x, 1)
		if !ok {
			break
		}
		y, x = ny, nx
	}
	return y, x
}

// wordEnd is the end of this word or the next, as vi's e and E.
func (g *grid) wordEnd(y, x int, big bool) (int, int) {
	ny, nx, _, ok := g.next(y, x, 1)
	if !ok {
		return y, x
	}
	y, x = ny, nx
	for g.class(y, x, big) == 0 {
		if ny, nx, _, ok = g.next(y, x, 1); !ok {
			return y, x
		}
		y, x = ny, nx
	}
	c := g.class(y, x, big)
	for {
		ny, nx, crossed, ok := g.next(y, x, 1)
		if !ok || crossed || g.class(ny, nx, big) != c {
			return y, x
		}
		y, x = ny, nx
	}
}

// wordBackward is the start of this word or the one before, as vi's b
// and B.
func (g *grid) wordBackward(y, x int, big bool) (int, int) {
	ny, nx, _, ok := g.next(y, x, -1)
	if !ok {
		return y, x
	}
	y, x = ny, nx
	for g.class(y, x, big) == 0 {
		if ny, nx, _, ok = g.next(y, x, -1); !ok {
			return y, x
		}
		y, x = ny, nx
	}
	c := g.class(y, x, big)
	for {
		ny, nx, crossed, ok := g.next(y, x, -1)
		if !ok || crossed || g.class(ny, nx, big) != c {
			return y, x
		}
		y, x = ny, nx
	}
}

// firstNonBlank and lastNonBlank are the columns of a row's first and
// last characters, 0 for a blank row.
func (g *grid) firstNonBlank(y int) int {
	for x := range g.cols {
		if g.class(y, x, true) != 0 {
			return x
		}
	}
	return 0
}

func (g *grid) lastNonBlank(y int) int {
	for x := g.cols - 1; x >= 0; x-- {
		if g.class(y, x, true) != 0 {
			return x
		}
	}
	return 0
}

// paragraph is the next blank row after the rows with text from y, up
// (-1) or down, as vi's { and }, else the first or last row.
func (g *grid) paragraph(y, step int) int {
	blank := func(y int) bool { return g.lastNonBlank(y) == 0 && g.class(y, 0, true) == 0 }
	for y+step >= 0 && y+step < g.total && blank(y+step) {
		y += step
	}
	for y+step >= 0 && y+step < g.total {
		y += step
		if blank(y) {
			return y
		}
	}
	return y
}
