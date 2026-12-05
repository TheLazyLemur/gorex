package vt

import "unsafe"

// GoRex's fork: the rows of the whole screen, scrollback included, their
// prompt marks (OSC 133), and search.

var fnGridRefRow, fnScreenRowGet, fnPointFromGridRef, fnSearchNew, fnSearchFree, fnSearchSet, fnSearchRun, fnSearchGet uintptr

func init() {
	symbols = append(symbols, []struct {
		name string
		addr *uintptr
	}{
		{"ghostty_grid_ref_row", &fnGridRefRow},
		{"ghostty_row_get", &fnScreenRowGet},
		{"ghostty_terminal_point_from_grid_ref", &fnPointFromGridRef},
		{"ghostty_search_new", &fnSearchNew},
		{"ghostty_search_free", &fnSearchFree},
		{"ghostty_search_set", &fnSearchSet},
		{"ghostty_search_run", &fnSearchRun},
		{"ghostty_search_get", &fnSearchGet},
	}...)
}

// The C API's values at the library's Ghostty commit (befcdfd2c3a1),
// whose search enums later commits renumber.
const (
	tagScreen              = 2 // GHOSTTY_POINT_TAG_SCREEN
	rowDataSemanticPrompt  = 6 // GHOSTTY_ROW_DATA_SEMANTIC_PROMPT
	rowSemanticPrompt      = 1 // GHOSTTY_ROW_SEMANTIC_PROMPT
	searchOptNeedle        = 0 // GHOSTTY_SEARCH_OPT_NEEDLE
	searchDataTotalMatches = 2 // GHOSTTY_SEARCH_DATA_TOTAL_MATCHES
	searchDataMatches      = 5 // GHOSTTY_SEARCH_DATA_MATCHES
)

// ScreenRef returns the cell at column x of row y of the screen, its
// scrollback's oldest row 0.
func (t *Terminal) ScreenRef(x, y int) (GridRef, bool) {
	ref := GridRef{size: unsafe.Sizeof(GridRef{})}
	p := point{tag: tagScreen, x: uint16(max(0, min(x, 0xFFFF))), y: uint32(max(y, 0))}
	return ref, terminalGridRef(t.h, p, &ref) == 0
}

// ScreenText returns the text of row y of the screen, and the column of
// each of its runes.
func (t *Terminal) ScreenText(y int) (text []rune, cols []int) {
	return t.rowText(func(x int) (GridRef, bool) { return t.ScreenRef(x, y) })
}

// ScreenPoint returns the column and screen row of a cell.
func (t *Terminal) ScreenPoint(ref GridRef) (x, y int, found bool) {
	var c struct {
		x uint16
		_ uint16
		y uint32
	}
	r := call(fnPointFromGridRef, t.h, uintptr(unsafe.Pointer(&ref)), tagScreen, uintptr(unsafe.Pointer(&c)))
	return int(c.x), int(c.y), ok(r)
}

// Prompt reports whether row y of the screen is the first of a shell
// prompt, as OSC 133 marks it.
func (t *Terminal) Prompt(y int) bool {
	ref, found := t.ScreenRef(0, y)
	if !found {
		return false
	}
	var row uint64
	if !ok(call(fnGridRefRow, uintptr(unsafe.Pointer(&ref)), uintptr(unsafe.Pointer(&row)))) {
		return false
	}
	var v int32
	return ok(call(fnScreenRowGet, uintptr(row), rowDataSemanticPrompt, uintptr(unsafe.Pointer(&v)))) && v == rowSemanticPrompt
}

// selectionBuffer is a GhosttySelectionBuffer.
type selectionBuffer struct {
	ptr      *Selection
	cap, len uintptr
}

// Search returns the matches of needle on the active screen and its
// scrollback, newest first. ASCII letters match either case.
// shortcut: it searches all at once, which a long scrollback makes slow;
// drive ghostty_search_tick from the view if it shows.
func (t *Terminal) Search(needle string) []Selection {
	if needle == "" {
		return nil
	}
	var s uintptr
	if !ok(call(fnSearchNew, 0, uintptr(unsafe.Pointer(&s)), t.h)) {
		return nil
	}
	defer call(fnSearchFree, s)
	b := []byte(needle)
	str := cString{ptr: uintptr(unsafe.Pointer(&b[0])), len: uintptr(len(b))}
	if !ok(call(fnSearchSet, s, searchOptNeedle, uintptr(unsafe.Pointer(&str)))) || !ok(call(fnSearchRun, s)) {
		return nil
	}
	var n uintptr
	if !ok(call(fnSearchGet, s, searchDataTotalMatches, uintptr(unsafe.Pointer(&n)))) || n == 0 {
		return nil
	}
	sels := make([]Selection, n)
	for i := range sels {
		sels[i].size = unsafe.Sizeof(Selection{})
	}
	buf := selectionBuffer{ptr: &sels[0], cap: n}
	if !ok(call(fnSearchGet, s, searchDataMatches, uintptr(unsafe.Pointer(&buf)))) {
		return nil
	}
	return sels[:buf.len]
}

// Ends returns the first and last cells of a selection.
func (s Selection) Ends() (start, end GridRef) { return s.start, s.end }

// NewSelection selects the cells from start to end, inclusive, or the
// rectangle they are the corners of.
func NewSelection(start, end GridRef, rect bool) Selection {
	return Selection{size: unsafe.Sizeof(Selection{}), start: start, end: end, rectangle: rect}
}
