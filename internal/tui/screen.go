package tui

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// cell is a column of a row: a unit's text, empty in the second column of
// a wide one and in a blank.
type cell struct {
	text string
	// style is the index of the cell's style in the screen's.
	style uint32
	tail  bool // the second column of the cell before
}

// Screen is the cells of a terminal UI, and what its terminal shows.
type Screen struct {
	// Light is whether the terminal's background is light.
	Light bool

	Width, Height int

	cells []cell
	// styles are those the cells use, the plain one first, and ids where
	// each is, so that a cell is small.
	styles []Style
	ids    map[Style]uint32
	// shown are the rows as they were last sent, nil before the first, and
	// drawn whether anything was ever sent.
	shown []string
	drawn bool
	// modes switch on what the UI uses, sent before the first draw and with
	// each full one.
	modes string
	title string
	// sent is the title the terminal has.
	sent string
	copy []string
}

// NewScreen is a screen of a size, for a UI that hears the mouse and the
// focus or does not.
func NewScreen(width, height int, mouse, focus bool) *Screen {
	s := &Screen{modes: "\x1b[?1049;2004;2031h\x1b[?25;7l"}
	if mouse {
		s.modes += "\x1b[?1002;1006h"
	}
	if focus {
		s.modes += "\x1b[?1004h"
	}
	s.modes += "\x1b[=1;1u"
	s.Resize(width, height)
	return s
}

// Modes is what starts the UI on its terminal.
func (s *Screen) Modes() string { return s.modes }

// maxSide is the most columns, and rows, a screen has.
const maxSide = 2000

// Resize gives the screen a size, at least one cell, and the next Flush
// sends all of it.
func (s *Screen) Resize(width, height int) {
	s.Width, s.Height = min(max(width, 1), maxSide), min(max(height, 1), maxSide)
	s.Redraw()
}

// Redraw makes the next Flush send every row.
func (s *Screen) Redraw() { s.shown = nil }

// maxTitle is the most bytes of a title.
const maxTitle = 1024

// SetTitle names the terminal with the next Flush.
func (s *Screen) SetTitle(title string) { s.title = title }

// shownTitle is a title as the terminal gets it.
func shownTitle(title string) string {
	title = clean(title[:min(len(title), 4*maxTitle)])
	if len(title) <= maxTitle {
		return title
	}
	n := maxTitle
	for !utf8.RuneStart(title[n]) {
		n--
	}
	return title[:n]
}

// Copy puts text on the person's clipboard with the next Flush.
func (s *Screen) Copy(text string) { s.copy = append(s.copy, text) }

// All is the whole screen.
func (s *Screen) All() Frame { return Frame{s, 0, 0, s.Width, s.Height} }

// Clear blanks the screen and returns all of it, to draw on.
func (s *Screen) Clear() Frame {
	n := s.Width * s.Height
	if cap(s.cells) < n {
		s.cells = make([]cell, n)
	}
	s.cells = s.cells[:n]
	clear(s.cells)
	s.styles, s.ids = []Style{{}}, map[Style]uint32{{}: 0}
	return s.All()
}

// id is the index of a style in s.styles.
func (s *Screen) id(style Style) uint32 {
	id, ok := s.ids[style]
	if !ok {
		id = uint32(len(s.styles))
		s.styles, s.ids[style] = append(s.styles, style), id
	}
	return id
}

// Flush returns what brings the terminal up to date, "" when it is.
func (s *Screen) Flush() string {
	var b strings.Builder
	full := s.shown == nil
	if s.title != s.sent || full && s.title != "" {
		b.WriteString("\x1b]2;" + shownTitle(s.title) + "\x1b\\")
		s.sent = s.title
	}
	for _, text := range s.copy {
		b.WriteString("\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\x1b\\")
	}
	s.copy = nil
	if full {
		b.WriteString(s.modes + "\x1b[?996n\x1b[H\x1b[2J")
		if !s.drawn {
			b.WriteString("\x1b_Ga=d,d=R,x=1,y=4294967295,q=2\x1b\\")
		}
		s.drawn = true
		s.shown = make([]string, s.Height)
	}
	for y := range s.Height {
		row := s.row(y)
		if row == s.shown[y] {
			continue
		}
		s.shown[y] = row
		b.WriteString("\x1b[" + strconv.Itoa(y+1) + ";1H" + row)
		if !full && s.used(s.cells[y*s.Width:(y+1)*s.Width]) < s.Width {
			b.WriteString("\x1b[K")
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "\x1b[?2026h" + b.String() + "\x1b[?2026l"
}

// used is a row's columns up to its last that is not a plain blank.
func (s *Screen) used(row []cell) int {
	n := len(row)
	for n > 0 && !row[n-1].tail && (row[n-1].text == "" || row[n-1].text == " ") && row[n-1].style == 0 {
		n--
	}
	return n
}

// row is what draws row y from its first column in a plain style, and
// leaves the style plain.
func (s *Screen) row(y int) string {
	row := s.cells[y*s.Width : (y+1)*s.Width]
	var b strings.Builder
	var now uint32
	link, sgr := "", ""
	for _, c := range row[:s.used(row)] {
		if c.tail {
			continue
		}
		if c.style != now {
			style := s.styles[c.style]
			if style.Link != link {
				link = style.Link
				b.WriteString(openLink(link))
			}
			if next := style.sgr(s.Light); next != sgr && (sgr != "" || next != "\x1b[0m") {
				b.WriteString(next)
				sgr = next
			}
			now = c.style
		}
		if c.text == "" {
			b.WriteByte(' ')
		} else {
			b.WriteString(c.text)
		}
	}
	if link != "" {
		b.WriteString(openLink(""))
	}
	if sgr != "" && sgr != "\x1b[0m" {
		b.WriteString("\x1b[m")
	}
	return b.String()
}

// Span is text in one style.
type Span struct {
	Text  string
	Style Style
}

// Frame is a rectangle of a screen, its cells counted from 1. What does not
// fit in it is left out.
type Frame struct {
	s                   *Screen
	x, y, Width, Height int
}

// Cut is the part of f at x and y, from 0, of a size, as much of it as f has.
func (f Frame) Cut(x, y, width, height int) Frame {
	x, y = min(max(x, 0), f.Width), min(max(y, 0), f.Height)
	return Frame{f.s, f.x + x, f.y + y, max(min(width, f.Width-x), 0), max(min(height, f.Height-y), 0)}
}

// set puts a unit of w columns at a place in the frame that has room for it,
// blanking what is left of a wide one it covers half of.
func (f Frame) set(x, y, w int, text string, style uint32) {
	row := f.s.cells[(f.y+y)*f.s.Width:][:f.s.Width]
	at := f.x + x
	if row[at].tail {
		row[at-1].text = ""
	}
	if end := at + w; end < len(row) && row[end].tail {
		row[end].text, row[end].tail = "", false
	}
	row[at] = cell{text: text, style: style}
	if w == 2 {
		row[at+1] = cell{tail: true, style: style}
	}
}

// Print writes spans in row y from column x, which may be left of the frame,
// and returns the column after them, or the one after the frame's last; for
// a row the frame does not have, x.
func (f Frame) Print(x, y int, spans ...Span) (int, error) {
	if y < 1 || y > f.Height {
		return min(x, f.Width+1), nil
	}
	for _, sp := range spans {
		if x > f.Width {
			break
		}
		us, err := visibleIn(sp.Text, f.Width+1-x)
		if err != nil {
			return x, err
		}
		id := f.s.id(sp.Style)
		for _, u := range us {
			if x > f.Width {
				break
			}
			switch {
			case x >= 1 && x+u.Width-1 <= f.Width:
				f.set(x-1, y-1, u.Width, u.Text, id)
			case x+u.Width-1 >= 1:
				// Half of a wide one shows as a blank.
				for c := max(x, 1); c <= min(x+u.Width-1, f.Width); c++ {
					f.set(c-1, y-1, 1, "", id)
				}
			}
			x += u.Width
		}
	}
	return min(x, f.Width+1), nil
}

// Fill blanks the frame in a style.
func (f Frame) Fill(style Style) {
	id := f.s.id(style)
	for y := range f.Height {
		for x := range f.Width {
			f.set(x, y, 1, "", id)
		}
	}
}

// Apply lays a style over the frame's cells.
func (f Frame) Apply(style Style) {
	was, is := uint32(0), f.s.id(style)
	for y := range f.Height {
		row := f.s.cells[(f.y+y)*f.s.Width+f.x:]
		for x := range f.Width {
			if row[x].style != was {
				was = row[x].style
				is = f.s.id(style.Over(f.s.styles[was]))
			}
			row[x].style = is
		}
	}
}

// visible is text as a UI may show it, in units that each have a cell: what
// a terminal would act on, and what turns text around, show as U+FFFD.
func visible(text string) ([]Unit, error) {
	us, err := Units(clean(text))
	if err != nil {
		return nil, err
	}
	out := us[:0]
	for _, u := range us {
		if u.Width > 0 {
			out = append(out, u)
		}
	}
	return out, nil
}

// longText is the bytes of a text that are looked at before all of it.
const longText = 1 << 16

// visibleIn is visible for room columns: of a long text that is wider, only
// the start, as a draw has no time for the rest.
func visibleIn(text string, room int) ([]Unit, error) {
	if len(text) > longText {
		us, err := visible(text[:longText])
		if err != nil || Width(us) >= room+2 { // the last unit may be cut
			return us, err
		}
	}
	return visible(text)
}

// Wrap is text in rows of width columns, at least one and rows at most.
func Wrap(text string, width, rows int) (out []string) {
	us, err := visibleIn(text, width*rows)
	for err == nil && len(out) < rows {
		line := Prefix(us, width)
		out, us = append(out, Join(line)), us[len(line):]
		if len(us) == 0 || len(line) == 0 {
			break
		}
	}
	return out
}

// SpanWidth is the columns spans take.
func SpanWidth(spans ...Span) (n int, err error) {
	for _, sp := range spans {
		us, err := visible(sp.Text)
		if err != nil {
			return 0, err
		}
		n += Width(us)
	}
	return n, nil
}

// clean is s with U+FFFD for each control character, bidirectional one and
// byte that is not text.
func clean(s string) string {
	if ascii(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unseen(r) {
			return utf8.RuneError
		}
		return r
	}, s)
}

// unseen reports whether r is a control character or a bidirectional one.
func unseen(r rune) bool {
	return control(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x61c
}
