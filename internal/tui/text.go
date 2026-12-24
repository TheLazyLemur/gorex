package tui

import (
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"go.mitchellh.com/libghostty"
)

// Units measures text by the cells a terminal gives it. The widths are the
// terminal's own: a string is written to a libghostty terminal, with
// grapheme clustering on as Rex's terminals have it, and read back by cell.

// Unit is what a string is cut into: a grapheme cluster, a control
// character, which has no width, or an invalid byte, which has one.
type Unit struct {
	Text  string
	Width int
}

const (
	// measureCols is the width of the terminal text is measured on, and
	// measureRunes the most runes of it one write takes, so that no row
	// wraps whatever their widths.
	measureCols  = 65535
	measureRunes = measureCols/2 - 1
)

var measurer struct {
	sync.Mutex
	term *libghostty.Terminal
}

// alone are the units of the characters separate names, once measured.
var alone sync.Map // of rune to []Unit

// control reports whether r is a character a terminal acts on, not shows.
func control(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

// ascii reports whether s is printable ASCII alone.
func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// Units cuts s into units. It fails where the terminal does not give back
// what was written to it, which would mean the model of it is wrong.
func Units(s string) ([]Unit, error) {
	if ascii(s) {
		// Each printable ASCII character is a cell of its own.
		out := make([]Unit, len(s))
		for i := range s {
			out[i] = Unit{s[i : i+1], 1}
		}
		return out, nil
	}
	var out []Unit
	var run []rune // what the terminal is to be written
	from := 0      // where in s run starts
	limit := measureRunes
	flush := func(to int) error {
		if len(run) == 0 {
			return nil
		}
		u, err := measure(s[from:to], run)
		out = append(out, u...)
		run, limit = run[:0], measureRunes
		return err
	}
	for pos := 0; pos < len(s); {
		r, n := utf8.DecodeRuneInString(s[pos:])
		switch {
		case control(r):
			if err := flush(pos); err != nil {
				return nil, err
			}
			out = append(out, Unit{s[pos : pos+n], 0})
			from = pos + n
		case separate(r):
			// It breaks clusters on both sides, so it is measured alone.
			if err := flush(pos); err != nil {
				return nil, err
			}
			u, ok := alone.Load(r)
			if !ok {
				var err error
				if u, err = measure(s[pos:pos+n], []rune{r}); err != nil {
					return nil, err
				}
				alone.Store(r, u)
			}
			out = append(out, u.([]Unit)...)
			from = pos + n
		default:
			// A long run is cut between two ASCII characters, which nothing
			// joins, or else before its last unit, which may go on.
			if len(run) >= measureRunes && r < 0x7f && run[len(run)-1] < 0x7f {
				if err := flush(pos); err != nil {
					return nil, err
				}
				from = pos
			} else if len(run) >= limit {
				u, err := measure(s[from:pos], run)
				if err != nil {
					return nil, err
				}
				if last := len(u) - 1; last > 0 {
					out = append(out, u[:last]...)
					from = pos - len(u[last].Text)
					run, limit = append(run[:0], []rune(s[from:pos])...), measureRunes
				} else {
					limit += measureRunes // all one unit yet
				}
			}
			run = append(run, r)
		}
		pos += n
	}
	return out, flush(len(s))
}

// measure writes run, which is text, to the terminal and returns its
// cells as units, each with the text it was made from. An invalid byte is
// U+FFFD to the terminal, as it is to Rex.
func measure(text string, run []rune) ([]Unit, error) {
	measurer.Lock()
	defer measurer.Unlock()
	if measurer.term == nil {
		// Two rows, so that a write that wraps moves the cursor off the first.
		t, err := libghostty.NewTerminal(libghostty.WithSize(measureCols, 2), libghostty.WithModeDefault(libghostty.NewMode(2027, false), true))
		if err != nil {
			return nil, fmt.Errorf("making a terminal: %w", err)
		}
		measurer.term = t
	}
	t := measurer.term
	t.Reset()
	if _, err := t.Write([]byte(string(run))); err != nil {
		return nil, err
	}
	cols, err := t.CursorX()
	if err != nil {
		return nil, err
	}
	if y, err := t.CursorY(); err != nil || y != 0 {
		return nil, fmt.Errorf("%d characters are too many to measure at once", len(run))
	}
	// starts are where each rune of run starts in text.
	starts := make([]int, 0, len(run)+1)
	for i := 0; i < len(text); {
		starts = append(starts, i)
		_, n := utf8.DecodeRuneInString(text[i:])
		i += n
	}
	starts = append(starts, len(text))
	var out []Unit
	next := 0 // the first rune not in a unit yet
	// gap is the runes before to that no cell has: each joins the unit
	// before it, as Rex's cluster has it, or, at the start of the run or
	// after a unit of no width, has a unit of no width.
	gap := func(to int) {
		if last := len(out) - 1; next < to && last >= 0 && out[last].Width > 0 {
			out[last].Text += text[starts[next]:starts[to]]
			next = to
		}
		for ; next < to; next++ {
			out = append(out, Unit{text[starts[next]:starts[next+1]], 0})
		}
	}
	for x := 0; x < int(cols); {
		ref, err := t.GridRef(libghostty.Point{Tag: libghostty.PointTagActive, X: uint16(x)})
		if err != nil {
			return nil, err
		}
		cell, err := ref.Cell()
		if err != nil {
			return nil, err
		}
		wide, err := cell.Wide()
		if err != nil {
			return nil, err
		}
		cps, err := ref.Graphemes()
		if err != nil {
			return nil, err
		}
		if len(cps) == 0 {
			return nil, fmt.Errorf("column %d has no text", x)
		}
		w := 1
		if wide == libghostty.CellWideWide {
			w = 2
		}
		// The terminal leaves out a character it has no cell for, as a
		// zero-width space, before a cell or among those of one.
		at := next
		for at < len(run) && rune(cps[0]) != run[at] {
			at++
		}
		end := at
		for _, cp := range cps {
			for end < len(run) && rune(cp) != run[end] {
				end++
			}
			if end == len(run) {
				return nil, fmt.Errorf("column %d has %U, which was not written", x, cp)
			}
			end++
		}
		gap(at)
		out = append(out, Unit{text[starts[at]:starts[end]], w})
		next = end
		x += w
	}
	gap(len(run))
	return merge(out), nil
}

// separate reports whether r, which has no cell, is a cluster of its own,
// as a format character that breaks clusters is, and not part of the one
// before it.
func separate(r rune) bool {
	switch {
	case r == 0x200c || r == 0x200d, unicode.Is(prepends, r), r >= 0xe0020 && r <= 0xe007f:
		return false
	}
	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// prepends are the characters that join the one after them, in order, as
// unicode.Is needs.
var prepends = &unicode.RangeTable{R16: []unicode.Range16{{0x600, 0x605, 1}, {0x6dd, 0x6dd, 1}, {0x70f, 0x70f, 1}, {0x890, 0x891, 1}, {0x8e2, 0x8e2, 1}, {0xd4e, 0xd4e, 1}},
	R32: []unicode.Range32{{0x110bd, 0x110bd, 1}, {0x110cd, 0x110cd, 1}, {0x111c2, 0x111c3, 1}, {0x113d1, 0x113d1, 1}, {0x1193f, 0x1193f, 1}, {0x11941, 0x11941, 1}, {0x11a3a, 0x11a3a, 1}, {0x11a84, 0x11a89, 1}, {0x11d46, 0x11d46, 1}, {0x11f02, 0x11f02, 1}}}

// merge joins each unit that ends in a prepending character to the next,
// which the terminal gives a cell of its own.
func merge(us []Unit) []Unit {
	out := us[:0]
	for i := 0; i < len(us); i++ {
		u := us[i]
		for last, _ := utf8.DecodeLastRuneInString(u.Text); unicode.Is(prepends, last) && u.Width > 0 && i+1 < len(us) && us[i+1].Width > 0; last, _ = utf8.DecodeLastRuneInString(u.Text) {
			i++
			u = Unit{u.Text + us[i].Text, u.Width + us[i].Width}
		}
		out = append(out, u)
	}
	return out
}

// Width is the cells of us.
func Width(us []Unit) (n int) {
	for _, u := range us {
		n += u.Width
	}
	return n
}

// Join is the text of us.
func Join(us []Unit) string {
	var b strings.Builder
	for _, u := range us {
		b.WriteString(u.Text)
	}
	return b.String()
}

// Prefix is the most of the start of us that fits in room cells, which
// ends where the next unit would not fit, and so includes the units of no
// width up to there.
func Prefix(us []Unit, room int) []Unit {
	for i, u := range us {
		if u.Width > room {
			return us[:i]
		}
		room -= u.Width
	}
	return us
}

// Suffix is Prefix from the end.
func Suffix(us []Unit, room int) []Unit {
	for i := len(us) - 1; i >= 0; i-- {
		if us[i].Width > room {
			return us[i+1:]
		}
		room -= us[i].Width
	}
	return us
}
