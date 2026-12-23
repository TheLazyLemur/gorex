package rexlua

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
	"go.mitchellh.com/libghostty"
)

// rex.text measures and cuts text by the cells a terminal gives it. The
// widths are the terminal's own: a string is written to a libghostty
// terminal, with grapheme clustering on as Rex's terminals have it, and
// read back by cell.

func init() {
	bodies["rex.text.pad"] = (*run).textPad
	bodies["rex.text.truncate"] = func(r *run, L *lua.LState) int { return r.textTruncate(L, "truncate", false) }
	bodies["rex.text.truncate_left"] = func(r *run, L *lua.LState) int { return r.textTruncate(L, "truncate_left", true) }
	bodies["rex.text.width"] = (*run).textWidth
	bodies["rex.text.wrap"] = (*run).textWrap
}

// unit is what a string is cut into: a grapheme cluster, a control
// character, which has no width, or an invalid byte, which has one.
type unit struct {
	text  string
	width int
}

const (
	// measureCols is the width of the terminal text is measured on, and
	// measureRunes the most runes of it one write takes, so that no row
	// wraps whatever their widths.
	measureCols  = 65535
	measureRunes = measureCols / 2
)

var measurer struct {
	sync.Mutex
	term *libghostty.Terminal
}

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

// units cuts s into units. It fails where the terminal does not give back
// what was written to it, which would mean the model of it is wrong.
func units(s string) ([]unit, error) {
	if ascii(s) {
		// Each printable ASCII character is a cell of its own.
		out := make([]unit, len(s))
		for i := range s {
			out[i] = unit{s[i : i+1], 1}
		}
		return out, nil
	}
	var out []unit
	var run []rune // what the terminal is to be written
	from := 0      // where in s run starts
	flush := func(to int) error {
		if len(run) == 0 {
			return nil
		}
		u, err := measure(s[from:to], run)
		out = append(out, u...)
		run = run[:0]
		return err
	}
	for pos := 0; pos < len(s); {
		r, n := utf8.DecodeRuneInString(s[pos:])
		switch {
		case control(r):
			if err := flush(pos); err != nil {
				return nil, err
			}
			out = append(out, unit{s[pos : pos+n], 0})
			from = pos + n
		case separate(r):
			// It breaks clusters on both sides, so it is measured alone.
			if err := flush(pos); err != nil {
				return nil, err
			}
			u, err := measure(s[pos:pos+n], []rune{r})
			if err != nil {
				return nil, err
			}
			out = append(out, u...)
			from = pos + n
		default:
			// Nothing joins two ASCII characters, so a long run is cut
			// between two.
			if len(run) >= measureRunes && r < 0x7f && run[len(run)-1] < 0x7f {
				if err := flush(pos); err != nil {
					return nil, err
				}
				from = pos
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
// shortcut: a run of over measureRunes runes with no two ASCII characters
// together to cut at fails; cut it at a cluster boundary if one shows.
func measure(text string, run []rune) ([]unit, error) {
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
	var out []unit
	next := 0 // the first rune not in a unit yet
	// gap is the runes before to that no cell has: each joins the unit
	// before it, as Rex's cluster has it, or, at the start of the run or
	// after a unit of no width, has a unit of no width.
	gap := func(to int) {
		for ; next < to; next++ {
			if len(out) > 0 && out[len(out)-1].width > 0 {
				out[len(out)-1].text += text[starts[next]:starts[next+1]]
			} else {
				out = append(out, unit{text[starts[next]:starts[next+1]], 0})
			}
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
		out = append(out, unit{text[starts[at]:starts[end]], w})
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
func merge(us []unit) []unit {
	out := us[:0]
	for i := 0; i < len(us); i++ {
		u := us[i]
		for last, _ := utf8.DecodeLastRuneInString(u.text); unicode.Is(prepends, last) && u.width > 0 && i+1 < len(us) && us[i+1].width > 0; last, _ = utf8.DecodeLastRuneInString(u.text) {
			i++
			u = unit{u.text + us[i].text, u.width + us[i].width}
		}
		out = append(out, u)
	}
	return out
}

// width is the cells of us.
func width(us []unit) (n int) {
	for _, u := range us {
		n += u.width
	}
	return n
}

func join(us []unit) string {
	var b strings.Builder
	for _, u := range us {
		b.WriteString(u.text)
	}
	return b.String()
}

// prefix is the most of the start of us that fits in room cells, which
// ends where the next unit would not fit, and so includes the units of no
// width up to there.
func prefix(us []unit, room int) []unit {
	for i, u := range us {
		if u.width > room {
			return us[:i]
		}
		room -= u.width
	}
	return us
}

// suffix is prefix from the end.
func suffix(us []unit, room int) []unit {
	for i := len(us) - 1; i >= 0; i-- {
		if us[i].width > room {
			return us[i+1:]
		}
		room -= us[i].width
	}
	return us
}

// textUnits is argument n, which a number may be, as its text, in units.
func textUnits(L *lua.LState, n int) []unit {
	us, err := units(L.CheckString(n))
	if err != nil {
		L.RaiseError("rex.text: %v", err)
	}
	return us
}

// textWidth is the width argument n of rex.text.fn is, a whole number from
// 0 to 2147483647 that must be a number, not a string of one.
func textWidth(L *lua.LState, fn string, n int) int {
	v, ok := L.Get(n).(lua.LNumber)
	if !ok {
		L.RaiseError("rex.text.%s: width must be a number, got %s", fn, L.Get(n).Type())
	}
	f := float64(v)
	if f != math.Trunc(f) || f < 0 || f > math.MaxInt32 {
		shown := fmt.Sprintf("%.14g", f)
		switch {
		case math.IsNaN(f):
			shown = "nan"
		case math.IsInf(f, 1):
			shown = "inf"
		case math.IsInf(f, -1):
			shown = "-inf"
		}
		L.RaiseError("rex.text.%s: width must be a whole number from 0 to 2147483647, got %s", fn, shown)
	}
	return int(f)
}

func (r *run) textWidth(L *lua.LState) int {
	L.Push(lua.LNumber(width(textUnits(L, 1))))
	return 1
}

func (r *run) textPad(L *lua.LState) int {
	us := textUnits(L, 1)
	w := textWidth(L, "pad", 2)
	s := join(us)
	if n := w - width(us); n > 0 {
		s += strings.Repeat(" ", n)
	}
	L.Push(lua.LString(s))
	return 1
}

// textTruncate is truncate, which keeps the start of its text, and
// truncate_left, which keeps the end. An ellipsis takes its cells of the
// room, and is cut itself to fit where it is wider than all of it.
func (r *run) textTruncate(L *lua.LState, fn string, left bool) int {
	us := textUnits(L, 1)
	w := textWidth(L, fn, 2)
	var ell []unit
	if L.Get(3) != lua.LNil {
		ell = textUnits(L, 3)
	}
	keep := prefix
	if left {
		keep = suffix
	}
	var out string
	switch ew := width(ell); {
	case width(us) <= w:
		out = join(us)
	case ew > w:
		out = join(keep(ell, w))
	case left:
		out = join(ell) + join(keep(us, w-ew))
	default:
		out = join(keep(us, w-ew)) + join(ell)
	}
	L.Push(lua.LString(out))
	return 1
}

// textWrap breaks its text into lines of at most width cells. A line ends
// at "\n" or "\r\n". Spaces separate words, and a word wider than a line is
// cut by cells. The spaces where a line breaks are left out, and those a
// line has no room for.
func (r *run) textWrap(L *lua.LState) int {
	s := L.CheckString(1)
	w := textWidth(L, "wrap", 2)
	lines := L.CreateTable(0, 0)
	paragraphs := strings.Split(s, "\n")
	for i, p := range paragraphs {
		if i < len(paragraphs)-1 {
			p = strings.TrimSuffix(p, "\r")
		}
		us, err := units(p)
		if err != nil {
			L.RaiseError("rex.text: %v", err)
		}
		for _, line := range wrapUnits(us, w) {
			lines.Append(lua.LString(line))
		}
	}
	L.Push(lines)
	return 1
}

// wrapUnits is us in lines of at most w cells, of which there is always
// one. A word is the characters between spaces, and the spaces a line has
// no room for are left out, as are those where it breaks. A word that does
// not fit after the spaces a line starts with fills what room they leave,
// and one that does not fit a line is cut by cells, a unit at least to a
// piece.
func wrapUnits(us []unit, w int) []string {
	var out []string
	var line strings.Builder
	lw := 0          // cells in line
	started := false // line has a word
	trailing := 0    // the spaces at the end of line
	dropped := false // line has no room for a space
	emit := func(trim bool) {
		s := line.String()
		if trim {
			s = s[:len(s)-trailing]
		}
		out = append(out, s)
		line.Reset()
		lw, started, trailing, dropped = 0, false, 0, false
	}
	for i := 0; i < len(us); {
		if us[i].text == " " {
			if lw < w {
				line.WriteByte(' ')
				lw++
				trailing++
			} else {
				dropped = true
			}
			i++
			continue
		}
		j := i
		for j < len(us) && us[j].text != " " {
			j++
		}
		word := us[i:j]
		i = j
		if started && lw+width(word) > w || dropped {
			emit(true)
		}
		for lw+width(word) > w {
			piece, pw := 0, 0
			for piece < len(word) && pw+word[piece].width <= w-lw {
				pw += word[piece].width
				piece++
			}
			if piece == 0 && lw == 0 {
				piece, pw = 1, word[0].width
			}
			if piece == len(word) {
				break
			}
			if piece == 0 {
				emit(true)
				continue
			}
			line.WriteString(join(word[:piece]))
			lw += pw
			trailing = 0
			word = word[piece:]
			emit(true)
		}
		line.WriteString(join(word))
		lw += width(word)
		started, trailing, dropped = true, 0, false
	}
	emit(false)
	return out
}
