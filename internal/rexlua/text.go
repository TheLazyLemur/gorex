package rexlua

import (
	"fmt"
	"math"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"gorex/internal/tui"
)

// rex.text measures and cuts text by the cells a terminal gives it, as
// tui.Units has them.

func init() {
	bodies["rex.text.pad"] = (*run).textPad
	bodies["rex.text.truncate"] = func(r *run, L *lua.LState) int { return r.textTruncate(L, "truncate", false) }
	bodies["rex.text.truncate_left"] = func(r *run, L *lua.LState) int { return r.textTruncate(L, "truncate_left", true) }
	bodies["rex.text.width"] = (*run).textWidth
	bodies["rex.text.wrap"] = (*run).textWrap
}

// textUnits is argument n, which a number may be, as its text, in units.
func textUnits(L *lua.LState, n int) []tui.Unit {
	us, err := tui.Units(L.CheckString(n))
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
	L.Push(lua.LNumber(tui.Width(textUnits(L, 1))))
	return 1
}

func (r *run) textPad(L *lua.LState) int {
	us := textUnits(L, 1)
	w := textWidth(L, "pad", 2)
	s := tui.Join(us)
	if n := w - tui.Width(us); n > 0 {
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
	var ell []tui.Unit
	if L.Get(3) != lua.LNil {
		ell = textUnits(L, 3)
	}
	keep := tui.Prefix
	if left {
		keep = tui.Suffix
	}
	var out string
	switch ew := tui.Width(ell); {
	case tui.Width(us) <= w:
		out = tui.Join(us)
	case ew > w:
		out = tui.Join(keep(ell, w))
	case left:
		out = tui.Join(ell) + tui.Join(keep(us, w-ew))
	default:
		out = tui.Join(keep(us, w-ew)) + tui.Join(ell)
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
		us, err := tui.Units(p)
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
func wrapUnits(us []tui.Unit, w int) []string {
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
		if us[i].Text == " " {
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
		for j < len(us) && us[j].Text != " " {
			j++
		}
		word := us[i:j]
		i = j
		if started && lw+tui.Width(word) > w || dropped {
			emit(true)
		}
		for lw+tui.Width(word) > w {
			piece, pw := 0, 0
			for piece < len(word) && pw+word[piece].Width <= w-lw {
				pw += word[piece].Width
				piece++
			}
			if piece == 0 && lw == 0 {
				piece, pw = 1, word[0].Width
			}
			if piece == len(word) {
				break
			}
			if piece == 0 {
				emit(true)
				continue
			}
			line.WriteString(tui.Join(word[:piece]))
			lw += pw
			trailing = 0
			word = word[piece:]
			emit(true)
		}
		line.WriteString(tui.Join(word))
		lw += tui.Width(word)
		started, trailing, dropped = true, 0, false
	}
	emit(false)
	return out
}
