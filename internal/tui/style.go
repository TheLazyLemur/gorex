// Package tui draws a block's terminal UI and reads what the person types
// into it, as Rex 1.1.0-preview.2's own blocks do: a screen of styled cells
// that goes out as the rows that changed, the keys and the mouse of a
// terminal, and the one-line prompt.
package tui

import (
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"strings"
)

// Color is a cell's colour: the zero one is the terminal's own.
type Color uint32

const (
	indexed Color = 1 << 24
	rgb     Color = 2 << 24
)

// Indexed is a colour of the terminal's palette, from 0 to 255.
func Indexed(n uint8) Color { return indexed | Color(n) }

// ColorNames are the names of the palette's first sixteen colours, in order,
// the last eight as bright_red.
var ColorNames = []string{"black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"}

// ParseColor reads a colour's name, default for the terminal's own, or
// #rgb or #rrggbb; ok is false for a name it does not know.
func ParseColor(s string) (c Color, ok bool, err error) {
	if hex, isHex := strings.CutPrefix(s, "#"); isHex {
		if len(hex) == 3 {
			hex = string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
		}
		n, err := strconv.ParseUint(hex, 16, 32)
		if err != nil || len(hex) != 6 {
			return 0, true, fmt.Errorf("style: %q is not a color of the form #rrggbb", s)
		}
		return rgb | Color(n), true, nil
	}
	if s == "default" {
		return 0, true, nil
	}
	name, bright := strings.CutPrefix(s, "bright_")
	n := slices.Index(ColorNames, name)
	if n < 0 {
		return 0, false, nil
	}
	if bright {
		n += 8
	}
	return Indexed(uint8(n)), true, nil
}

// sgr is the colour's SGR parameters, base 30 for text and 40 for what is
// behind it.
func (c Color) sgr(base int) string {
	switch n := int(c & 0xffffff); {
	case c&rgb != 0:
		return fmt.Sprintf(";%d;2;%d;%d;%d", base+8, n>>16, n>>8&0xff, n&0xff)
	case c&indexed == 0:
		return ""
	case n < 8:
		return ";" + strconv.Itoa(base+n)
	case n < 16:
		return ";" + strconv.Itoa(base+60+n-8)
	default:
		return fmt.Sprintf(";%d;5;%d", base+8, n)
	}
}

// Shade is a colour on a light background and on a dark one.
type Shade struct{ Light, Dark Color }

// Underlines are the names of an underline's shapes; a Style's Underline
// is one's index, and SGR 4's number.
var Underlines = []string{"none", "single", "double", "curly", "dotted", "dashed"}

// Style is how a cell looks. Its zero value is plain.
type Style struct {
	FG, BG                             Shade
	Bold, Dim, Italic, Reverse, Strike bool
	Underline                          uint8
	Link                               string
}

// Over is s laid over base: what s does not set, base does.
func (s Style) Over(base Style) Style {
	if s.FG == (Shade{}) {
		s.FG = base.FG
	}
	if s.BG == (Shade{}) {
		s.BG = base.BG
	}
	if s.Underline == 0 {
		s.Underline = base.Underline
	}
	if s.Link == "" {
		s.Link = base.Link
	}
	s.Bold, s.Dim, s.Italic = s.Bold || base.Bold, s.Dim || base.Dim, s.Italic || base.Italic
	s.Reverse, s.Strike = s.Reverse || base.Reverse, s.Strike || base.Strike
	return s
}

// sgr sets the style, apart from its link, from any other.
func (s Style) sgr(light bool) string {
	fg, bg := s.FG.Dark, s.BG.Dark
	if light {
		fg, bg = s.FG.Light, s.BG.Light
	}
	b := "\x1b[0"
	for _, a := range []struct {
		on   bool
		code string
	}{{s.Bold, ";1"}, {s.Dim, ";2"}, {s.Italic, ";3"}, {s.Underline == 1, ";4"}, {s.Reverse, ";7"}, {s.Strike, ";9"}} {
		if a.on {
			b += a.code
		}
	}
	b += fg.sgr(30) + bg.sgr(40) + "m"
	if s.Underline > 1 {
		b += "\x1b[4:" + strconv.Itoa(int(s.Underline)) + "m"
	}
	return b
}

// openLink begins the hyperlink to url, whose ID joins the cells of one
// link that a row's end parts; an empty url, or one that is too long, ends
// the link.
func openLink(url string) string {
	const none = "\x1b]8;;\x1b\\"
	if url == "" || len(url) > maxLink {
		return none
	}
	h := fnv.New64a()
	h.Write([]byte(url))
	const start = "\x1b]8;"
	var b strings.Builder
	b.WriteString(start + "id=" + strconv.FormatUint(h.Sum64(), 36) + ";")
	for i := range len(url) {
		if c := url[i]; c <= ' ' || c >= 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	if b.Len()-len(start) > maxLink {
		return none
	}
	return b.String() + "\x1b\\"
}

// maxLink is the most bytes of a link's ID and url, as they are sent.
const maxLink = 2004
