package terminal

import (
	"slices"

	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// placeholderRune is the character whose cells show an image placed by
// Unicode placeholder (Kitty's graphics protocol): its foreground color
// names the image, its underline color the placement, and the diacritics
// after it the row and column of the image's cells it shows, as Ghostty
// reads them.
const placeholderRune = 0x10EEEE

// placeholder is one cell of placeholderRune: its column, the image ID's
// low 24 bits and the placement's ID from its colors, and from its
// diacritics the row, the column and the image ID's high 8 bits, -1 for
// those it lacks.
type placeholder struct {
	x              int
	image, id      uint32
	row, col, high int
}

// readPlaceholder reads cell x, whose character is placeholderRune.
func readPlaceholder(rs *vt.RenderState, x int, buf []rune) placeholder {
	s := rs.CellStyle(x)
	p := placeholder{x: x, image: colorID(s.FG), id: colorID(s.UnderlineColor), row: -1, col: -1, high: -1}
	marks := rs.CellGraphemes(x, buf[:0])
	if len(marks) > 0 && marks[0] == placeholderRune {
		marks = marks[1:]
	}
	for i, dst := range []*int{&p.row, &p.col, &p.high} {
		if i < len(marks) {
			*dst = diacriticIndex(marks[i])
		}
	}
	if p.high > 255 {
		p.high = -1
	}
	return p
}

// colorID is the ID a color gives: its palette index, or its RGB as 24 bits.
func colorID(c vt.Color) uint32 {
	switch c.Kind {
	case 1:
		return uint32(c.Index)
	case 2:
		return uint32(c.RGB.R)<<16 | uint32(c.RGB.G)<<8 | uint32(c.RGB.B)
	}
	return 0
}

func diacriticIndex(r rune) int {
	if i, ok := slices.BinarySearch(diacritics, r); ok {
		return i
	}
	return -1
}

// placeholderRun is cells of a row that show consecutive cells of a row
// of an image.
type placeholderRun struct {
	x, width       int
	image, id      uint32
	row, col, high int
}

// placeholderRuns joins a row's placeholder cells into runs as Kitty
// does: a cell continues the run before it when it names the same image
// and placement and its row, column and high bits, those it has, follow.
func placeholderRuns(cells []placeholder) []placeholderRun {
	var runs []placeholderRun
	for _, c := range cells {
		if n := len(runs); n > 0 {
			r := &runs[n-1]
			if c.x == r.x+r.width && c.image == r.image && c.id == r.id && (c.row < 0 || c.row == r.row) &&
				(c.col < 0 || c.col == r.col+r.width) && (c.high < 0 || c.high == r.high) {
				r.width++
				continue
			}
		}
		runs = append(runs, placeholderRun{x: c.x, width: 1, image: c.image, id: c.id, row: max(c.row, 0), col: max(c.col, 0), high: c.high})
	}
	return runs
}

// drawPlaceholders draws the images of a layer that the rows' placeholder
// cells show: each image fitted into the cells its placement was given,
// keeping its shape, centred, and of it what falls in each run's cells.
func (v *view) drawPlaceholders(p *ui.Painter, grid ui.Rect, cw, ch float32, layer func(z int32) bool) {
	m := &v.t.images
	for y := range v.lines {
		for _, run := range v.lines[y].holes {
			id := run.image | uint32(max(run.high, 0))<<24
			i := slices.IndexFunc(m.shown, func(pl vt.Placement) bool {
				return pl.Virtual && pl.Image == id && (run.id == 0 || pl.Placement == run.id)
			})
			if i < 0 || !layer(m.shown[i].Z) {
				continue
			}
			pl := m.shown[i]
			b := m.bitmaps[keyOf(pl)]
			if b == nil || pl.Width == 0 || pl.Height == 0 {
				continue
			}
			cols, rows := pl.Columns, pl.Rows
			if cols == 0 {
				cols = (pl.Width + v.cellW - 1) / v.cellW
			}
			if rows == 0 {
				rows = (pl.Height + v.cellH - 1) / v.cellH
			}
			bw, bh := float32(cols)*cw, float32(rows)*ch
			scale := min(bw/float32(pl.Width), bh/float32(pl.Height))
			fw, fh := float32(pl.Width)*scale, float32(pl.Height)*scale
			cells := ui.Rect{X: grid.X + float32(run.x)*cw, Y: grid.Y + float32(y)*ch, W: float32(run.width) * cw, H: ch}
			p.Clip(cells, 0, func() {
				p.Image(b, ui.Rect{X: cells.X - float32(run.col)*cw + (bw-fw)/2, Y: cells.Y - float32(run.row)*ch + (bh-fh)/2, W: fw, H: fh}, ui.FillBox)
			})
		}
	}
}

// diacritics are the combining characters that give a placeholder's row,
// column and high bits, their index being the value, from Kitty's
// rowcolumn-diacritics.txt as Ghostty has them.
var diacritics = []rune{
	0x0305, 0x030D, 0x030E, 0x0310, 0x0312, 0x033D, 0x033E, 0x033F, 0x0346, 0x034A,
	0x034B, 0x034C, 0x0350, 0x0351, 0x0352, 0x0357, 0x035B, 0x0363, 0x0364, 0x0365,
	0x0366, 0x0367, 0x0368, 0x0369, 0x036A, 0x036B, 0x036C, 0x036D, 0x036E, 0x036F,
	0x0483, 0x0484, 0x0485, 0x0486, 0x0487, 0x0592, 0x0593, 0x0594, 0x0595, 0x0597,
	0x0598, 0x0599, 0x059C, 0x059D, 0x059E, 0x059F, 0x05A0, 0x05A1, 0x05A8, 0x05A9,
	0x05AB, 0x05AC, 0x05AF, 0x05C4, 0x0610, 0x0611, 0x0612, 0x0613, 0x0614, 0x0615,
	0x0616, 0x0617, 0x0657, 0x0658, 0x0659, 0x065A, 0x065B, 0x065D, 0x065E, 0x06D6,
	0x06D7, 0x06D8, 0x06D9, 0x06DA, 0x06DB, 0x06DC, 0x06DF, 0x06E0, 0x06E1, 0x06E2,
	0x06E4, 0x06E7, 0x06E8, 0x06EB, 0x06EC, 0x0730, 0x0732, 0x0733, 0x0735, 0x0736,
	0x073A, 0x073D, 0x073F, 0x0740, 0x0741, 0x0743, 0x0745, 0x0747, 0x0749, 0x074A,
	0x07EB, 0x07EC, 0x07ED, 0x07EE, 0x07EF, 0x07F0, 0x07F1, 0x07F3, 0x0816, 0x0817,
	0x0818, 0x0819, 0x081B, 0x081C, 0x081D, 0x081E, 0x081F, 0x0820, 0x0821, 0x0822,
	0x0823, 0x0825, 0x0826, 0x0827, 0x0829, 0x082A, 0x082B, 0x082C, 0x082D, 0x0951,
	0x0953, 0x0954, 0x0F82, 0x0F83, 0x0F86, 0x0F87, 0x135D, 0x135E, 0x135F, 0x17DD,
	0x193A, 0x1A17, 0x1A75, 0x1A76, 0x1A77, 0x1A78, 0x1A79, 0x1A7A, 0x1A7B, 0x1A7C,
	0x1B6B, 0x1B6D, 0x1B6E, 0x1B6F, 0x1B70, 0x1B71, 0x1B72, 0x1B73, 0x1CD0, 0x1CD1,
	0x1CD2, 0x1CDA, 0x1CDB, 0x1CE0, 0x1DC0, 0x1DC1, 0x1DC3, 0x1DC4, 0x1DC5, 0x1DC6,
	0x1DC7, 0x1DC8, 0x1DC9, 0x1DCB, 0x1DCC, 0x1DD1, 0x1DD2, 0x1DD3, 0x1DD4, 0x1DD5,
	0x1DD6, 0x1DD7, 0x1DD8, 0x1DD9, 0x1DDA, 0x1DDB, 0x1DDC, 0x1DDD, 0x1DDE, 0x1DDF,
	0x1DE0, 0x1DE1, 0x1DE2, 0x1DE3, 0x1DE4, 0x1DE5, 0x1DE6, 0x1DFE, 0x20D0, 0x20D1,
	0x20D4, 0x20D5, 0x20D6, 0x20D7, 0x20DB, 0x20DC, 0x20E1, 0x20E7, 0x20E9, 0x20F0,
	0x2CEF, 0x2CF0, 0x2CF1, 0x2DE0, 0x2DE1, 0x2DE2, 0x2DE3, 0x2DE4, 0x2DE5, 0x2DE6,
	0x2DE7, 0x2DE8, 0x2DE9, 0x2DEA, 0x2DEB, 0x2DEC, 0x2DED, 0x2DEE, 0x2DEF, 0x2DF0,
	0x2DF1, 0x2DF2, 0x2DF3, 0x2DF4, 0x2DF5, 0x2DF6, 0x2DF7, 0x2DF8, 0x2DF9, 0x2DFA,
	0x2DFB, 0x2DFC, 0x2DFD, 0x2DFE, 0x2DFF, 0xA66F, 0xA67C, 0xA67D, 0xA6F0, 0xA6F1,
	0xA8E0, 0xA8E1, 0xA8E2, 0xA8E3, 0xA8E4, 0xA8E5, 0xA8E6, 0xA8E7, 0xA8E8, 0xA8E9,
	0xA8EA, 0xA8EB, 0xA8EC, 0xA8ED, 0xA8EE, 0xA8EF, 0xA8F0, 0xA8F1, 0xAAB0, 0xAAB2,
	0xAAB3, 0xAAB7, 0xAAB8, 0xAABE, 0xAABF, 0xAAC1, 0xFE20, 0xFE21, 0xFE22, 0xFE23,
	0xFE24, 0xFE25, 0xFE26, 0x10A0F, 0x10A38, 0x1D185, 0x1D186, 0x1D187, 0x1D188, 0x1D189,
	0x1D1AA, 0x1D1AB, 0x1D1AC, 0x1D1AD, 0x1D242, 0x1D243, 0x1D244,
}
