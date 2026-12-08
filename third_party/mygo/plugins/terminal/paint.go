package terminal

import (
	"math"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// Padding around the grid, in DIPs.
const padX, padY = 6, 4

// rowCache is what a row of the screen draws, made when it changes:
// backgrounds, runs of glyphs, lines and drawn characters, in cells.
type rowCache struct {
	ok    bool
	bgs   []bgSpan
	runs  []glyphRun
	decos []deco
	boxes []boxCell
	selA  int
	selB  int
	sel   bool
	wide  []int16 // the columns of wide characters
	// fgs and bgcs are each column's text and background colors, for a
	// selection of the cells' colors.
	fgs, bgcs []ui.Color
	// holes are the runs of cells that show an image by placeholder.
	holes []placeholderRun
}

type bgSpan struct {
	x0, x1 int
	c      ui.Color
}

// glyphRun is the glyphs of a run of cells of one style, placed in their
// cells, with X from the left of the grid in DIPs.
type glyphRun struct {
	glyphs []ui.Glyph
	cols   []int16 // the column of each glyph
	c      ui.Color
}

type deco struct {
	x0, x1 int
	kind   int // an underline style, decoStrike or decoOverline
	c      ui.Color
}

const (
	decoStrike   = 10
	decoOverline = 11
)

// boxCell is a character drawn rather than taken from the font: box
// drawing, blocks and Powerline's separators.
type boxCell struct {
	x int
	r rune
	c ui.Color
}

// layout sizes the grid for a box of the element at a scale.
func (v *view) layout(r ui.Rect, scale float32) {
	t := v.t
	t.mu.Lock()
	fk, bottom := t.opts.Font.key(scale), t.opts.AnchorBottom
	t.mu.Unlock()
	if fk != v.font {
		v.font, v.scale = fk, scale
		for i := range v.fonts {
			v.fonts[i] = fk.variant(i)
		}
		m := v.fonts[0].Metrics()
		adv := float32(0)
		for _, g := range ui.Shape(asciiPrintable, v.fonts[0]) {
			adv = max(adv, g.Advance)
		}
		v.natW = max(int(math.Ceil(float64(adv*scale-0.05))), 1)
		v.cellW = fk.cellWidth(v.natW)
		v.cellH = max(int(math.Ceil(float64((m.Ascent+m.Descent+m.LineGap)*fk.lineHeight*scale-0.05))), 1)
		v.baseline = int(math.Round(float64((float32(v.cellH)-(m.Ascent+m.Descent)*scale)/2 + m.Ascent*scale)))
		v.shaped.clear()
		v.lines = v.lines[:0]
	}
	v.ox, v.oy = int(math.Round(padX*float64(scale))), int(math.Round(padY*float64(scale)))
	w, h := int(math.Round(float64(r.W*scale)))-2*v.ox, int(math.Round(float64(r.H*scale)))-2*v.oy
	v.cols, v.rows = max(w/v.cellW, 1), max(h/v.cellH, 1)
	if bottom {
		// The rows the view has no room for go above the grid.
		v.oy += max(h-v.rows*v.cellH, 0)
	}
}

const asciiPrintable = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"

// paint updates the rows that changed and draws the terminal.
func (v *view) paint(p *ui.Painter, r ui.Rect) {
	t := v.t
	v.layout(r, p.Scale())
	bg := v.themed(v.theme.Background)
	t.mu.Lock()
	if t.term == nil {
		t.mu.Unlock()
		if !t.opts.Transparent {
			p.Fill(r, bg, 0)
		}
		return
	}
	t.resize(gridSize{v.cols, v.rows, v.cellW, v.cellH})
	if v.ticking && v.gesture != nil {
		v.autoscroll()
	}
	t.rmu.Lock()
	defer t.rmu.Unlock()
	// A synchronized update shows when it ends, or after a second.
	if t.held && time.Since(t.heldSince) > time.Second {
		t.term.SetMode(vt.ModeSyncOutput, false)
		t.held = false
	}
	held := t.held
	if !held {
		t.rs.BeginUpdate(t.term)
	}
	v.scrollbar = t.term.Scrollbar()
	v.marks = t.marks
	t.images.update(t.term)
	tc := textColors{t.opts.Contrast, t.opts.ThemePalette, t.opts.DisplayP3}
	t.mu.Unlock()
	rs := t.rs
	if !held {
		rs.EndUpdate()
	}
	colors := rs.Colors()
	full := rs.Dirty() == vt.Full || colors != v.colors || tc != v.textColors
	v.colors, v.cursor, v.textColors = colors, rs.Cursor(), tc
	cols, rows := rs.Size()
	if len(v.lines) != rows {
		v.lines = append(v.lines[:0], make([]rowCache, rows)...)
		full = true
	}
	rs.Rows()
	for y := 0; y < rows && rs.NextRow(); y++ {
		line := &v.lines[y]
		if full || !line.ok || rs.RowDirty() {
			v.buildRow(line, rs, cols)
		}
	}
	rs.Clean()
	v.noteEdge()
	// A screen Conn's end sized larger than the view stays in the view.
	p.Clip(r, 0, func() { v.draw(p, r) })
}

// noteEdge keeps the background a program painted the top and bottom
// rows with (Terminal.EdgeBackground), and asks for another frame when it
// changed, for what is drawn around the view to follow.
func (v *view) noteEdge() {
	var edge *ui.Color
	if n := len(v.lines); n > 0 && len(v.lines[0].bgcs) > 0 {
		c := v.lines[0].bgcs[0]
		same := c != v.color(v.colors.Background)
		for _, row := range [][]ui.Color{v.lines[0].bgcs, v.lines[n-1].bgcs} {
			for _, b := range row {
				same = same && b == c
			}
		}
		if same {
			edge = &c
		}
	}
	old := v.t.edge.Swap(edge)
	if (old == nil) != (edge == nil) || old != nil && *old != *edge {
		v.services.Invalidate()
	}
}

// resolved is a cell's style with its colors resolved.
type resolved struct {
	fg, bg, ul       ui.Color
	hasBg, hasUl     bool
	variant          int // 1 bold, 2 italic
	invisible        bool
	underline        int
	strike, overline bool
}

func (v *view) resolve(s vt.Style) resolved {
	pal := &v.colors.Palette
	rgbOf := func(c vt.Color, def vt.RGB) (vt.RGB, bool) {
		switch c.Kind {
		case 1:
			return pal[c.Index], true
		case 2:
			return c.RGB, true
		}
		return def, false
	}
	col := func(c vt.Color, def vt.RGB) (ui.Color, bool) {
		rgb, ok := rgbOf(c, def)
		return v.color(rgb), ok
	}
	var r resolved
	fg, _ := rgbOf(s.FG, v.colors.Foreground)
	if v.textColors.themePalette && (s.FG.Kind == 2 || s.FG.Kind == 1 && s.FG.Index >= 16) {
		fg = nearest(fg, pal[:16])
	}
	r.fg = v.color(fg)
	r.bg, r.hasBg = col(s.BG, v.colors.Background)
	r.ul, r.hasUl = col(s.UnderlineColor, v.colors.Foreground)
	if s.Inverse {
		r.fg, r.bg, r.hasBg = r.bg, r.fg, true
	}
	if s.Faint {
		r.fg = r.fg.Alpha(0.5)
	}
	if s.Bold {
		r.variant |= 1
	}
	if s.Italic {
		r.variant |= 2
	}
	r.invisible, r.underline, r.strike, r.overline = s.Invisible, s.Underline, s.Strikethrough, s.Overline
	return r
}

// buildRow makes the cache of the render state's current row.
func (v *view) buildRow(line *rowCache, rs *vt.RenderState, cols int) {
	*line = rowCache{ok: true, bgs: line.bgs[:0], runs: line.runs[:0], decos: line.decos[:0], boxes: line.boxes[:0], wide: line.wide[:0],
		fgs: line.fgs[:0], bgcs: line.bgcs[:0]}
	cells := rs.RowCells()
	line.selA, line.selB, line.sel = rs.RowSelection()
	def := resolved{fg: v.color(v.colors.Foreground), bg: v.color(v.colors.Background)}
	for range cols {
		line.fgs, line.bgcs = append(line.fgs, def.fg), append(line.bgcs, def.bg)
	}
	// The buffers a row is built in are the view's, kept between rows: a
	// screen that scrolls builds every row on every frame.
	sc := &v.scratch
	styles := sc.styles[:0]
	styleOf := func(c vt.Cell, x int) resolved {
		if c.Style == 0 {
			return def
		}
		for _, s := range styles {
			if s.id == c.Style {
				return s.r
			}
		}
		r := v.resolve(rs.CellStyle(x))
		styles = append(styles, rowStyle{c.Style, r})
		return r
	}
	var run struct {
		text    []rune
		cols    []int16 // the column of each rune
		widths  []int8
		fg      ui.Color
		variant int
	}
	run.text, run.cols, run.widths = sc.text[:0], sc.cols[:0], sc.widths[:0]
	flush := func() {
		v.shapeRun(line, run.text, run.cols, run.widths, run.fg, run.variant)
		run.text, run.cols, run.widths = run.text[:0], run.cols[:0], run.widths[:0]
	}
	buf := sc.buf[:0]
	var holes []placeholder
	for x := 0; x < len(cells) && x < cols; x++ {
		c := cells[x]
		if c.Wide == vt.SpacerTail || c.Wide == vt.SpacerHead {
			continue
		}
		w := 1
		if c.Wide == vt.WideChar {
			w = 2
			line.wide = append(line.wide, int16(x))
		}
		st := styleOf(c, x)
		if c.HasBackground {
			bg := c.Background
			if c.Palette {
				bg = v.colors.Palette[c.Background.R]
			}
			st.bg, st.hasBg = v.color(bg), true
		}
		if c := v.textColors.contrast; c > 1 {
			st.fg = contrasted(st.fg, st.bg, c)
		}
		for i := x; i < x+w && i < cols; i++ {
			line.fgs[i], line.bgcs[i] = st.fg, st.bg
		}
		if st.hasBg && st.bg != def.bg {
			if n := len(line.bgs); n > 0 && line.bgs[n-1].x1 == x && line.bgs[n-1].c == st.bg {
				line.bgs[n-1].x1 = x + w
			} else {
				line.bgs = append(line.bgs, bgSpan{x, x + w, st.bg})
			}
		}
		if st.underline != 0 {
			v.addDeco(line, x, x+w, st.underline, st.ulColor())
		}
		if st.strike {
			v.addDeco(line, x, x+w, decoStrike, st.fg)
		}
		if st.overline {
			v.addDeco(line, x, x+w, decoOverline, st.fg)
		}
		cp := c.Codepoint
		if cp == placeholderRune {
			holes = append(holes, readPlaceholder(rs, x, buf))
			cp = ' '
		}
		if cp == 0 || st.invisible {
			cp = ' '
		}
		if drawn(cp) {
			line.boxes = append(line.boxes, boxCell{x, cp, st.fg})
			cp = ' '
		}
		if len(run.text) > 0 && (st.variant != run.variant || st.fg != run.fg) {
			if cp == ' ' {
				// A space draws nothing: it can join any run.
				st.variant, st.fg = run.variant, run.fg
			} else {
				flush()
			}
		}
		if len(run.text) == 0 {
			run.fg, run.variant = st.fg, st.variant
		}
		buf = buf[:0]
		if c.Grapheme && cp != ' ' {
			buf = rs.CellGraphemes(x, buf)
		}
		if len(buf) == 0 {
			buf = append(buf, cp)
		}
		for i, r := range buf {
			run.text = append(run.text, r)
			run.cols = append(run.cols, int16(x))
			ww := int8(0) // the runes after the first share its cell
			if i == 0 {
				ww = int8(w)
			}
			run.widths = append(run.widths, ww)
		}
	}
	flush()
	sc.styles, sc.text, sc.cols, sc.widths, sc.buf = styles, run.text, run.cols, run.widths, buf
	line.holes = placeholderRuns(holes)
}

// rowStyle is a style of a row's cells, resolved once a row.
type rowStyle struct {
	id uint16
	r  resolved
}

// rowScratch are the buffers buildRow builds a row in.
type rowScratch struct {
	styles []rowStyle
	text   []rune
	cols   []int16
	widths []int8
	buf    []rune
	key    []byte // a run's text, as the shape cache's key
}

func (r resolved) ulColor() ui.Color {
	if r.hasUl {
		return r.ul
	}
	return r.fg
}

func (v *view) addDeco(line *rowCache, x0, x1, kind int, c ui.Color) {
	if n := len(line.decos); n > 0 {
		d := &line.decos[n-1]
		if d.x1 == x0 && d.kind == kind && d.c == c {
			d.x1 = x1
			return
		}
	}
	line.decos = append(line.decos, deco{x0, x1, kind, c})
}

// shapeRun shapes a run of cells and places its glyphs in their cells.
func (v *view) shapeRun(line *rowCache, text []rune, cols []int16, widths []int8, fg ui.Color, variant int) {
	// Trailing spaces draw nothing.
	for len(text) > 0 && text[len(text)-1] == ' ' {
		text, cols, widths = text[:len(text)-1], cols[:len(cols)-1], widths[:len(widths)-1]
	}
	if len(text) == 0 {
		return
	}
	shaped := v.shapeRunes(text, variant, 1)
	cw := float32(v.cellW) / v.scale
	// The run takes the glyphs' and columns' buffers of the run the row
	// had there before, which buildRow kept.
	n := len(line.runs)
	if n < cap(line.runs) {
		line.runs = line.runs[:n+1]
	} else {
		line.runs = append(line.runs, glyphRun{})
	}
	out := &line.runs[n]
	out.glyphs, out.cols, out.c = out.glyphs[:0], out.cols[:0], fg
	// The glyphs of a cell, or of the cells a ligature spans, keep their
	// places relative to each other and are centered in the cells, as the
	// glyphs of fallback fonts, wider or narrower than a cell, are. Those
	// too wide, as emoji are, shrink to fit, as in Ghostty.
	for i := 0; i < len(shaped); {
		first := max(0, min(shaped[i].Cluster, len(cols)-1))
		col := cols[first]
		last := first // the last rune of the group
		x0, x1 := shaped[i].X, shaped[i].X+shaped[i].Advance
		j := i
		for {
			g := shaped[j]
			last = max(last, min(g.Cluster+max(g.Runes, 1), len(cols))-1)
			x0, x1 = min(x0, g.X), max(x1, g.X+g.Advance)
			if j+1 >= len(shaped) || cols[max(0, min(shaped[j+1].Cluster, len(cols)-1))] != col {
				break
			}
			j++
		}
		span := 0
		for k := first; k <= last; k++ {
			span += int(widths[k])
		}
		room := float32(max(span, 1)) * cw
		group := shaped[i : j+1]
		// Glyphs shrink only when wider than their cells without
		// spacing too.
		fit := max(room, float32(max(span, 1)*v.natW)/v.scale)
		if f := fit / (x1 - x0); f < 0.95 && x1 > x0 {
			// Too wide: the same text, smaller.
			small := v.shapeRunes(text[first:last+1], variant, max(f, 0.5))
			if len(small) > 0 {
				group = small
				x0, x1 = small[0].X, small[0].X+small[0].Advance
				for _, g := range small {
					x0, x1 = min(x0, g.X), max(x1, g.X+g.Advance)
				}
			}
		}
		off := (room - (x1 - x0)) / 2
		if math.Abs(float64(off)) < 0.5/float64(v.scale) {
			off = 0
		}
		cellX := float32(col) * cw
		for _, gl := range group {
			gl.X = cellX + off + (gl.X - x0)
			out.glyphs = append(out.glyphs, gl)
			out.cols = append(out.cols, col)
		}
		i = j + 1
	}
}

// shapeRunes is shape for a run's runes, making their string only when
// the cache lacks it.
func (v *view) shapeRunes(text []rune, variant int, scale float32) []ui.Glyph {
	key := v.scratch.key[:0]
	for _, r := range text {
		key = utf8.AppendRune(key, r)
	}
	v.scratch.key = key
	// The lookup of a key made from bytes in place copies none of them.
	if e := v.shaped.m[shapeKey{string(key), variant, scale}]; e != nil {
		v.shaped.unlink(e)
		v.shaped.front(e)
		return e.g
	}
	return v.shape(string(key), variant, scale)
}

// shape shapes text in a variant of the font, at a fraction of its size,
// from the cache.
func (v *view) shape(text string, variant int, scale float32) []ui.Glyph {
	k := shapeKey{text, variant, scale}
	if g, ok := v.shaped.get(k); ok {
		return g
	}
	f := v.fonts[variant&3]
	f.Size *= scale
	g := ui.Shape(text, f)
	v.shaped.put(k, g)
	return g
}

// draw draws the rows and the cursor.
func (v *view) draw(p *ui.Painter, r ui.Rect) {
	s := v.scale
	cw, ch := float32(v.cellW)/s, float32(v.cellH)/s
	// The grid starts at a whole pixel of the display.
	ox := (float32(math.Round(float64(r.X*s))) + float32(v.ox)) / s
	oy := (float32(math.Round(float64(r.Y*s))) + float32(v.oy)) / s
	base := float32(v.baseline) / s
	if !v.t.opts.Transparent {
		p.Fill(r, v.color(v.colors.Background), 0)
	}
	// The images draw in the grid, in three layers about the cells'
	// backgrounds and the text, as their z says.
	grid := ui.Rect{X: ox, Y: oy, W: float32(v.cols) * cw, H: float32(v.rows) * ch}
	images := &v.t.images
	images.draw(p, grid, cw, ch, s, belowBackground)
	v.drawPlaceholders(p, grid, cw, ch, belowBackground)
	selection := v.themed(v.theme.Selection)
	if selection.A == 0 {
		selection = v.color(v.colors.Foreground).Alpha(0.3)
	}
	for y := range v.lines {
		line := &v.lines[y]
		ry := oy + float32(y)*ch
		for _, b := range line.bgs {
			p.Fill(ui.Rect{X: ox + float32(b.x0)*cw, Y: ry, W: float32(b.x1-b.x0) * cw, H: ch}, b.c, 0)
		}
		if line.sel {
			v.drawSelection(p, line, ox, ry, cw, ch, selection)
		}
	}
	images.draw(p, grid, cw, ch, s, belowText)
	v.drawPlaceholders(p, grid, cw, ch, belowText)
	cur, curColor, curText, block := v.cursorRect(ox, oy, cw, ch)
	if block {
		p.Fill(cur, curColor, 0)
	}
	for y := range v.lines {
		line := &v.lines[y]
		ry := oy + float32(y)*ch
		text := func(over ui.Color) { v.drawText(p, line, ox, ry, cw, ch, base, over) }
		var colors []bgSpan
		if line.sel {
			colors = v.selectedText(line)
		}
		if len(colors) == 0 {
			text(ui.Color{})
		} else {
			// The selected text takes the selection's colors in its
			// cells, as far as its glyphs reach.
			a, b := ox+float32(line.selA)*cw, ox+float32(line.selB+1)*cw
			p.Clip(ui.Rect{X: r.X, Y: r.Y, W: a - r.X, H: r.H}, 0, func() { text(ui.Color{}) })
			for _, s := range colors {
				x0, x1 := ox+float32(s.x0)*cw, ox+float32(s.x1)*cw
				p.Clip(ui.Rect{X: x0, Y: r.Y, W: x1 - x0, H: r.H}, 0, func() { text(s.c) })
			}
			p.Clip(ui.Rect{X: b, Y: r.Y, W: r.X + r.W - b, H: r.H}, 0, func() { text(ui.Color{}) })
		}
		if line.sel && !v.shineAt.IsZero() {
			v.drawShine(p, line, ox, ry, cw, ch)
		}
	}
	images.draw(p, grid, cw, ch, s, aboveText)
	v.drawPlaceholders(p, grid, cw, ch, aboveText)
	if cur.W > 0 && !block {
		if v.focused || v.cursor.Style != vt.CursorBlock {
			p.Fill(cur, curColor, 0)
		} else {
			p.Stroke(cur, curColor, 0, 1/s)
		}
	}
	if block && v.cursor.Y < len(v.lines) {
		// The text under a block cursor, in the cursor's text color.
		line := &v.lines[v.cursor.Y]
		ry := oy + float32(v.cursor.Y)*ch
		p.Clip(cur, 0, func() {
			for _, run := range line.runs {
				for i, col := range run.cols {
					if int(col) == v.cursor.X {
						p.Glyphs(run.glyphs[i:i+1], ox, ry+base, curText)
					}
				}
			}
			for _, b := range line.boxes {
				if b.x == v.cursor.X {
					drawBox(p, b.r, ui.Rect{X: ox + float32(b.x)*cw, Y: ry, W: cw, H: ch}, curText)
				}
			}
		})
	}
	v.drawMarks(p, v.marks, int(v.scrollbar.Offset), ox, oy, cw, ch)
	if v.preedit != "" && v.focused {
		v.drawPreedit(p, ox, oy, cw, ch, base)
	}
	v.drawScrollbar(p, r)
}

// drawText draws the glyphs, drawn characters and lines of a row, in their
// colors or, when over is not zero, in over.
func (v *view) drawText(p *ui.Painter, line *rowCache, ox, ry, cw, ch, base float32, over ui.Color) {
	pick := func(c ui.Color) ui.Color {
		if over.A > 0 {
			return over
		}
		return c
	}
	for _, run := range line.runs {
		p.Glyphs(run.glyphs, ox, ry+base, pick(run.c))
	}
	for _, b := range line.boxes {
		drawBox(p, b.r, ui.Rect{X: ox + float32(b.x)*cw, Y: ry, W: cw, H: ch}, pick(b.c))
	}
	for _, d := range line.decos {
		d.c = pick(d.c)
		v.drawDeco(p, d, ox, ry, cw, ch, base)
	}
}

// cursorRect returns the cursor's rectangle and colors, and whether it is
// a filled block, whose text shows in the cursor's text color. A cursor
// that does not show has an empty rectangle.
func (v *view) cursorRect(ox, oy, cw, ch float32) (r ui.Rect, c, text ui.Color, block bool) {
	cu := v.cursor
	if !cu.InView || !cu.Visible || v.preedit != "" {
		return
	}
	if v.focused && cu.Blinking && v.blink > 0 && time.Since(v.blinkStart)%(2*v.blink) >= v.blink {
		return
	}
	c = v.color(v.colors.Foreground)
	if v.colors.HasCursor {
		c = v.color(v.colors.Cursor)
	} else if v.theme.Cursor.A > 0 {
		c = v.themed(v.theme.Cursor)
	}
	text = v.color(v.colors.Background)
	if v.theme.CursorText.A > 0 {
		text = v.themed(v.theme.CursorText)
	}
	x := cu.X
	if cu.WideTail && x > 0 {
		x--
	}
	w := cw
	if v.wideAt(cu.Y, x) {
		w *= 2
	}
	r = ui.Rect{X: ox + float32(x)*cw, Y: oy + float32(cu.Y)*ch, W: w, H: ch}
	px := 1 / v.scale
	style := cu.Style
	if v.forced != nil {
		style = *v.forced
	}
	if !v.focused && style == vt.CursorBlock {
		style = vt.CursorBlockHollow
	}
	switch style {
	case vt.CursorBar:
		r.W = max(float32(math.Round(float64(1.5*v.scale))), 1) * px
	case vt.CursorUnderline:
		h := max(float32(math.Round(float64(1.5*v.scale))), 1) * px
		r.Y, r.H = r.Y+r.H-h, h
	case vt.CursorBlockHollow:
		return r, c, text, false // stroked
	default:
		block = true
	}
	return r, c, text, block
}

// wideAt reports whether the cell at column x of row y holds a wide
// character.
func (v *view) wideAt(y, x int) bool {
	return y < len(v.lines) && slices.Contains(v.lines[y].wide, int16(x))
}

// drawDeco draws an underline, a strikethrough or an overline.
func (v *view) drawDeco(p *ui.Painter, d deco, ox, ry, cw, ch, base float32) {
	px := 1 / v.scale
	thick := max(float32(math.Round(float64(v.font.size*v.scale/14))), 1) * px
	x0, x1 := ox+float32(d.x0)*cw, ox+float32(d.x1)*cw
	ul := ry + base + max(float32(math.Round(float64(v.font.size*v.scale/10))), 1)*px
	switch d.kind {
	case decoStrike:
		p.Fill(ui.Rect{X: x0, Y: ry + base - v.font.size*0.3, W: x1 - x0, H: thick}, d.c, 0)
	case decoOverline:
		p.Fill(ui.Rect{X: x0, Y: ry, W: x1 - x0, H: thick}, d.c, 0)
	case vt.UnderlineDouble:
		p.Fill(ui.Rect{X: x0, Y: ul - thick, W: x1 - x0, H: thick}, d.c, 0)
		p.Fill(ui.Rect{X: x0, Y: ul + thick, W: x1 - x0, H: thick}, d.c, 0)
	case vt.UnderlineCurly:
		var path ui.Path
		amp := 1.5 * thick
		period := cw
		n := int((x1 - x0) / period * 8)
		path.MoveTo(x0, ul)
		for i := 1; i <= n; i++ {
			x := x0 + (x1-x0)*float32(i)/float32(n)
			path.LineTo(x, ul+amp*float32(math.Sin(float64((x-x0)/period*2*math.Pi))))
		}
		p.StrokePath(&path, thick, d.c)
	case vt.UnderlineDotted, vt.UnderlineDashed:
		step, dash := 2*thick, thick
		if d.kind == vt.UnderlineDashed {
			step, dash = cw/2, cw/4
		}
		for x := x0; x < x1; x += step {
			p.Fill(ui.Rect{X: x, Y: ul, W: min(dash, x1-x), H: thick}, d.c, 0)
		}
	default:
		p.Fill(ui.Rect{X: x0, Y: ul, W: x1 - x0, H: thick}, d.c, 0)
	}
}

// drawPreedit draws an input method's composition over the cursor.
func (v *view) drawPreedit(p *ui.Painter, ox, oy, cw, ch, base float32) {
	g := ui.Shape(v.preedit, v.fonts[0])
	w := float32(0)
	for _, gl := range g {
		w = max(w, gl.X+gl.Advance)
	}
	x, y := ox+float32(v.cursor.X)*cw, oy+float32(v.cursor.Y)*ch
	p.Fill(ui.Rect{X: x, Y: y, W: w, H: ch}, v.color(v.colors.Background), 0)
	fg := v.color(v.colors.Foreground)
	p.Glyphs(g, x, y+base, fg)
	p.Fill(ui.Rect{X: x, Y: y + ch - 1/v.scale, W: w, H: 1 / v.scale}, fg, 0)
}

// drawScrollbar shows where the viewport is while it shows the scrollback.
func (v *view) drawScrollbar(p *ui.Painter, r ui.Rect) {
	sb := v.scrollbar
	if sb.Total <= sb.Len || sb.Offset+sb.Len >= sb.Total {
		return
	}
	h := max(r.H*float32(sb.Len)/float32(sb.Total), 24)
	y := r.Y + (r.H-h)*float32(sb.Offset)/float32(sb.Total-sb.Len)
	c := v.color(v.colors.Foreground).Alpha(0.35)
	p.Fill(ui.Rect{X: r.X + r.W - 7, Y: y + 2, W: 4, H: h - 4}, c, 2)
}

// lru caches shaped text.
type lru struct {
	cap  int
	m    map[shapeKey]*lruEntry
	head lruEntry // a ring of the entries, most recent first
}

type shapeKey struct {
	text    string
	variant int
	scale   float32
}

type lruEntry struct {
	k          shapeKey
	g          []ui.Glyph
	prev, next *lruEntry
}

func (c *lru) init(n int) {
	c.cap = n
	c.clear()
}

func (c *lru) clear() {
	c.m = map[shapeKey]*lruEntry{}
	c.head.prev, c.head.next = &c.head, &c.head
}

func (c *lru) get(k shapeKey) ([]ui.Glyph, bool) {
	e := c.m[k]
	if e == nil {
		return nil, false
	}
	c.unlink(e)
	c.front(e)
	return e.g, true
}

func (c *lru) put(k shapeKey, g []ui.Glyph) {
	if len(c.m) >= c.cap {
		last := c.head.prev
		c.unlink(last)
		delete(c.m, last.k)
	}
	e := &lruEntry{k: k, g: g}
	c.m[k] = e
	c.front(e)
}

func (c *lru) unlink(e *lruEntry) { e.prev.next, e.next.prev = e.next, e.prev }

func (c *lru) front(e *lruEntry) {
	e.prev, e.next = &c.head, c.head.next
	c.head.next.prev = e
	c.head.next = e
}

// textColors are how text is colored: the least contrast it keeps with
// its background, and whether it takes the theme's 16 colors.
type textColors struct {
	contrast     float32
	themePalette bool
	p3           bool
}

// color is the color of a cell's or the terminal's RGB as the view
// draws it: Display P3's with Options.DisplayP3, else sRGB's.
func (v *view) color(c vt.RGB) ui.Color {
	if v.textColors.p3 {
		return ui.P3(c.R, c.G, c.B)
	}
	return color(c)
}

// themed is a color of the theme as the view draws it, Display P3's with
// Options.DisplayP3, keeping its alpha.
func (v *view) themed(c ui.Color) ui.Color {
	if v.textColors.p3 && c.A > 0 {
		return ui.P3(c.R, c.G, c.B).Alpha(float32(c.A) / 255)
	}
	return c
}

// nearest is the color of pal nearest c.
func nearest(c vt.RGB, pal []vt.RGB) vt.RGB {
	best, d := c, math.MaxFloat64
	for _, p := range pal {
		dr, dg, db := float64(c.R)-float64(p.R), float64(c.G)-float64(p.G), float64(c.B)-float64(p.B)
		if e := dr*dr + dg*dg + db*db; e < d {
			best, d = p, e
		}
	}
	return best
}

// contrasted is fg, or black or white, whichever reads better, when fg's
// contrast ratio with bg is under least, as Ghostty's minimum-contrast.
func contrasted(fg, bg ui.Color, least float32) ui.Color {
	lb := luminance(bg)
	ratio := func(l float64) float64 { return (max(l, lb) + 0.05) / (min(l, lb) + 0.05) }
	if ratio(luminance(fg)) >= float64(least) {
		return fg
	}
	a := float32(fg.A) / 255
	if ratio(1) >= ratio(0) {
		return ui.RGB(255, 255, 255).Alpha(a)
	}
	return ui.RGB(0, 0, 0).Alpha(a)
}

// luminance is a color's relative luminance, as WCAG defines it.
func luminance(c ui.Color) float64 {
	lin := func(v uint8) float64 {
		f := float64(v) / 255
		if f <= 0.04045 {
			return f / 12.92
		}
		return math.Pow((f+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.R) + 0.7152*lin(c.G) + 0.0722*lin(c.B)
}
