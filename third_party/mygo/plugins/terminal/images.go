package terminal

import (
	"cmp"
	"image"
	"math"
	"slices"

	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// images are the images of the Kitty graphics protocol that a terminal's
// view shows, and their bitmaps.
type images struct {
	shown   []vt.Placement // in the order they draw
	bitmaps map[imageKey]*ui.Bitmap
}

type imageKey struct {
	id  uint32
	gen uint64
	src image.Rectangle
}

func keyOf(pl vt.Placement) imageKey { return imageKey{pl.Image, pl.Generation, pl.Source} }

// update reads the placements that show from term, whose lock the caller
// holds, and makes the bitmaps of those that are new, dropping the rest.
func (m *images) update(term *vt.Terminal) {
	m.shown = term.Placements(m.shown[:0])
	if len(m.shown) == 0 && len(m.bitmaps) == 0 {
		return
	}
	slices.SortStableFunc(m.shown, func(a, b vt.Placement) int { return cmp.Compare(a.Z, b.Z) })
	used := make(map[imageKey]*ui.Bitmap, len(m.shown))
	for _, pl := range m.shown {
		k := keyOf(pl)
		b := m.bitmaps[k]
		if b == nil && used[k] == nil {
			if img := term.Image(pl.Image); img != nil && !pl.Source.Empty() {
				b = ui.NewBitmap(img.SubImage(pl.Source))
			}
		}
		if b != nil {
			used[k] = b
		}
	}
	m.bitmaps = used
}

// Layers of images, by their z: below the cells' backgrounds, below the
// text, above it.
func belowBackground(z int32) bool { return z < math.MinInt32/2 }
func belowText(z int32) bool       { return z >= math.MinInt32/2 && z < 0 }
func aboveText(z int32) bool       { return z >= 0 }

// draw draws the images of a layer, clipped to the grid, whose cells are
// cw×ch DIPs, at s device pixels per DIP.
func (m *images) draw(p *ui.Painter, grid ui.Rect, cw, ch, s float32, layer func(z int32) bool) {
	if len(m.shown) == 0 {
		return
	}
	p.Clip(grid, 0, func() {
		for _, pl := range m.shown {
			b := m.bitmaps[keyOf(pl)]
			if b == nil || pl.Virtual || !layer(pl.Z) {
				continue
			}
			p.Image(b, ui.Rect{
				X: grid.X + float32(pl.Col)*cw + float32(pl.X)/s, Y: grid.Y + float32(pl.Row)*ch + float32(pl.Y)/s,
				W: float32(pl.Width) / s, H: float32(pl.Height) / s,
			}, ui.FillBox)
		}
	})
}
