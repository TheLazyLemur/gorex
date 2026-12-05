package glass

import (
	"testing"

	"github.com/egoist/mygo/internal/gpu/gputest"
	"github.com/egoist/mygo/internal/gpu/metal"
	"github.com/egoist/mygo/internal/raster"
	"github.com/egoist/mygo/internal/scene"
)

// TestLight checks that a light beside the glass lights the side of its
// rim facing it in its color, not the far side, and that Metal draws it
// as the CPU does.
func TestLight(t *testing.T) {
	// given
	// ... a pane of glass over a dark backdrop, a red light to its right
	m := material{bezel: 20, refraction: 32, rim: 0.35, rimWidth: 1, blur: 4,
		low: 0.15, high: 0.51, curve: 2, saturation: 2.2,
		light: [4]float32{300, 60, packColor([4]float32{1, 0.2, 0.2, 1}), 120}}
	s := &scene.Scene{Width: 320, Height: 120, Clear: scene.Color{R: 30, G: 30, B: 36, A: 255}}
	s.Ops = append(s.Ops, scene.Op{Kind: scene.OpEffect, Rect: scene.Rect{X: 20, Y: 20, W: 240, H: 80}, Radii: [4]float32{16, 16, 16, 16}})
	s.Effects = append(s.Effects, scene.EffectOp{Effect: Effect, Blur: m.blur, Params: m.params()})

	// when
	// ... the CPU and Metal draw it
	cpu := raster.NewImage(s.Width, s.Height)
	raster.Render(cpu, s)
	gpu, err := metal.RenderOffscreen(s)
	if err != nil {
		t.Skip("no Metal device:", err)
	}

	// then
	// ... the right rim, facing the light, is redder than the left one,
	// and Metal's pixels are the CPU's
	at := func(x, y int) (r, g int) {
		p := cpu.Pix[y*cpu.Stride+4*x:]
		return int(p[2]), int(p[1]) // BGRA
	}
	rr, rg := at(259, 60)
	lr, lg := at(20, 60)
	if rr-rg < 60 || lr-lg > 10 {
		t.Errorf("right rim %d red, %d green; left %d, %d", rr, rg, lr, lg)
	}
	gputest.Compare(t, "light", gpu, 4*s.Width, s)
}
