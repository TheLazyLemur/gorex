// Mkicon draws GoRex's app icon into resources/icon.png, which mygo build
// turns into the app's .icns, .ico and Linux icon: an amber prompt
// chevron beside a cursor made of three stacked slabs, fading as they go
// down like sessions behind the one in front, on a charcoal squircle in
// macOS's icon grid (824 px inset by 100 on a 1024 px canvas, with a soft
// shadow below).
//
//	go run ./tools/mkicon
package main

import (
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
)

const (
	size   = 1024
	half   = 412.0 // the squircle's half-width: 824 px inset by 100
	exp    = 5.0   // the superellipse's exponent, near macOS's corner curve
	shift  = 16.0  // moves the glyph right so chevron and cursor centre as one
	sample = 4     // supersamples per pixel along each axis
)

var (
	body   = rgb(0x1b, 0x1a, 0x18)
	rim    = rgb(0x3a, 0x36, 0x30)
	amber  = rgb(0xff, 0xb2, 0x24)
	slabs  = []float64{1, 0.68, 0.42} // each slab's opacity, top to bottom
	shadow = 0.45                     // the shadow's opacity
)

type rgba struct{ r, g, b, a float64 } // premultiplied, 0 to 1

func rgb(r, g, b uint8) rgba {
	return rgba{float64(r) / 255, float64(g) / 255, float64(b) / 255, 1}
}

func main() {
	px := make([]rgba, size*size)

	// The shadow: the squircle's mask blurred and dropped 12 px.
	mask := coverage(func(x, y float64) bool { return squircle(x, y, half) })
	blurred := blur(mask, 18, 3)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if sy := y - 12; sy >= 0 {
				over(&px[y*size+x], rgba{a: 1}, blurred[sy*size+x]*shadow)
			}
		}
	}

	fill(px, rgba{rim.r, rim.g, rim.b, 1}, mask)
	fill(px, body, coverage(func(x, y float64) bool { return squircle(x, y, half-6) }))

	// The prompt's chevron, a round-capped stroke.
	a, b, c := pt{330 + shift, 380}, pt{470 + shift, 512}, pt{330 + shift, 644}
	fill(px, amber, coverage(func(x, y float64) bool {
		p := pt{x, y}
		return segDist(p, a, b) <= 38 || segDist(p, b, c) <= 38
	}))

	// The cursor: three slabs, 70 px high with 27 px between, filling the
	// chevron's height.
	for i, o := range slabs {
		top := 380 + float64(i)*97
		col := amber
		col.r, col.g, col.b, col.a = col.r*o, col.g*o, col.b*o, o
		fill(px, col, coverage(func(x, y float64) bool {
			return roundRect(x, y, 560+shift, top, 700+shift, top+70, 14)
		}))
	}

	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for i, p := range px {
		if p.a == 0 {
			continue
		}
		img.Pix[i*4+0] = byte(math.Round(p.r / p.a * 255))
		img.Pix[i*4+1] = byte(math.Round(p.g / p.a * 255))
		img.Pix[i*4+2] = byte(math.Round(p.b / p.a * 255))
		img.Pix[i*4+3] = byte(math.Round(p.a * 255))
	}
	// The grid's margins stay clear and its middle opaque.
	if img.NRGBAAt(0, 0) != (color.NRGBA{}) || img.NRGBAAt(512, 120).A != 255 {
		log.Fatal("mkicon: the squircle is not where the grid puts it")
	}

	f, err := os.Create("resources/icon.png")
	if err != nil {
		log.Fatal(err)
	}
	if err := png.Encode(f, img); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}

type pt struct{ x, y float64 }

// squircle reports whether (x, y) is inside a superellipse of half-width h
// centred on the canvas.
func squircle(x, y, h float64) bool {
	dx, dy := math.Abs(x-size/2)/h, math.Abs(y-size/2)/h
	return math.Pow(dx, exp)+math.Pow(dy, exp) <= 1
}

// segDist is the distance from p to the segment a–b.
func segDist(p, a, b pt) float64 {
	vx, vy := b.x-a.x, b.y-a.y
	t := ((p.x-a.x)*vx + (p.y-a.y)*vy) / (vx*vx + vy*vy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(p.x-a.x-t*vx, p.y-a.y-t*vy)
}

// roundRect reports whether (x, y) is inside the rectangle x0,y0–x1,y1
// with corners of radius r.
func roundRect(x, y, x0, y0, x1, y1, r float64) bool {
	cx := math.Max(x0+r, math.Min(x1-r, x))
	cy := math.Max(y0+r, math.Min(y1-r, y))
	return x >= x0 && x <= x1 && y >= y0 && y <= y1 && math.Hypot(x-cx, y-cy) <= r
}

// coverage is how much of each pixel inside reports covered, from 0 to 1.
func coverage(inside func(x, y float64) bool) []float64 {
	out := make([]float64, size*size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			n := 0
			for sy := 0; sy < sample; sy++ {
				for sx := 0; sx < sample; sx++ {
					if inside(float64(x)+(float64(sx)+0.5)/sample, float64(y)+(float64(sy)+0.5)/sample) {
						n++
					}
				}
			}
			out[y*size+x] = float64(n) / (sample * sample)
		}
	}
	return out
}

// blur box-blurs m with radius r, passes times each way, near a Gaussian.
func blur(m []float64, r, passes int) []float64 {
	tmp := make([]float64, len(m))
	out := append([]float64(nil), m...)
	for range passes {
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				var s float64
				for k := x - r; k <= x+r; k++ {
					if k >= 0 && k < size {
						s += out[y*size+k]
					}
				}
				tmp[y*size+x] = s / float64(2*r+1)
			}
		}
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				var s float64
				for k := y - r; k <= y+r; k++ {
					if k >= 0 && k < size {
						s += tmp[k*size+x]
					}
				}
				out[y*size+x] = s / float64(2*r+1)
			}
		}
	}
	return out
}

// fill lays col over px wherever cov covers it.
func fill(px []rgba, col rgba, cov []float64) {
	for i, c := range cov {
		if c > 0 {
			over(&px[i], col, c)
		}
	}
}

// over composites src, scaled by k, over dst.
func over(dst *rgba, src rgba, k float64) {
	s := rgba{src.r * k, src.g * k, src.b * k, src.a * k}
	dst.r = s.r + dst.r*(1-s.a)
	dst.g = s.g + dst.g*(1-s.a)
	dst.b = s.b + dst.b*(1-s.a)
	dst.a = s.a + dst.a*(1-s.a)
}
