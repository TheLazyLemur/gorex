package main

import (
	"math"

	"github.com/egoist/mygo/ui"
)

// semantic are a theme's interface colours by the roles of Rex's design
// tokens (themes.json's "semantic": canvas, surface, content and the
// rest), which the interface styles' materials name.
type semantic map[string]ui.Color

// semanticRoles are the roles GoRex derives for a theme that has none of
// its own.
var semanticRoles = []string{"canvas", "surface", "surfaceSubtle", "surfaceRaised", "stroke", "strokeSubtle",
	"control", "controlHover", "controlPressed", "content", "contentSecondary", "contentTertiary",
	"accent", "success", "warning", "danger", "info"}

// semanticOf are a theme's interface colours: those Rex's themes.json
// gives one of Rex's themes, else derived from its own colours.
func semanticOf(t theme) semantic {
	if t.semantic != nil {
		return t.semantic
	}
	return deriveSemantic(t)
}

// p3Colour is a colour of Rex's themes.json, in Display P3.
type p3Colour struct {
	Red, Green, Blue, Alpha float64
}

func (c p3Colour) color() ui.Color {
	b := func(v float64) uint8 { return uint8(max(0, min(v, 1))*255 + 0.5) }
	return ui.P3(b(c.Red), b(c.Green), b(c.Blue)).Alpha(float32(c.Alpha))
}

// deriveSemantic derives a theme's interface colours from its background,
// text, cursor and first colours as Rex's themes.json has them for its
// own themes, read from its 41 (docs/specs/rex-parity/theme-chrome.md):
// in Oklab, the surfaces are the background a fixed lightness away, text
// and strokes the background a fixed lightness toward the text, the
// controls the text faint, and the accent (the cursor, or blue for a grey
// cursor) and the states (red, green, yellow, blue) moved away from the
// background until they read at 4.5:1 on the surface nearest them.
func deriveSemantic(t theme) semantic {
	bg, fg := ui.Hex(t.Background), ui.Hex(t.Foreground)
	dark := t.dark()
	l, a, b := oklab(bg)
	fl, fa, fb := oklab(fg)
	// toward is the background dl of the way in lightness to the text.
	toward := func(dl float64) ui.Color {
		w := max(0, min(dl/math.Abs(fl-l), 1))
		return fromOklab(l+(fl-l)*w, a+(fa-a)*w, b+(fb-b)*w)
	}
	// lifted is the background dl lighter, a little less coloured.
	lifted := func(dl float64) ui.Color { return fromOklab(l+dl, a*0.93, b*0.93) }
	// paper is the background mixed toward a cool near white: wl of the
	// way in lightness to pl, wab in colour to pb.
	paper := func(pl, wl, pb, wab float64) ui.Color {
		return fromOklab(l+(pl-l)*wl, a*(1-wab), b+(pb-b)*wab)
	}
	s := semantic{"canvas": bg, "content": fg,
		"control": fg.Alpha(0.021), "controlHover": fg.Alpha(0.044), "controlPressed": fg.Alpha(0.08)}
	if dark {
		s["surface"], s["surfaceSubtle"], s["surfaceRaised"] = lifted(0.018), lifted(0.030), lifted(0.070)
		s["contentSecondary"], s["contentTertiary"] = toward(0.443), toward(0.345)
		s["stroke"], s["strokeSubtle"] = toward(0.212), toward(0.135)
	} else {
		s["surface"], s["surfaceSubtle"], s["surfaceRaised"] = paper(0.986, 0.46, -0.004, 0.2), lifted(-0.030), paper(0.991, 0.55, -0.003, 0.38)
		s["contentSecondary"], s["contentTertiary"] = toward(0.445), toward(0.346)
		s["stroke"], s["strokeSubtle"] = toward(0.114), toward(0.045)
	}
	// The states read on the surface nearest the background in lightness:
	// the raised one in the dark, the sidebar's in the light.
	on := s["surfaceRaised"]
	if !dark {
		on = s["surfaceSubtle"]
	}
	accent := colour(t.Cursor, fg)
	if _, ca, cb := oklab(accent); math.Hypot(ca, cb) < 0.02 {
		accent = ui.Hex(t.ANSI[4])
	}
	s["accent"] = legible(accent, on, dark)
	for i, role := range []string{1: "danger", 2: "success", 3: "warning", 4: "info"} {
		if role != "" {
			s[role] = legible(ui.Hex(t.ANSI[i]), on, dark)
		}
	}
	return s
}

// legible is c, lighter in the dark or darker and as much less coloured
// in the light, until it reads on bg at 4.5:1, WCAG's contrast for text.
func legible(c, bg ui.Color, dark bool) ui.Color {
	l0, a, b := oklab(c)
	step := map[bool]float64{true: 0.004, false: -0.004}[dark]
	for l := l0; l > 0 && l < 1 && contrast(c, bg) < 4.5; {
		l += step
		// Darker, it keeps a little less of its chroma.
		k := math.Pow(min(l/l0, 1), 0.3)
		c = fromOklab(l, a*k, b*k)
	}
	return c
}

// linear is an sRGB component without its gamma.
func linear(v uint8) float64 {
	x := float64(v) / 255
	if x <= 0.04045 {
		return x / 12.92
	}
	return math.Pow((x+0.055)/1.055, 2.4)
}

// contrast is WCAG's contrast ratio of two colours.
func contrast(x, y ui.Color) float64 {
	lum := func(c ui.Color) float64 { return 0.2126*linear(c.R) + 0.7152*linear(c.G) + 0.0722*linear(c.B) }
	p, q := lum(x), lum(y)
	return (max(p, q) + 0.05) / (min(p, q) + 0.05)
}

// oklab is a colour's Oklab lightness, a and b.
func oklab(c ui.Color) (l, a, b float64) {
	r, g, bl := linear(c.R), linear(c.G), linear(c.B)
	lm := math.Cbrt(0.4122214708*r + 0.5363325363*g + 0.0514459929*bl)
	mm := math.Cbrt(0.2119034982*r + 0.6806995451*g + 0.1073969566*bl)
	sm := math.Cbrt(0.0883024619*r + 0.2817188376*g + 0.6299787005*bl)
	return 0.2104542553*lm + 0.7936177850*mm - 0.0040720468*sm,
		1.9779984951*lm - 2.4285922050*mm + 0.4505937099*sm,
		0.0259040371*lm + 0.7827717662*mm - 0.8086757660*sm
}

// fromOklab is the sRGB colour of an Oklab one.
func fromOklab(l, a, b float64) ui.Color {
	return ui.Oklch(float32(l), float32(math.Hypot(a, b)), float32(math.Atan2(b, a)*180/math.Pi)).SRGB()
}
