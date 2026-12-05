package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/egoist/mygo/ui"
)

// rexMaterialsDir is where Rex's app keeps its MaterialStyles files, one
// per Interface Style. Like its themes they are Superlogical's design,
// so GoRex reads them from an installed Rex and never carries a copy;
// without Rex it draws its own (fallbackLook).
const rexMaterialsDir = "/Applications/Rex.app/Contents/Resources/RexApp_RexMacOS.bundle/Contents/Resources"

// materialFiles are the MaterialStyles files by Interface Style.
var materialFiles = map[string]string{"modern": "Modern", "system": "System", "useTheme": "UseTheme", "blendTheme": "BlendTheme"}

// rexMaterials are Rex's MaterialStyles documents by Interface Style,
// none without Rex.
var rexMaterials = sync.OnceValue(func() map[string]map[string]any { return readRexMaterials(rexMaterialsDir) })

// readRexMaterials reads the MaterialStyles files of a directory.
func readRexMaterials(dir string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for style, name := range materialFiles {
		b, err := os.ReadFile(filepath.Join(dir, "MaterialStyles-"+name+".json"))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("Rex's materials: %v", err)
			}
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			log.Printf("Rex's materials %s: %v", name, err)
			continue
		}
		out[style] = doc
	}
	return out
}

// look is what GoRex draws of an Interface Style's materials: the
// window's backdrop, the tab bar's or sidebar's container (translucent),
// a selected and a hovered tab flattened over the window's backdrop, and the panes'
// backdrops and edges, the focused one's apart.
type look struct {
	canvas, container, selection, hover    ui.Color
	pane, paneEdge, activePane, activeEdge ui.Color
}

// macOSSemantic are the interface colours of the styles that take
// macOS's (Modern and System): AppKit's window background, label colours
// and system colours, GoRex's numbers for them.
func macOSSemantic(dark bool) semantic {
	if dark {
		return semantic{"canvas": ui.Hex("#1e1e1e"), "surface": ui.Hex("#282828"), "surfaceSubtle": ui.Hex("#262626"), "surfaceRaised": ui.Hex("#2d2d2d"),
			"stroke": ui.RGBA(255, 255, 255, 0.2), "strokeSubtle": ui.RGBA(255, 255, 255, 0.1),
			"control": ui.RGBA(255, 255, 255, 0.03), "controlHover": ui.RGBA(255, 255, 255, 0.06), "controlPressed": ui.RGBA(255, 255, 255, 0.1),
			"content": ui.Hex("#dddddd"), "contentSecondary": ui.Hex("#9a9a9a"), "contentTertiary": ui.Hex("#5f5f5f"),
			"accent": ui.Hex("#0a84ff"), "success": ui.Hex("#30d158"), "warning": ui.Hex("#ffd60a"), "danger": ui.Hex("#ff453a"), "info": ui.Hex("#0a84ff")}
	}
	return semantic{"canvas": ui.Hex("#ececec"), "surface": ui.Hex("#ffffff"), "surfaceSubtle": ui.Hex("#e3e3e3"), "surfaceRaised": ui.Hex("#ffffff"),
		"stroke": ui.RGBA(0, 0, 0, 0.15), "strokeSubtle": ui.RGBA(0, 0, 0, 0.08),
		"control": ui.RGBA(0, 0, 0, 0.03), "controlHover": ui.RGBA(0, 0, 0, 0.05), "controlPressed": ui.RGBA(0, 0, 0, 0.1),
		"content": ui.Hex("#232323"), "contentSecondary": ui.Hex("#767676"), "contentTertiary": ui.Hex("#a8a8a8"),
		"accent": ui.Hex("#007aff"), "success": ui.Hex("#28cd41"), "warning": ui.Hex("#ff9500"), "danger": ui.Hex("#ff3b30"), "info": ui.Hex("#007aff")}
}

// lookOf is an Interface Style's look in an appearance, from Rex's
// materials or GoRex's own: th the theme's colours, pal those of the
// style's palette (the theme's, or macOS's).
func lookOf(style string, dark bool, th, pal semantic) look {
	doc := rexMaterials()[style]
	if doc == nil {
		return fallbackLook(style, dark, pal)
	}
	mode := map[bool]string{true: "dark", false: "light"}[dark]
	density := map[bool]string{true: "compact", false: "comfortable"}[prefs.PaneDensity == "compact"]
	// shortcut: a window without the focus draws as an active one; merge doc's "inactive" over it if that shows.
	m, _ := dig(doc, mode, "active", density).(map[string]any)
	r := resolver{dark: dark, theme: th, pal: pal, mac: macOSSemantic(dark)}
	elem := func(name string) map[string]any {
		e, _ := m[name].(map[string]any)
		if glassStyle() && !on(prefs.PaneGlass) {
			// Regular panes in a Glass style take panesWithoutGlass's.
			if o, ok := dig(m, "panesWithoutGlass", name).(map[string]any); ok {
				return o
			}
		}
		return e
	}
	var lk look
	lk.canvas = pal["canvas"]
	if c, _, ok := r.paint(dig(elem("window"), "backdrop")); ok {
		lk.canvas = c.Over(ui.Hex("#000000"))
	}
	over := func(base ui.Color, layers ...any) ui.Color {
		for _, l := range layers {
			if c, blend, ok := r.paint(l); ok {
				base = blended(c, base, blend)
			}
		}
		return base
	}
	// The container keeps its alpha: glass takes it as its tint.
	lk.container, _, _ = r.paint(dig(elem("tabContainer"), "fill"))
	sel := elem("tabSelection")
	lk.selection = over(lk.canvas, dig(sel, "backdrop"), dig(sel, "fill"))
	if lk.selection == lk.canvas {
		// A selection of glass alone: GoRex's raised surface.
		lk.selection = pal["surfaceRaised"]
	}
	hov := elem("tabHover")
	lk.hover = over(lk.canvas, dig(hov, "backdrop"), dig(hov, "fill"))
	// The focused pane's material is the others' with its own changes
	// (System's: their backdrop at full opacity).
	pane := elem("pane")
	active := merged(pane, elem("activePane"))
	lk.pane = over(lk.canvas, dig(pane, "backdrop"), dig(pane, "fill"))
	lk.activePane = over(lk.canvas, dig(active, "backdrop"), dig(active, "fill"))
	lk.paneEdge = r.stroke(pane, ui.Transparent)
	lk.activeEdge = r.stroke(active, lk.paneEdge)
	return lk
}

// fallbackLook is GoRex's own look of an Interface Style, without Rex:
// the window the palette's canvas, a selected tab the raised surface
// (lit in the dark, as Rex's tinted one), a hovered tab the text faint,
// the focused pane the surface.
func fallbackLook(style string, dark bool, pal semantic) look {
	white, ink := ui.RGBA(255, 255, 255, 1), pal["content"]
	lk := look{canvas: pal["canvas"], activePane: pal["surface"], paneEdge: ink.Alpha(0.07), activeEdge: ink.Alpha(0.1)}
	lk.pane = lk.canvas
	lk.container = ink.Alpha(0.05)
	lk.hover = ink.Alpha(0.05).Over(lk.canvas)
	lk.selection = pal["surfaceRaised"]
	if dark {
		lk.selection = blended(white.Alpha(0.5), lk.selection, "overlay")
	}
	if style == "useTheme" && dark {
		lk.container = pal["surfaceRaised"]
	}
	return lk
}

// resolver resolves the colours of Rex's materials: a role "theme:x" is
// the theme's x, "macOS:x" macOS's, a bare one the style's palette's,
// with the alpha of the fixed colour beside it; else the fixed colour.
type resolver struct {
	dark            bool
	theme, pal, mac semantic
}

// paint is a layer's colour and blend mode, and whether it draws: a layer
// is drawn when on, or, saying nothing, when it has a colour (inferred:
// the defaults of Rex's materials are in its code).
func (r resolver) paint(layer any) (ui.Color, string, bool) {
	m, _ := layer.(map[string]any)
	if m == nil || m["isEnabled"] == false {
		return ui.Color{}, "", false
	}
	c, ok := r.colour(m["color"])
	if !ok {
		return ui.Color{}, "", false
	}
	if op, ok := dig(m, "geometry", "opacity").(float64); ok {
		c = c.Alpha(float32(op))
	}
	blend, _ := m["blendMode"].(string)
	return c, blend, true
}

// stroke is an element's container stroke, its first, or or without one.
func (r resolver) stroke(elem map[string]any, or ui.Color) ui.Color {
	list, _ := elem["strokes"].([]any)
	for _, s := range list {
		if c, _, ok := r.paint(s); ok {
			return c
		}
	}
	return or
}

// colour is a material's colour: {"color": fixed, "role": role}.
func (r resolver) colour(v any) (ui.Color, bool) {
	m, _ := v.(map[string]any)
	fixed, hasFixed := fixedColour(m["color"], r.dark)
	role, _ := m["role"].(string)
	var c ui.Color
	var ok bool
	switch {
	case len(role) > 6 && role[:6] == "theme:":
		c, ok = r.theme[role[6:]]
	case len(role) > 6 && role[:6] == "macOS:":
		c, ok = r.mac[role[6:]]
	case role != "":
		c, ok = r.pal[role]
	}
	if !ok {
		return fixed, hasFixed
	}
	if hasFixed {
		c = c.Alpha(float32(fixed.A) / 255)
	}
	return c, true
}

// fixedColour is a material's fixed colour of an appearance, {"kind":
// "fixed", "light": {...}, "dark": {...}}, extended sRGB clamped.
func fixedColour(v any, dark bool) (ui.Color, bool) {
	m, _ := v.(map[string]any)
	c, _ := m["light"].(map[string]any)
	if d, ok := m["dark"].(map[string]any); ok && dark {
		c = d
	}
	if c == nil {
		return ui.Color{}, false
	}
	b := func(k string) uint8 { f, _ := c[k].(float64); return uint8(max(0, min(f, 1))*255 + 0.5) }
	a, _ := c["alpha"].(float64)
	return ui.RGBA(b("red"), b("green"), b("blue"), float32(a)), true
}

// blended is c drawn over the opaque base in a blend mode of Core
// Animation's: normal, overlay, plusLighter or plusDarker (others draw
// as normal).
func blended(c, base ui.Color, mode string) ui.Color {
	a := float64(c.A) / 255
	ch := func(s, d uint8) uint8 {
		x, y := float64(s)/255, float64(d)/255
		var v float64
		switch mode {
		case "overlay":
			v = 2 * x * y
			if y >= 0.5 {
				v = 1 - 2*(1-x)*(1-y)
			}
			v = y + (v-y)*a
		case "plusLighter":
			v = min(y+x*a, 1)
		case "plusDarker":
			v = max(y-(1-x)*a, 0)
		default:
			v = y + (x-y)*a
		}
		return uint8(v*255 + 0.5)
	}
	return ui.Color{R: ch(c.R, base.R), G: ch(c.G, base.G), B: ch(c.B, base.B), A: base.A}
}

// merged is the JSON object o over base: objects merged key by key, a
// list's objects with those of base's of the same "id".
func merged(base, o map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(o))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range o {
		switch v := v.(type) {
		case map[string]any:
			b, _ := out[k].(map[string]any)
			out[k] = merged(b, v)
		case []any:
			b, _ := out[k].([]any)
			out[k] = mergedList(b, v)
		default:
			out[k] = v
		}
	}
	return out
}

// mergedList is the list o over base, its objects merged with base's of
// the same "id".
func mergedList(base, o []any) []any {
	out := slices.Clone(base)
	for _, v := range o {
		m, _ := v.(map[string]any)
		i := slices.IndexFunc(out, func(b any) bool { bm, _ := b.(map[string]any); return m != nil && bm != nil && bm["id"] == m["id"] })
		if i < 0 {
			out = append(out, v)
			continue
		}
		bm, _ := out[i].(map[string]any)
		out[i] = merged(bm, m)
	}
	return out
}

// dig is the value at a path of keys in nested JSON objects, nil if none.
func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		if m == nil {
			return nil
		}
		v = m[k]
	}
	return v
}
