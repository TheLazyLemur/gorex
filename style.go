package main

import (
	_ "embed"
	"strings"
	"sync"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/glass"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
)

// colors are the app's colours in one appearance. It is copied by value.
type colors struct {
	// The window's background: a gradient from top to bottom, and a tint
	// toward the right.
	bgTop, bgMid, bgLow, bgBottom, bgTint ui.Color
	// Pane cards, and box a Settings group's fill.
	card, cardFocused, cardBorder, cardBorderFocused ui.Color
	box                                              ui.Color
	shadow, shadowFocused                            ui.Color
	text, textMuted, textFaint, iconMuted            ui.Color
	hover, pressed                                   ui.Color
	track, trackBorder, tabActive, tabSep            ui.Color
	tileRim                                          ui.Color
	busy, attention, exited                          ui.Color
	// working is a program reporting progress, and the accent; failed one
	// that failed.
	working, failed                        ui.Color
	panel, panelBorder, panelSel, backdrop ui.Color
	// rowSel is the selected row of the palette and the switcher.
	rowSel ui.Color
}

// lightColors and darkColors are what colorsFor does not take from the
// theme.
var lightColors = colors{
	shadow:        ui.RGBA(60, 40, 50, 0.07),
	shadowFocused: ui.RGBA(60, 40, 50, 0.12),
	tileRim:       ui.RGBA(255, 255, 255, 0.95),
	backdrop:      ui.RGBA(40, 20, 40, 0.06),
}

var darkColors = colors{
	shadow:        ui.RGBA(0, 0, 0, 0.25),
	shadowFocused: ui.RGBA(0, 0, 0, 0.4),
	tileRim:       ui.RGBA(255, 255, 255, 0.22),
	backdrop:      ui.RGBA(0, 0, 0, 0.2),
}

func colorsOf(c *ui.Context) *colors { return colorsFor(c.Theme().Dark) }

// chromeKey is what an appearance's colours come from.
type chromeKey struct {
	dark                     bool
	style, density           string
	paneGlass                bool
	id, bg, fg, cursor, ansi string
}

var chromeCache struct {
	sync.Mutex
	key chromeKey
	k   *colors
}

// colorsFor are the app's colours in an appearance: its theme's in the
// Interface Style's materials, or macOS's untinted.
func colorsFor(dark bool) *colors {
	t := themeOf(dark)
	key := chromeKey{dark, prefs.InterfaceStyle, prefs.PaneDensity, on(prefs.PaneGlass), t.ID, t.Background, t.Foreground, t.Cursor, strings.Join(t.ANSI[:], "")}
	chromeCache.Lock()
	defer chromeCache.Unlock()
	if chromeCache.k != nil && chromeCache.key == key {
		return chromeCache.k
	}
	th := semanticOf(t)
	pal := th
	if !themedStyle() {
		pal = macOSSemantic(dark)
	}
	lk := lookOf(cmpOr(prefs.InterfaceStyle, "system"), dark, th, pal)
	k := lightColors
	if dark {
		k = darkColors
	}
	k.bgTop, k.bgMid, k.bgLow, k.bgBottom, k.bgTint = lk.canvas, lk.canvas, lk.canvas, lk.canvas, ui.Transparent
	k.card, k.cardFocused, k.cardBorder, k.cardBorderFocused = lk.pane, lk.activePane, lk.paneEdge, lk.activeEdge
	k.box = pal["surface"]
	k.text, k.textMuted, k.textFaint, k.iconMuted = pal["content"], pal["contentSecondary"], pal["contentTertiary"], pal["contentSecondary"]
	k.hover, k.pressed = lk.hover, pal["controlPressed"]
	k.track, k.trackBorder, k.tabActive, k.tabSep = lk.container, pal["strokeSubtle"], lk.selection, pal["strokeSubtle"]
	k.busy, k.attention, k.exited, k.working, k.failed = pal["success"], pal["warning"], pal["contentTertiary"], pal["accent"], pal["danger"]
	k.panel, k.panelBorder, k.panelSel = pal["surfaceRaised"], pal["stroke"], pal["accent"].Alpha(0.18)
	k.rowSel = solidAccent(pal).Mix(ui.RGB(0, 0, 0), 0.22)
	chromeCache.key, chromeCache.k = key, &k
	return &k
}

// faded are the app's colours with the window's background and the
// panes' cards drawn at alpha, as the quick terminal's Transparency has
// them over its blur.
func faded(k *colors, alpha float32) *colors {
	f := *k
	for _, c := range []*ui.Color{&f.bgTop, &f.bgMid, &f.bgLow, &f.bgBottom, &f.bgTint, &f.card, &f.cardFocused} {
		*c = c.Alpha(alpha)
	}
	return &f
}

// interfaceStyles are Rex's Interface Styles by their surface, Glass or
// Classic, and whether they take the theme's colours: Rex keeps the two
// settings, Interface Style's Glass or Classic and Tint with Theme, as
// one key, interfaceStyle, and its MaterialStyles files of the four
// have glass or not and the theme's palette or macOS's.
var interfaceStyles = map[[2]bool]string{{true, false}: "modern", {false, false}: "system", {false, true}: "useTheme", {true, true}: "blendTheme"}

// glassStyle reports whether Interface Style is Glass, whose sidebar,
// tab bar and panes are MyGo's Liquid Glass over the window's
// background, which shows through them; Classic is flat.
func glassStyle() bool { s := prefs.InterfaceStyle; return s == "modern" || s == "blendTheme" }

// themedStyle reports whether Interface Style takes the theme's colours,
// as Tint with Theme has it; untinted, it takes macOS's.
func themedStyle() bool { s := prefs.InterfaceStyle; return s == "useTheme" || s == "blendTheme" }

// setInterfaceStyle makes Interface Style Glass or Classic, tinted with
// the theme or not.
func setInterfaceStyle(glass, tint bool) {
	prefs.InterfaceStyle = interfaceStyles[[2]bool{glass, tint}]
}

// migrateInterfaceStyle reads GoRex's Interface Style of before, glass or
// classic under Rex's key with its Tint with Theme apart, as Rex's value
// that keeps both.
func migrateInterfaceStyle() {
	if s := prefs.InterfaceStyle; s == "glass" || s == "classic" || prefs.LegacyTint {
		setInterfaceStyle(s == "glass" || glassStyle(), prefs.LegacyTint || themedStyle())
	}
	prefs.LegacyTint = false
}

// barGlass is the glass of the sidebar and the tab bar, tinted as their
// Classic background is.
func (a *App) barGlass(k *colors) ui.Material {
	return glass.Glass{Tint: k.track, Light: a.specular(k)}
}

// specularReach is how far from the focused pane, in DIPs, glass still
// catches its highlight: GoRex's, Rex's being unpublished.
const specularReach = 160

// specular is the focused pane's highlight as a light that glass beside
// it catches along its edges, with Specular highlights on (shown by
// Developer's Advanced appearance): none otherwise.
func (a *App) specular(k *colors) glass.Light {
	t := a.tab()
	col, ok := a.highlight(k)
	if !prefs.AdvancedAppearance || !prefs.Specular || !ok || t == nil || t.Focus == nil {
		return glass.Light{}
	}
	return glass.Light{Rect: t.Focus.bounds, Color: col, Reach: specularReach}
}

// quickVibrancy is the material behind the quick terminal: a blur of the
// desktop while its Transparency lets it show.
func quickVibrancy() mygo.Vibrancy {
	if num(prefs.QuickTransparency, 0) > 0 {
		return mygo.VibrancyWindow
	}
	return mygo.VibrancyNone
}

// advancedLook reports whether Advanced customization is on, and shown
// by Developer's Advanced appearance, whose Override Window Appearance
// settings the windows take.
func advancedLook() bool { return prefs.AdvancedAppearance && prefs.AdvancedLook }

// windowVibrancy is the material behind a workspace window: a blur of
// the desktop while its Window transparency lets it show.
func windowVibrancy() mygo.Vibrancy {
	if advancedLook() && num(prefs.WindowTransparency, 0) > 0 {
		return mygo.VibrancyWindow
	}
	return mygo.VibrancyNone
}

// windowVibrancy gives the workspace windows the material their
// transparency asks for.
func (s *shared) windowVibrancy() {
	s.eachWindow(func(a *App) {
		if a.win != nil && !a.quick {
			a.win.SetVibrancy(windowVibrancy())
		}
	})
}

// quickVibrancy gives the quick terminal the material its Transparency
// asks for.
func (s *shared) quickVibrancy() {
	if q := s.quickWin; q != nil && q.win != nil {
		q.win.SetVibrancy(quickVibrancy())
	}
}

// paintBackground paints the window's background in r.
func paintBackground(p *ui.Painter, r ui.Rect, k *colors) {
	h1, h2 := r.H*0.38, r.H*0.32
	// The upper bands reach 1 into the next, so no seam shows between.
	p.FillGradient(ui.Rect{X: r.X, Y: r.Y, W: r.W, H: h1 + 1}, ui.LinearGradient{From: k.bgTop, To: k.bgMid, Angle: 180}, 0)
	p.FillGradient(ui.Rect{X: r.X, Y: r.Y + h1, W: r.W, H: h2 + 1}, ui.LinearGradient{From: k.bgMid, To: k.bgLow, Angle: 180}, 0)
	p.FillGradient(ui.Rect{X: r.X, Y: r.Y + h1 + h2, W: r.W, H: r.H - h1 - h2}, ui.LinearGradient{From: k.bgLow, To: k.bgBottom, Angle: 180}, 0)
	p.FillGradient(r, ui.LinearGradient{From: k.bgTint.Alpha(0), To: k.bgTint, Angle: 90, Start: 0.35, End: 1}, 0)
}

// The terminal's font, JetBrains Mono.
var (
	//go:embed assets/fonts/JetBrainsMono-Regular.ttf
	fontRegular []byte
	//go:embed assets/fonts/JetBrainsMono-Bold.ttf
	fontBold []byte
	//go:embed assets/fonts/JetBrainsMono-Italic.ttf
	fontItalic []byte
	//go:embed assets/fonts/JetBrainsMono-BoldItalic.ttf
	fontBoldItalic []byte
	// Nerd Font icons alone, of the font Rex ships: its other characters,
	// as ⚡, would stand in for the system's emoji (SymbolsNerdFont.md).
	//go:embed assets/fonts/SymbolsNerdFont-Regular.ttf
	fontIcons []byte
)

// iconFamily is the family of the icons, which text falls back to, and
// titleFamily that of text outside terminals, whose titles have icons too.
const (
	iconFamily  = "Symbols Nerd Font"
	titleFamily = "system-ui, " + iconFamily
)

// registerFonts makes the embedded fonts MyGo's "JetBrains Mono" and
// iconFamily.
func registerFonts() {
	for _, f := range [][]byte{fontRegular, fontBold, fontItalic, fontBoldItalic} {
		ui.RegisterFont(f, "JetBrains Mono")
	}
	ui.RegisterFont(fontIcons, iconFamily)
}

var termFont = terminal.Font{Family: gorexFamily, Size: defaultFontSize, LineHeight: 1.0}
