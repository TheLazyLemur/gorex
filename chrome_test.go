package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/egoist/mygo/ui"
)

// TestDerivedChrome checks that the interface colours GoRex derives from
// a theme's own colours, as it does for Ghostty's, custom and Default
// themes, are within a few steps of those Rex's themes.json gives its
// themes, compared in sRGB as its cssVariables give them: its semantic
// colours are the same in Display P3, where a theme's source gives some
// colours beyond sRGB that its hex only approaches.
func TestDerivedChrome(t *testing.T) {
	// given
	// ... Rex's own themes and their colours by role, read from an
	// installed Rex, but its Merino ones, whose canvases are not their
	// backgrounds
	themes := readRexThemes(rexThemesFile)
	b, err := os.ReadFile(rexThemesFile)
	if len(themes) == 0 || err != nil {
		t.Skip("no Rex.app installed")
	}
	var css []struct {
		Vars map[string]string `json:"cssVariables"`
	}
	if err := json.Unmarshal(b, &css); err != nil || len(css) != len(themes) {
		t.Fatalf("themes.json: %v", err)
	}
	vars := map[string]string{"canvas": "bg", "surface": "pane", "surfaceSubtle": "sidebar", "surfaceRaised": "raised",
		"stroke": "border-strong", "strokeSubtle": "border", "control": "control", "controlHover": "hover", "controlPressed": "selected",
		"content": "text", "contentSecondary": "text-secondary", "contentTertiary": "text-tertiary",
		"accent": "accent", "success": "success", "warning": "warning", "danger": "danger", "info": "info"}
	cssColour := func(i int, role string) ui.Color {
		var r, g, b uint8
		a := float32(1)
		s := strings.NewReplacer("rgb(", "", ")", "", "/", " ").Replace(css[i].Vars["--super-"+vars[role]])
		fmt.Sscan(s, &r, &g, &b, &a)
		return ui.RGBA(r, g, b, a)
	}

	// when
	// ... each one's interface colours are derived from its source alone
	derived := make([]semantic, len(themes))
	for i, th := range themes {
		derived[i] = deriveSemantic(th)
	}

	// then
	// ... every role GoRex derives is within 8 of 255 of Rex's, per channel and alpha
	dist := func(a, b ui.Color) int {
		d := func(x, y uint8) int { return max(int(x)-int(y), int(y)-int(x)) }
		return max(d(a.R, b.R), d(a.G, b.G), d(a.B, b.B), d(a.A, b.A))
	}
	for i, th := range themes {
		for _, role := range semanticRoles {
			if got, want := derived[i][role], cssColour(i, role); !strings.HasPrefix(th.ID, "merino-") && dist(got, want) > 8 {
				t.Errorf("%s %s: derived %v, Rex's %v", th.ID, role, got, want)
			}
		}
	}
}

// near reports whether two colours are within 2 of 255 per channel, as
// near as a colour derived from a theme's is to Rex's.
func near(a, b [3]uint8) bool {
	d := func(x, y uint8) bool { return x-y <= 2 || y-x <= 2 }
	return d(a[0], b[0]) && d(a[1], b[1]) && d(a[2], b[2])
}

// chromeShot is the window's canvas at its corner and the selected
// tab's row in the sidebar, drawn dark with a custom theme of Charcoal
// Atelier's colours, in an Interface Style, with materials, Rex's or
// GoRex's own.
func chromeShot(t *testing.T, style string, materials func() map[string]map[string]any) (canvas, selected [3]uint8) {
	t.Helper()
	keepPrefs(t)
	t.Cleanup(applyThemes)
	was := rexMaterials
	rexMaterials = sync.OnceValue(materials)
	t.Cleanup(func() { rexMaterials = was })
	th := theme{ID: "charcoal", Name: "Charcoal", Background: "#161616", Foreground: "#d6d2cc", Cursor: "#e05d3a", ANSI: [16]string{
		"#222222", "#d96a4d", "#9aab84", "#cfae7a", "#8aa0b4", "#b193a8", "#8fafa8", "#b5b1ab",
		"#5f5c58", "#e8886e", "#b3c39d", "#e0c493", "#a4b9cc", "#c8adc0", "#a8c7c0", "#efece7"}}
	prefs.CustomThemes, prefs.DarkThemeID, prefs.InterfaceStyle = []theme{th}, th.ID, style
	a, tt := newTestApp(t)
	tt.SetDark(true)
	tt.Frame()
	tt.Frame()
	at := func(x, y float32) [3]uint8 {
		c := tt.Image().RGBAAt(int(x), int(y))
		return [3]uint8{c.R, c.G, c.B}
	}

	name, detail := a.tab().label()
	row, _ := tt.Find(name + " " + detail)
	return at(2, 2), at(row.X+row.W-4, row.Y+row.H/2)
}

// TestThemeChrome checks that the window takes the theme's canvas and a
// selected tab its raised surface lit by Use Theme's overlay, as Rex's
// sidebar in the user's shot (#161616, #393939), with GoRex's own
// materials, and macOS's window colour untinted.
func TestThemeChrome(t *testing.T) {
	// given
	// ... no Rex materials to read
	none := func() map[string]map[string]any { return nil }

	// when
	// ... the window is drawn in Use Theme, then in System
	canvas, selected := chromeShot(t, "useTheme", none)
	system, _ := chromeShot(t, "system", none)

	// then
	// ... the canvas is the theme's, the selection Rex's, and System's canvas macOS's
	if !near(canvas, [3]uint8{0x16, 0x16, 0x16}) || !near(selected, [3]uint8{0x39, 0x39, 0x39}) || !near(system, [3]uint8{0x1e, 0x1e, 0x1e}) {
		t.Errorf("canvas %x, selected %x, System's canvas %x", canvas, selected, system)
	}
}

// TestRexMaterials checks that Rex's own MaterialStyles files, read from
// an installed Rex, draw the window and the selected tab as GoRex's own
// materials do.
func TestRexMaterials(t *testing.T) {
	// given
	// ... Rex's materials
	if len(readRexMaterials(rexMaterialsDir)) != 4 {
		t.Skip("no Rex.app installed")
	}
	rex := func() map[string]map[string]any { return readRexMaterials(rexMaterialsDir) }

	// when
	// ... the window is drawn in Use Theme, then in System
	canvas, selected := chromeShot(t, "useTheme", rex)
	system, _ := chromeShot(t, "system", rex)

	// then
	// ... the canvas is the theme's, the selection Rex's, and System's canvas macOS's
	if !near(canvas, [3]uint8{0x16, 0x16, 0x16}) || !near(selected, [3]uint8{0x39, 0x39, 0x39}) || !near(system, [3]uint8{0x1e, 0x1e, 0x1e}) {
		t.Errorf("canvas %x, selected %x, System's canvas %x", canvas, selected, system)
	}
}
