package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
)

// TestThemeSettings checks that the light and dark themes are chosen
// apart, by Rex's actions, which take a theme's name, that the terminals
// take the chosen theme's colours, and that settings.json keeps it under
// Rex's name; a name no theme has changes nothing.
func TestThemeSettings(t *testing.T) {
	// given
	// ... the app with the Default themes
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, _ := newTestApp(t)
	dracula, _ := terminal.GhosttyTheme("Dracula")

	// when
	// ... the dark theme is set to Dracula, then to a name no theme has
	run(a, "client.setting.themes.dark.palette", map[string]any{"value": "Dracula"})
	run(a, "client.setting.themes.dark.palette", map[string]any{"value": "No Such Theme"})

	// then
	// ... dark terminals take Dracula's colours, light ones keep Default's, and settings.json keeps the choice
	var file map[string]any
	b, _ := os.ReadFile(settingsPath())
	json.Unmarshal(b, &file)
	if darkTerm.Background != dracula.Background || lightTerm.Background != ui.Hex(defaultLight.Background) || file["darkThemeID"] != "Dracula" ||
		a.err != `Dark Theme: no theme is called "No Such Theme"` {
		t.Errorf("dark %v, light %v, settings.json %v, error %q", darkTerm.Background, lightTerm.Background, file["darkThemeID"], a.err)
	}
}

// TestExtendedPalette checks that Use Extended Dark Theme Palette gives
// dark terminals the theme's colours 16 to 255, light ones keeping
// xterm's.
func TestExtendedPalette(t *testing.T) {
	// given
	// ... a dark custom theme that sets colour 100, chosen for dark
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, _ := newTestApp(t)
	custom := defaultDark
	custom.ID, custom.Name, custom.PaletteGenerate, custom.PaletteOverrides = "custom", "Custom", true, map[int]string{100: "#123456"}
	prefs.CustomThemes, prefs.DarkThemeID = []theme{custom}, "custom"

	// when
	// ... the dark appearance's extended palette is turned on
	run(a, "client.setting.themes.dark.extended_palette", nil)

	// then
	// ... dark terminals take colour 100 from the theme, light ones none
	if len(darkTerm.Extended) != 240 || darkTerm.Extended[100-16] != ui.Hex("#123456") || lightTerm.Extended != nil || !prefs.DarkExtended {
		t.Errorf("dark extended %d colours, light %d, setting %v", len(darkTerm.Extended), len(lightTerm.Extended), prefs.DarkExtended)
	}
}

// TestChangeTheme checks that Change Theme… lists the themes of the
// appearance shown under Rex's groups and chooses the one picked for it.
func TestChangeTheme(t *testing.T) {
	// given
	// ... the app shown light
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, tt := newTestApp(t)
	tt.Frame()

	// when
	// ... Change Theme… opens, "catppuccin latte" is typed and Enter pressed
	run(a, "client.theme.change", nil)
	tt.Frame()
	groups := shows(tt, "Default theme") && shows(tt, "Built-in themes")
	tt.Type("catppuccin latte")
	tt.Frame()
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the palette listed the groups, and the light theme is Catppuccin Latte, the dark one still Default
	if !groups || prefs.LightThemeID != "Catppuccin Latte" || prefs.DarkThemeID != "" {
		t.Errorf("groups shown %v; light %q, dark %q", groups, prefs.LightThemeID, prefs.DarkThemeID)
	}
}

// TestChangeThemeByName checks that Change Theme… with a name chooses
// the theme it fuzzily names for the appearance shown.
func TestChangeThemeByName(t *testing.T) {
	// given
	// ... the app shown dark
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, tt := newTestApp(t)
	tt.SetDark(true)
	tt.Frame()

	// when
	// ... Change Theme… runs with "drcla"
	run(a, "client.theme.change", map[string]any{"name": "drcla"})

	// then
	// ... Dracula is the dark theme
	if prefs.DarkThemeID != "Dracula" || prefs.LightThemeID != "" {
		t.Errorf("light %q, dark %q, error %q", prefs.LightThemeID, prefs.DarkThemeID, a.err)
	}
}

// TestSwitchAppearanceMode checks that Switch Appearance Mode shows the
// app light or dark, or the other of the two it shows.
func TestSwitchAppearanceMode(t *testing.T) {
	// given
	// ... the app shown light
	keepPrefs(t)
	a, tt := newTestApp(t)
	tt.Frame()

	// when
	// ... the mode is toggled, then set to light
	run(a, "client.appearance.switch_mode", map[string]any{"mode": "toggle"})
	toggled := prefs.Appearance
	run(a, "client.appearance.switch_mode", map[string]any{"mode": "light"})

	// then
	// ... the toggle chose dark, and light chose light
	if toggled != "dark" || prefs.Appearance != "light" {
		t.Errorf("toggled to %q, then %q", toggled, prefs.Appearance)
	}
}

// ghosttyFile is a partial Ghostty theme of light colours, given in
// Display P3, with a colour past the 16th.
const ghosttyFile = `# a test theme
background = #f4f1ea
foreground = 2b2b2b
cursor-color = cell-foreground
palette = 0=#111111
palette = 1=#aa2222
palette = 100=#ff0000
palette = 300=#00ff00
window-colorspace = display-p3
`

// iTermFile is an iTerm colour file of dark colours, its background in P3.
const iTermFile = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Ansi 2 Color</key>
	<dict><key>Blue Component</key><real>0.0</real><key>Green Component</key><real>1</real><key>Red Component</key><real>0</real><key>Color Space</key><string>sRGB</string></dict>
	<key>Background Color</key>
	<dict><key>Blue Component</key><real>0.2</real><key>Color Space</key><string>P3</string><key>Green Component</key><real>0.1</real><key>Red Component</key><real>0.1</real></dict>
	<key>Foreground Color</key>
	<dict><key>Blue Component</key><real>0.9</real><key>Green Component</key><real>0.9</real><key>Red Component</key><real>0.9</real></dict>
</dict>
</plist>
`

// TestImportTheme checks that Import Theme File reads a Ghostty theme and
// an iTerm colour file into custom themes named after their files, each
// chosen for the appearance its background suits, keeps a Ghostty
// theme's colours past the 16th over xterm's, marks colours given in
// Display P3, and refuses a relative path and a theme with no background.
func TestImportTheme(t *testing.T) {
	// given
	// ... a Ghostty theme, an iTerm colour file and a theme with no background, in the test's directory
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, _ := newTestApp(t)
	dir := t.TempDir()
	paper, night, bare := filepath.Join(dir, "Paper Ink"), filepath.Join(dir, "Night.itermcolors"), filepath.Join(dir, "bare.conf")
	os.WriteFile(paper, []byte(ghosttyFile), 0o644)
	os.WriteFile(night, []byte(iTermFile), 0o644)
	os.WriteFile(bare, []byte("foreground = #ffffff\n"), 0o644)

	// when
	// ... each is imported, and a relative path
	var errs []string
	for _, path := range []string{paper, night, "Paper Ink", bare} {
		a.err = ""
		run(a, "client.theme.import", map[string]any{"path": path})
		errs = append(errs, a.err)
	}

	// then
	// ... the two are custom themes, Paper Ink light and Night dark, with their colours and P3 marks, and the others failed
	if len(prefs.CustomThemes) != 2 {
		t.Fatalf("custom themes %+v; errors %q", prefs.CustomThemes, errs)
	}
	p, n := prefs.CustomThemes[0], prefs.CustomThemes[1]
	pal := p.palette()
	if p.Name != "Paper Ink" || prefs.LightThemeID != p.ID || p.ANSI[1] != "#aa2222" || p.ANSI[4] != defaultLight.ANSI[4] || p.Cursor != "" ||
		pal[100] != "#ff0000" || pal[17] != "#00005f" || !slices.Equal(p.P3, []string{"ansi.0", "ansi.1", "background", "foreground", "palette.100"}) {
		t.Errorf("Paper Ink: %+v, light %q, palette 17 %s and 100 %s", p, prefs.LightThemeID, pal[17], pal[100])
	}
	if n.Name != "Night" || prefs.DarkThemeID != n.ID || n.Background != "#1a1a33" || n.ANSI[2] != "#00ff00" || !slices.Equal(n.P3, []string{"background"}) {
		t.Errorf("Night: %+v, dark %q", n, prefs.DarkThemeID)
	}
	want := []string{"", "", `Import Theme File: "Paper Ink" is not an absolute path: give the whole path, as "$PWD/Paper Ink"`,
		"Import Theme File: the theme lacks a valid colour for its background"}
	if !slices.Equal(errs, want) {
		t.Errorf("errors %q, want %q", errs, want)
	}
}

// TestThemeEditor checks that the theme editor duplicates a theme, turns
// on its generated extended palette and saves it as a custom theme
// chosen for its appearance, and refuses a name another theme has.
func TestThemeEditor(t *testing.T) {
	// given
	// ... Settings open on Themes
	keepPrefs(t)
	t.Cleanup(applyThemes)
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	a.settings.page = "themes"
	st.Frame()

	// when
	// ... the light theme is duplicated, its extended palette turned on, and it is saved; then it is duplicated again, named Default and saved
	click := func(s string) {
		t.Helper()
		if err := st.Click(s); err != nil {
			t.Fatalf("%v; texts %q", err, st.Texts())
		}
		st.Frame()
	}
	click("Duplicate…")
	title := shows(st, "New Theme")
	r, _ := st.Find("Colors")
	st.Scroll(r.X, r.Y, 0, -2000)
	st.Frame()
	click("Turn On Extended Palette")
	click("Save")
	saved := slices.Clone(prefs.CustomThemes)
	click("Duplicate…")
	a.settings.editing.t.Name = "Default"
	click("Save")

	// then
	// ... the first saved, generated and chosen for light; the second refused
	if !title || len(saved) != 1 || saved[0].Name != "Default Copy" || !saved[0].PaletteGenerate || prefs.LightThemeID != saved[0].ID ||
		saved[0].palette()[16] == "#000000" || !shows(st, "Another theme is called Default.") || len(prefs.CustomThemes) != 1 {
		t.Errorf("title shown %v; saved %+v, light %q; texts %q", title, saved, prefs.LightThemeID, st.Texts())
	}
}

// TestBadCustomTheme checks that a custom theme of settings.json whose
// colours are not colours is dropped as the settings load, not drawn.
func TestBadCustomTheme(t *testing.T) {
	// given
	// ... settings.json with a good custom theme, chosen for dark, and one with a colour that is none
	keepPrefs(t)
	t.Cleanup(applyThemes)
	serverDir(t)
	good, bad := defaultDark, defaultDark
	good.ID, good.Name, bad.ID, bad.Name = "good", "Good", "bad", "Bad"
	bad.ANSI[3] = "#nothex"
	b, _ := json.Marshal(map[string]any{"customThemes": []theme{good, bad}, "darkThemeID": "good"})
	os.WriteFile(settingsPath(), b, 0o600)

	// when
	// ... the settings load
	loadSettings()

	// then
	// ... only the good theme is left, and dark terminals take it
	if len(prefs.CustomThemes) != 1 || prefs.CustomThemes[0].ID != "good" || darkTerm.Background != ui.Hex(good.Background) {
		t.Errorf("custom themes %+v", prefs.CustomThemes)
	}
}
