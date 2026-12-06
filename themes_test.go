package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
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
	if darkTerm.Background != dracula.Background || lightTerm.Background != ui.Hex(defaultTheme(false).Background) || file["darkThemeID"] != "Dracula" ||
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
	if len(rexBuiltIns()) == 0 {
		t.Skip("no Rex.app installed, whose themes are the built-in ones")
	}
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

// TestRexThemes checks that the themes Rex's app ships, read from its
// themes.json where Rex is installed, are built-in themes to choose, by
// Rex's IDs, with their colours.
func TestRexThemes(t *testing.T) {
	// given
	// ... a themes.json in the shape of Rex's with one dark theme, and the app shown dark
	keepPrefs(t)
	t.Cleanup(applyThemes)
	file := filepath.Join(t.TempDir(), "themes.json")
	ansi := `["#101010","#c04040","#40c040","#c0c040","#4040c0","#c040c0","#40c0c0","#c0c0c0","#404040","#e06060","#60e060","#e0e060","#6060e0","#e060e0","#60e0e0","#f0f0f0"]`
	data := `[{"id":"test-harbour","name":"Test Harbour","appearance":"dark","source":{"background":"#081218","foreground":"#c8d8e0","cursor":"#40e0c0","ansi":` + ansi + `,"paletteGenerate":true,"paletteHarmonious":false,"paletteBase":{},"paletteOverrides":{"100":"#123456"}},"palette":{},"semantic":{}}]`
	if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	was := rexBuiltIns
	rexBuiltIns = sync.OnceValue(func() []theme { return readRexThemes(file) })
	t.Cleanup(func() { rexBuiltIns = was })
	a, tt := newTestApp(t)
	tt.SetDark(true)
	tt.Frame()

	// when
	// ... Change Theme… runs with "test harbour"
	run(a, "client.theme.change", map[string]any{"name": "test harbour"})

	// then
	// ... the dark theme is Rex's, by its ID, with its colours
	th, ok := themeByID(prefs.DarkThemeID)
	if prefs.DarkThemeID != "test-harbour" || !ok || th.Background != "#081218" || th.ANSI[9] != "#e06060" || !th.PaletteGenerate || th.PaletteOverrides[100] != "#123456" {
		t.Errorf("dark %q, theme %+v, error %q", prefs.DarkThemeID, th, a.err)
	}
}

// TestGhosttyThemeGroup checks that Ghostty's themes come after Rex's
// built-in ones, in a group of their own, as the user chose.
func TestGhosttyThemeGroup(t *testing.T) {
	// given
	// ... a themes.json in the shape of Rex's with one dark theme
	keepPrefs(t)
	file := filepath.Join(t.TempDir(), "themes.json")
	data := `[{"id":"test-harbour","name":"Test Harbour","source":{"background":"#081218","foreground":"#c8d8e0","ansi":["#101010","#c04040","#40c040","#c0c040","#4040c0","#c040c0","#40c0c0","#c0c0c0","#404040","#e06060","#60e060","#e0e060","#6060e0","#e060e0","#60e0e0","#f0f0f0"]}}]`
	if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	was := rexBuiltIns
	rexBuiltIns = sync.OnceValue(func() []theme { return readRexThemes(file) })
	t.Cleanup(func() { rexBuiltIns = was })

	// when
	// ... the dark themes are grouped
	groups := themeChoices(true)

	// then
	// ... Built-in holds Rex's alone, and the last group, Ghostty's, holds Dracula
	last := groups[len(groups)-1]
	builtIn := slices.IndexFunc(groups, func(g themeGroup) bool { return g.title == "Built-in themes" })
	named := func(g themeGroup, id string) bool { return slices.ContainsFunc(g.themes, func(t theme) bool { return t.ID == id }) }
	if last.title != "Ghostty themes" || !named(last, "Dracula") || builtIn < 0 || len(groups[builtIn].themes) != 1 || !named(groups[builtIn], "test-harbour") {
		t.Errorf("groups %v", groups)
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
	if p.Name != "Paper Ink" || prefs.LightThemeID != p.ID || p.ANSI[1] != "#aa2222" || p.ANSI[4] != defaultTheme(false).ANSI[4] || p.Cursor != "" ||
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
	// ... Settings open on Themes, without Rex's themes, the Default GoRex's own
	keepPrefs(t)
	t.Cleanup(applyThemes)
	was := rexBuiltIns
	rexBuiltIns = sync.OnceValue(func() []theme { return nil })
	t.Cleanup(func() { rexBuiltIns = was })
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	a.settings.page = "themes"
	st.Frame()

	// when
	// ... the light theme is duplicated from its card's menu, its extended palette turned on, and it is saved; then it is duplicated again, named Default and saved
	click := func(s string) {
		t.Helper()
		if err := st.Click(s); err != nil {
			t.Fatalf("%v; texts %q", err, st.Texts())
		}
		st.Frame()
	}
	// The Default card is under its group's heading, the first "Default".
	duplicate := func() {
		t.Helper()
		h, _ := st.Find("Default")
		st.RightClickAt(h.X-4+themeCardW/2, h.Y+h.H+6+themeCardH/2)
		if err := st.ChooseMenuItem("Duplicate…"); err != nil {
			t.Fatalf("%v; menu %q", err, st.Menu())
		}
		st.Frame()
	}
	duplicate()
	title := shows(st, "New Theme")
	r, _ := st.Find("Colors")
	st.Scroll(r.X, r.Y, 0, -2000)
	st.Frame()
	click("Turn On Extended Palette")
	click("Save")
	saved := slices.Clone(prefs.CustomThemes)
	duplicate()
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

// TestRexDefaultThemes checks that, where Rex is installed, the Default
// themes are Rex's Merino Light and Merino Dark, as Rex's Settings list
// Merino Light under Default, and not among the built-in ones too, and
// that without Rex they are GoRex's own.
func TestRexDefaultThemes(t *testing.T) {
	// given
	// ... a themes.json in the shape of Rex's with Merino Light, Merino Dark and another light theme
	keepPrefs(t)
	t.Cleanup(applyThemes)
	file := filepath.Join(t.TempDir(), "themes.json")
	ansi := `["#101010","#c04040","#40c040","#c0c040","#4040c0","#c040c0","#40c0c0","#c0c0c0","#404040","#e06060","#60e060","#e0e060","#6060e0","#e060e0","#60e0e0","#f0f0f0"]`
	entry := func(id, name, bg, fg string) string {
		return `{"id":"` + id + `","name":"` + name + `","source":{"background":"` + bg + `","foreground":"` + fg + `","ansi":` + ansi + `}}`
	}
	data := "[" + entry("merino-light", "Merino Light", "#ffffff", "#1f2328") + "," + entry("merino-dark", "Merino Dark", "#0d1117", "#e6edf3") + "," +
		entry("alpine-milk", "Alpine Milk", "#fafafa", "#333940") + "]"
	if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	was := rexBuiltIns
	t.Cleanup(func() { rexBuiltIns = was })

	// when
	// ... the themes are Rex's, then there are none of Rex's
	rexBuiltIns = sync.OnceValue(func() []theme { return readRexThemes(file) })
	light, dark, choices := themeOf(false), themeOf(true), themeChoices(false)
	rexBuiltIns = sync.OnceValue(func() []theme { return nil })
	ownLight := themeOf(false)

	// then
	// ... Default is Merino Light and Dark, listed once, and GoRex's own without Rex
	builtIn := slices.IndexFunc(choices[2].themes, func(th theme) bool { return th.ID == "merino-light" })
	if light.ID != "merino-light" || dark.ID != "merino-dark" || choices[1].themes[0].ID != "merino-light" || builtIn >= 0 ||
		len(choices[2].themes) == 0 || ownLight.Background != defaultLight.Background {
		t.Errorf("light %q, dark %q, choices %+v, without Rex %q", light.ID, dark.ID, choices, ownLight.Name)
	}
}

// TestThemeCards checks that the Themes page shows each mode's themes as
// Rex's cards under Custom, Default and Built-in, the chosen one ringed
// in its theme's accent, the mode the window shows marked Active, Import
// as Rex's one row; that a click on a card chooses its theme, and that a
// custom card's menu edits it.
func TestThemeCards(t *testing.T) {
	// given
	// ... Rex's Merino Light and Dark and Alpine Milk, no Ghostty themes, a dark custom theme, and Settings open dark on Themes
	keepPrefs(t)
	t.Cleanup(applyThemes)
	file := filepath.Join(t.TempDir(), "themes.json")
	ansi := `["#101010","#c04040","#40c040","#c0c040","#4040c0","#c040c0","#40c0c0","#c0c0c0","#404040","#e06060","#60e060","#e0e060","#6060e0","#e060e0","#60e0e0","#f0f0f0"]`
	entry := func(id, name, bg, fg, accent string) string {
		return `{"id":"` + id + `","name":"` + name + `","source":{"background":"` + bg + `","foreground":"` + fg + `","ansi":` + ansi +
			`},"semantic":{"accent":{"red":` + accent + `,"green":0,"blue":0,"alpha":1}}}`
	}
	data := "[" + entry("merino-light", "Merino Light", "#ffffff", "#1f2328", "1") + "," + entry("merino-dark", "Merino Dark", "#0d1117", "#e6edf3", "1") + "," +
		entry("alpine-milk", "Alpine Milk", "#fafafa", "#333940", "0") + "]"
	if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	rex, ghostty := rexBuiltIns, ghosttyBuiltIns
	rexBuiltIns = sync.OnceValue(func() []theme { return readRexThemes(file) })
	ghosttyBuiltIns = sync.OnceValue(func() []theme { return nil })
	t.Cleanup(func() { rexBuiltIns, ghosttyBuiltIns = rex, ghostty })
	mine := defaultDark
	mine.ID, mine.Name = "mine", "Mine"
	prefs.CustomThemes = []theme{mine}
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	st.SetDark(true)
	a.settings.page = "themes"
	st.Frame()
	st.Frame()
	texts := st.Texts()
	r, _ := st.Find("Merino Light")
	ring := st.Image().RGBAAt(int(r.X+r.W/2-themeCardW/2-2), int(r.Y-themeCardGap-themeCardH/2))

	// when
	// ... Alpine Milk's card is clicked, then Mine's card's menu shown and Edit… chosen
	clicked := st.Click("Alpine Milk")
	st.Frame()
	menuErr := st.RightClick("Mine")
	menu := st.Menu()
	chose := st.ChooseMenuItem("Edit…")
	st.Frame()

	// then
	// ... the headings are Rex's, Merino Light's card is ringed in its red accent, Alpine Milk is chosen for light, and Mine is in the editor
	for _, s := range []string{"Light Mode", "Dark Mode", "— Active", "New", "Custom", "Default", "Built-in", "Merino Dark", "Use extended theme palette",
		"Import Theme", "Import a Ghostty or iTerm theme file", "Themes are matched to an appearance based on their background color.", "Import"} {
		if !slices.Contains(texts, s) {
			t.Errorf("no %q in %q", s, texts)
		}
	}
	if slices.Contains(texts, "Light theme") || slices.Contains(texts, "Duplicate…") {
		t.Errorf("the old controls show: %q", texts)
	}
	if ring.R < 200 || ring.G > 60 {
		t.Errorf("ring %v, want the accent red", ring)
	}
	if clicked != nil || prefs.LightThemeID != "alpine-milk" || menuErr != nil || !slices.Equal(menu, []string{"Edit…", "Duplicate…", "Delete…"}) ||
		chose != nil || !a.settings.editorOpen || a.settings.editing.t.ID != "mine" {
		t.Errorf("click %v, light %q; menu %q (%v), choose %v, editing %v", clicked, prefs.LightThemeID, menu, menuErr, chose, a.settings.editing)
	}
}
