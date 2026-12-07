package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"
	"go.mitchellh.com/libghostty"
)

// theme is a terminal theme in the shape Rex's app keeps its custom ones
// (Workspace.customThemes): its colours as #rrggbb, the 16 of programs,
// and how colours 16 to 255 come. With paletteGenerate they are generated
// from the theme, or are paletteBase's, the generated colours kept from
// before, when it has them; paletteOverrides then sets some colour by
// colour. Without, they are xterm's.
type theme struct {
	ID                  string         `json:"id"`
	Name                string         `json:"name"`
	Background          string         `json:"background"`
	Foreground          string         `json:"foreground"`
	Cursor              string         `json:"cursor,omitempty"`
	CursorText          string         `json:"cursorText,omitempty"`
	SelectionBackground string         `json:"selectionBackground,omitempty"`
	SelectionForeground string         `json:"selectionForeground,omitempty"`
	ANSI                [16]string     `json:"ansi"`
	PaletteGenerate     bool           `json:"paletteGenerate"`
	PaletteHarmonious   bool           `json:"paletteHarmonious"`
	PaletteBase         map[int]string `json:"paletteBase,omitempty"`
	PaletteOverrides    map[int]string `json:"paletteOverrides,omitempty"`
	// P3 names the colours ("background", "ansi.1", "palette.100") the
	// theme's file gave in Display P3, whose hex holds the P3 components
	// as Ghostty reads them in P3.
	P3 []string `json:"displayP3Colors,omitempty"`
	// semantic are the interface colours Rex's themes.json gives one of
	// Rex's themes; others derive theirs (chrome.go).
	semantic semantic
}

// defaultLight and defaultDark are GoRex's own themes, the Default of
// each appearance: soft ink on the panes' paper, and the dark kind. They
// leave the selection to the terminal's translucent highlight.
var (
	defaultLight = theme{Name: "Default", Background: "#fbfbfb", Foreground: "#2a2d31", Cursor: "#3a3d42", ANSI: [16]string{
		"#2a2d31", "#c2465a", "#4e8e5f", "#b07a1e", "#2e6fd0", "#9050c8", "#1e8c9c", "#8a8d93",
		"#6e7178", "#d9566b", "#5ba671", "#c89026", "#4a8fe0", "#a56bd8", "#2ba2b3", "#b5b8be"}}
	defaultDark = theme{Name: "Default", Background: "#1e1e22", Foreground: "#e6e6ea", Cursor: "#e6e6ea", ANSI: [16]string{
		"#3a3a40", "#ff6b7f", "#7bd88f", "#e5c07b", "#6cb2ff", "#c792ea", "#56d4dd", "#d0d0d6",
		"#6e6e78", "#ff8c9c", "#9be8a8", "#f2d28a", "#8ec5ff", "#d7a8f2", "#7fe3ea", "#ffffff"}}
)

// The terminals' colours, of the themes chosen for light and dark.
var lightTerm, darkTerm = defaultTheme(false).term(false), defaultTheme(true).term(false)

// builtIns are the built-in themes: Rex's, where Rex is installed, then
// Ghostty's.
func builtIns() []theme { return slices.Concat(rexBuiltIns(), ghosttyBuiltIns()) }

// rexThemesFile is where Rex's app keeps the themes it ships. They are
// Superlogical's design, so GoRex reads them from an installed Rex and
// never carries a copy (the user's decision, 5 Dec 2026).
const rexThemesFile = "/Applications/Rex.app/Contents/Resources/SuperUI_SuperDesignTokens.bundle/Contents/Resources/themes.json"

// rexBuiltIns are the themes Rex's app ships, none without Rex.
var rexBuiltIns = sync.OnceValue(func() []theme { return readRexThemes(rexThemesFile) })

// readRexThemes reads a themes.json of Rex's app: a list of themes by
// ID and name whose source has the colours in the shape of a custom
// theme's.
// shortcut: a source's displayP3 values are left out, its sRGB hex used; read them if a theme's P3 matters.
func readRexThemes(path string) []theme {
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Rex's themes: %v", err)
		}
		return nil
	}
	var list []struct {
		ID       string              `json:"id"`
		Name     string              `json:"name"`
		Source   theme               `json:"source"`
		Semantic map[string]p3Colour `json:"semantic"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("Rex's themes: %v", err)
		return nil
	}
	out := make([]theme, 0, len(list))
	for _, t := range list {
		if t.ID == "" || t.Name == "" || t.Source.Background == "" {
			continue
		}
		th := t.Source
		th.ID, th.Name, th.P3 = t.ID, t.Name, nil
		if len(t.Semantic) > 0 {
			th.semantic = semantic{}
			for role, c := range t.Semantic {
				th.semantic[role] = c.color()
			}
		}
		out = append(out, th)
	}
	return out
}

// ghosttyBuiltIns are the themes Ghostty ships, which MyGo's terminal
// carries, by name, which is their ID.
// shortcut: MyGo lists the Ghostty theme files of the account's
// ~/.config/ghostty/themes among them; split them out if it matters.
var ghosttyBuiltIns = sync.OnceValue(func() []theme {
	var out []theme
	for _, name := range terminal.GhosttyThemes() {
		th, err := terminal.GhosttyTheme(name)
		if err != nil {
			continue
		}
		t := theme{ID: name, Name: name, Background: hexOf(th.Background), Foreground: hexOf(th.Foreground),
			Cursor: hexOf(th.Cursor), CursorText: hexOf(th.CursorText), SelectionBackground: hexOf(th.Selection), SelectionForeground: hexOf(th.SelectionText)}
		for i, c := range th.Palette {
			t.ANSI[i] = hexOf(c)
		}
		out = append(out, t)
	}
	return out
})

// hexOf is a colour as #rrggbb, "" for none.
func hexOf(c ui.Color) string {
	if c == (ui.Color{}) {
		return ""
	}
	return fmt.Sprintf("#%02x%02x%02x", c.R, c.G, c.B)
}

// colour is a theme's colour, its fallback when it has none.
func colour(s string, or ui.Color) ui.Color {
	if s == "" {
		return or
	}
	return ui.Hex(s)
}

// dark reports whether the theme's background is dark, which is the
// appearance it suits.
func (t theme) dark() bool {
	b := ui.Hex(t.Background)
	return 299*int(b.R)+587*int(b.G)+114*int(b.B) < 128*1000
}

// term is the theme as the terminals take it: with its colours 16 to 255
// when extended, else xterm's.
func (t theme) term(extended bool) *terminal.Theme {
	sel := ui.RGBA(46, 111, 208, 0.2)
	if t.dark() {
		sel = ui.RGBA(108, 178, 255, 0.28)
	}
	fg := ui.Hex(t.Foreground)
	th := &terminal.Theme{Foreground: fg, Background: ui.Hex(t.Background), Cursor: colour(t.Cursor, fg), CursorText: colour(t.CursorText, ui.Color{}),
		Selection: colour(t.SelectionBackground, sel), SelectionText: colour(t.SelectionForeground, ui.Color{})}
	for i, s := range t.ANSI {
		th.Palette[i] = ui.Hex(s)
	}
	if extended {
		pal := t.palette()
		for _, s := range pal[16:] {
			th.Extended = append(th.Extended, ui.Hex(s))
		}
	}
	return th
}

// rgb is a colour as libghostty takes it.
func rgb(s string) libghostty.ColorRGB {
	c := ui.Hex(s)
	return libghostty.ColorRGB{R: c.R, G: c.G, B: c.B}
}

// generated are the 256 colours the theme generates, its own 16 first,
// xterm's for colours 16 to 255 when it generates none.
func (t theme) generated() libghostty.Palette {
	pal := libghostty.DefaultPalette()
	for i, s := range t.ANSI {
		pal[i] = rgb(s)
	}
	if !t.PaletteGenerate {
		return pal
	}
	return libghostty.GeneratePalette(&pal, nil, rgb(t.Background), rgb(t.Foreground), t.PaletteHarmonious)
}

// palette are the theme's 256 colours as #rrggbb: generated, or the base
// kept, and the overrides over them.
func (t theme) palette() [256]string {
	var out [256]string
	for i, c := range t.generated() {
		out[i] = fmt.Sprintf("#%02x%02x%02x", c.R, c.G, c.B)
	}
	if t.PaletteGenerate {
		for i, s := range t.PaletteBase {
			out[i] = s
		}
		for i, s := range t.PaletteOverrides {
			out[i] = s
		}
	}
	return out
}

var hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// valid reports whether every colour of the theme is #rrggbb, but those
// it may leave out, and its palette's indices those of colours 16 to 255.
func (t theme) valid() bool {
	ok := func(s string, optional bool) bool { return optional && s == "" || hexColour.MatchString(s) }
	good := ok(t.Background, false) && ok(t.Foreground, false) && ok(t.Cursor, true) && ok(t.CursorText, true) &&
		ok(t.SelectionBackground, true) && ok(t.SelectionForeground, true)
	for _, s := range t.ANSI {
		good = good && ok(s, false)
	}
	for _, m := range []map[int]string{t.PaletteBase, t.PaletteOverrides} {
		for i, s := range m {
			good = good && i >= 16 && i <= 255 && ok(s, false)
		}
	}
	return good
}

// dropBadThemes drops the custom themes of settings.json whose colours
// are not colours, which another program may have written, saying so.
func dropBadThemes() {
	prefs.CustomThemes = slices.DeleteFunc(prefs.CustomThemes, func(t theme) bool {
		if !t.valid() {
			log.Printf("settings.json: dropping the theme %q, whose colours are not all #rrggbb", t.Name)
		}
		return !t.valid()
	})
}

// newThemeID is an ID for a custom theme, 32 letters and digits as
// Rex's.
func newThemeID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// rexDefaults are the IDs of Rex's Default themes, Merino Light and
// Merino Dark: Rex's Settings list Merino Light under Default (seen);
// Merino Dark is inferred.
var rexDefaults = map[bool]string{false: "merino-light", true: "merino-dark"}

// defaultTheme is the Default theme of an appearance: Rex's where Rex is
// installed, else GoRex's own.
func defaultTheme(dark bool) theme {
	if i := slices.IndexFunc(rexBuiltIns(), func(t theme) bool { return t.ID == rexDefaults[dark] }); i >= 0 {
		return rexBuiltIns()[i]
	}
	if dark {
		return defaultDark
	}
	return defaultLight
}

// themeIDOf is where the theme chosen for an appearance is kept.
func themeIDOf(dark bool) *string {
	if dark {
		return &prefs.DarkThemeID
	}
	return &prefs.LightThemeID
}

// themeOf is the theme chosen for an appearance: Default when none is,
// or the one chosen is gone.
func themeOf(dark bool) theme {
	if t, ok := themeByID(*themeIDOf(dark)); ok {
		return t
	}
	return defaultTheme(dark)
}

// themeByID is a custom or built-in theme.
func themeByID(id string) (theme, bool) {
	if id == "" {
		return theme{}, false
	}
	// Not builtIns, which copies every theme: each pane asks on every frame.
	for _, list := range [...][]theme{prefs.CustomThemes, rexBuiltIns(), ghosttyBuiltIns()} {
		if i := slices.IndexFunc(list, func(t theme) bool { return t.ID == id }); i >= 0 {
			return list[i], true
		}
	}
	return theme{}, false
}

// themeGroup is a group of the themes an appearance can choose, under
// Rex's names for them.
type themeGroup struct {
	title  string
	themes []theme
}

// themeChoices are the themes an appearance can choose: the custom ones,
// its Default, Rex's built-in ones of its appearance but Rex's Default,
// listed under Default only, as Rex's Settings list it, then Ghostty's.
// shortcut: built-in themes are matched to an appearance by their
// background (inferred from Rex's import rule); offer every one if
// Rex's picker turns out to.
func themeChoices(dark bool) []themeGroup {
	return []themeGroup{
		{"Custom themes", prefs.CustomThemes},
		{"Default theme", []theme{defaultTheme(dark)}},
		{"Built-in themes", slices.DeleteFunc(slices.Clone(rexBuiltIns()), func(t theme) bool { return t.dark() != dark || t.ID == rexDefaults[dark] })},
		// Rex lists its own alone; Ghostty's follow under a group of their
		// own (the user's choice, 5 Dec 2026).
		{"Ghostty themes", slices.DeleteFunc(slices.Clone(ghosttyBuiltIns()), func(t theme) bool { return t.dark() != dark })},
	}
}

// findTheme is the theme an appearance can choose that text names: by ID
// or name, any case, else the first whose name holds its letters in
// order.
func findTheme(text string, dark bool) (theme, bool) {
	q := strings.ToLower(strings.TrimSpace(text))
	var all []theme
	for _, g := range themeChoices(dark) {
		all = append(all, g.themes...)
	}
	all = append(all, prefs.CustomThemes...) // a custom theme of the other appearance by name
	for _, match := range []func(t theme) bool{
		func(t theme) bool { return t.ID != "" && t.ID == text || strings.ToLower(t.Name) == q },
		func(t theme) bool { return q != "" && fuzzy(strings.ToLower(t.Name), q) },
	} {
		if i := slices.IndexFunc(all, match); i >= 0 {
			return all[i], true
		}
	}
	return theme{}, false
}

// chooseTheme makes a theme the one of an appearance, its terminals
// taking its colours.
func (s *shared) chooseTheme(t theme, dark bool) {
	*themeIDOf(dark) = t.ID
	s.themesChanged()
}

// themesChanged saves the settings and gives every pane, and the server,
// the colours of the themes chosen now.
func (s *shared) themesChanged() {
	saveSettings()
	applyThemesTo(s)
}

// applyThemes makes the terminals' colours those of the themes chosen.
func applyThemes() {
	lightTerm, darkTerm = themeOf(false).term(prefs.LightExtended), themeOf(true).term(prefs.DarkExtended)
}

// extendedSetting is a Themes page's Use Extended Theme Palette of an
// appearance: its theme's colours 16 to 255 in terminals, else xterm's.
// Off by default, inferred: Rex's page does not say.
func extendedSetting(dark bool) *setting {
	mode, title, p := "light", "Light", &prefs.LightExtended
	if dark {
		mode, title, p = "dark", "Dark", &prefs.DarkExtended
	}
	return then(toggle("themes", title+" Mode", "Use extended theme palette", "themes."+mode+".extended_palette", "Use Extended "+title+" Theme Palette",
		"Terminals take the theme's colours 16 to 255; off, xterm's standard ones.", p), applyThemesTo)
}

// themeSetting is a Themes page's setting of the theme of an appearance,
// whose action takes a theme's name or ID.
func themeSetting(dark bool) *setting {
	mode, title := "light", "Light"
	if dark {
		mode, title = "dark", "Dark"
	}
	st := &setting{page: "themes", section: title + " Mode", title: title + " theme", key: "themes." + mode + ".palette", act: title + " Theme", kind: textSetting,
		help: "The colours of terminals while the app is " + mode + ": a custom theme, the Default one, or one Ghostty ships.",
		get:  func() any { return themeOf(dark).Name },
		set: func(s *shared, v any) error {
			t, ok := findTheme(v.(string), dark)
			if !ok {
				return fmt.Errorf("no theme is called %q", v)
			}
			*themeIDOf(dark) = t.ID
			applyThemesTo(s)
			return nil
		}}
	st.wide = true
	st.row = func(w *settingsWindow, c *ui.Context, k *colors) { w.themeCards(c, k, dark) }
	st.heading = func(w *settingsWindow, c *ui.Context, k *colors) { w.themeHeading(c, k, dark) }
	return st
}

// applyThemesTo gives every pane, and the server, the colours of the
// themes chosen now.
func applyThemesTo(s *shared) {
	applyThemes()
	s.eachWindow(func(a *App) {
		for _, t := range a.tabs {
			for _, p := range t.panes() {
				if p.term != nil {
					p.term.SetTheme(lightTerm, darkTerm)
					if a.themed {
						a.setTheme(p, a.dark)
					}
				}
			}
		}
	})
}

// changeTheme chooses the theme a name names for the appearance shown, as
// Change Theme… does, or with none lists the themes to choose from.
func (a *App) changeTheme(args map[string]any) {
	name, _ := args["name"].(string)
	if name == "" {
		a.togglePalette(paletteThemes)
		return
	}
	t, ok := findTheme(name, a.dark)
	if !ok {
		a.err = fmt.Sprintf("Change Theme…: no theme is called %q", name)
		return
	}
	a.chooseTheme(t, a.dark)
}

// themeItems are Change Theme…'s rows: the themes of the appearance
// shown, under Rex's groups.
func (a *App) themeItems(match func(string) bool) []paletteItem {
	var items []paletteItem
	cur := themeOf(a.dark)
	for _, g := range themeChoices(a.dark) {
		for _, t := range g.themes {
			if !match(t.Name) {
				continue
			}
			detail := ""
			if t.ID == cur.ID {
				detail = "chosen"
			}
			items = append(items, paletteItem{title: t.Name, detail: detail, group: g.title, glyph: "command", run: func() { a.chooseTheme(t, a.dark) }})
		}
	}
	return items
}

// importThemeAction imports the theme file a path names, as Import Theme
// File does, or with none asks for one.
func (a *App) importThemeAction(args map[string]any) {
	path, _ := args["path"].(string)
	if path == "" {
		a.askImportTheme()
		return
	}
	a.importThemeFile(path)
}

// switchMode shows the app light or dark, or the other of the two it
// shows, as Switch Appearance Mode does; from menus and the palette it
// switches.
func (a *App) switchMode(args map[string]any) {
	mode, _ := args["mode"].(string)
	if mode == "" || mode == "toggle" {
		mode = map[bool]string{true: "light", false: "dark"}[a.dark]
	}
	if mode != "light" && mode != "dark" {
		a.err = fmt.Sprintf("Switch Appearance Mode: mode %q is none of light, dark and toggle", mode)
		return
	}
	if err := a.change(settingNamed("interface.appearance.scheme"), mode); err != nil {
		a.err = "Switch Appearance Mode: " + err.Error()
	}
}
