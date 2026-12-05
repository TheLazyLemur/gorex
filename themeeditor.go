package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// themeDraft is a theme the editor changes: new, a copy, or a custom
// theme, which Save keeps and chooses for the appearance it was opened
// from, as Rex's editor does.
type themeDraft struct {
	t, start theme
	dark     bool
	// isNew is a theme not among the custom ones yet.
	isNew bool
	// extended shows colours 16 to 255, and err what Save refused.
	extended bool
	err      string
	// asking is the question the editor asks before it closes.
	asking bool
}

// themeControls are a Light or Dark Mode theme's: the theme chosen, and
// the buttons that make, copy, change and delete themes.
func (w *settingsWindow) themeControls(c *ui.Context, k *colors, st *setting, dark bool) {
	cur := themeOf(dark)
	custom := slices.ContainsFunc(prefs.CustomThemes, func(t theme) bool { return t.ID == cur.ID })
	mode := map[bool]string{false: "Light", true: "Dark"}[dark]
	ui.Column(c).Gap(8).AlignItems(ui.End).Children(func() {
		var names []string
		for _, g := range themeChoices(dark) {
			for _, t := range g.themes {
				names = append(names, t.Name)
			}
		}
		sel := cur.Name
		if ui.Combobox(c, &sel, slices.Compact(names)).Width(220).Label(mode + " theme").Changed() {
			w.apply(st, sel)
		}
		ui.Row(c).Gap(6).Children(func() {
			if ui.Button(c, "New…").Tooltip("A new " + strings.ToLower(mode) + " theme, from this one's colours").Clicked() {
				t := cur
				t.ID, t.Name = "", "Untitled "+mode+" Theme"
				w.edit(t, dark, true)
			}
			if ui.Button(c, "Duplicate…").Clicked() {
				t := cur
				t.ID, t.Name = "", freeName(cur.Name+" Copy")
				w.edit(t, dark, true)
			}
			if ui.Button(c, "Edit…").Disabled(!custom).Tooltip("Only custom themes change: duplicate another to change it").Clicked() {
				w.edit(cur, dark, false)
			}
			if ui.Button(c, "Delete…").Disabled(!custom).Clicked() {
				w.askDeleteTheme(cur)
			}
		})
	})
}

// importControl imports a theme file chosen in the file panel.
func (w *settingsWindow) importControl(c *ui.Context, k *colors) {
	if ui.Button(c, "Import…").Disabled(w.app() == nil).Clicked() {
		w.app().askImportTheme()
	}
}

// edit opens the theme editor on a theme.
func (w *settingsWindow) edit(t theme, dark, isNew bool) {
	t.PaletteBase, t.PaletteOverrides, t.P3 = maps.Clone(t.PaletteBase), maps.Clone(t.PaletteOverrides), slices.Clone(t.P3)
	w.editing = &themeDraft{t: t, start: t, dark: dark, isNew: isNew}
	w.editorOpen = true
}

// askDeleteTheme deletes a custom theme once the user agrees.
func (w *settingsWindow) askDeleteTheme(t theme) {
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{Parent: w.win, Type: mygo.MessageWarning,
			Message: fmt.Sprintf("Delete the theme %s?", t.Name),
			Detail:  "An appearance that uses it goes back to the Default theme.",
			Buttons: []string{"Delete", "Cancel"}})
		if err == nil && res.Button == 0 {
			w.update(func() { w.s.deleteTheme(t.ID) })
		}
	}()
}

// deleteTheme deletes a custom theme, an appearance that used it going
// back to Default.
func (s *shared) deleteTheme(id string) {
	prefs.CustomThemes = slices.DeleteFunc(prefs.CustomThemes, func(t theme) bool { return t.ID == id })
	s.themesChanged()
}

// saveTheme keeps the draft among the custom themes and chooses it, or
// says why not.
func (w *settingsWindow) saveTheme() {
	d := w.editing
	d.t.Name = strings.TrimSpace(d.t.Name)
	switch {
	case d.t.Name == "":
		d.err = "Name the theme."
		return
	case nameTaken(d.t.Name, d.t.ID):
		d.err = "Another theme is called " + d.t.Name + "."
		return
	}
	if d.isNew {
		d.t.ID = newThemeID()
		prefs.CustomThemes = append(prefs.CustomThemes, d.t)
	} else {
		prefs.CustomThemes[slices.IndexFunc(prefs.CustomThemes, func(t theme) bool { return t.ID == d.t.ID })] = d.t
	}
	w.s.chooseTheme(d.t, d.dark)
	w.editing, w.editorOpen = nil, false
}

// dirty reports whether the draft has changes not saved.
func (d *themeDraft) dirty() bool {
	return d.isNew || fmt.Sprint(d.t) != fmt.Sprint(d.start)
}

// themeEditor draws the theme editor over the Settings window: the name,
// the colours, the 16 of programs, and the extended palette.
func (w *settingsWindow) themeEditor(c *ui.Context, k *colors) {
	d := w.editing
	if d == nil {
		return
	}
	was := w.editorOpen
	ui.DialogBase(c, &w.editorOpen, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop)
		panel.Width(640).Height(560).Radius(14).Background(k.panel).Border(1, k.panelBorder).Clip()
		ui.Scroll(c).MinHeight(0).Grow(1).Children(func() {
			ui.Column(c).Padding(18, 20).Gap(10).Children(func() {
				head := "Edit Theme"
				if d.isNew {
					head = "New Theme"
				}
				ui.Text(c, head).FontSize(17).FontWeight(650).TextColor(k.text)
				if ui.TextInput(c, &d.t.Name).Placeholder("Theme name").Label("Theme name").Changed() {
					d.err = ""
				}
				if d.err != "" {
					ui.Text(c, d.err).FontSize(12).TextColor(k.failed)
				}
				w.editorColours(c, k, d)
				w.editorExtended(c, k, d)
			})
		})
		ui.Row(c).Padding(12, 20).Gap(8).BorderWidth(1, 0, 0, 0).BorderColor(k.panelBorder).Children(func() {
			if ui.Button(c, "Revert").Disabled(!d.dirty() || d.isNew).Tooltip("Back to the theme as it was opened").Clicked() {
				w.edit(d.start, d.dark, d.isNew)
			}
			ui.Spacer(c)
			if ui.Button(c, "Cancel").Clicked() {
				w.editorOpen = false
			}
			if ui.Button(c, "Save").Clicked() {
				w.saveTheme()
			}
		})
	})
	if was && !w.editorOpen && w.editing != nil {
		w.closeEditor()
	}
}

// closeEditor closes the editor, asking first when that loses changes.
func (w *settingsWindow) closeEditor() {
	d := w.editing
	if !d.dirty() || w.win == nil {
		w.editing = nil
		return
	}
	w.editorOpen = true
	if d.asking {
		return
	}
	d.asking = true
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{Parent: w.win, Type: mygo.MessageWarning,
			Message: "Discard the changes to this theme?", Detail: "The theme stays as it was last saved.",
			Buttons: []string{"Discard", "Keep Editing"}})
		w.update(func() {
			d.asking = false
			if err == nil && res.Button == 0 && w.editing == d {
				w.editing, w.editorOpen = nil, false
			}
		})
	}()
}

// themeColour is a colour of a theme the editor shows: its name in the
// theme, as P3 marks it, its label and where it is kept.
type themeColour struct {
	name, label string
	v           *string
}

// editorColours are the theme's colours and the 16 of programs, each
// marked when its file gave it in Display P3.
func (w *settingsWindow) editorColours(c *ui.Context, k *colors, d *themeDraft) {
	t := &d.t
	base := []themeColour{{"background", "Background", &t.Background}, {"foreground", "Foreground", &t.Foreground},
		{"cursor", "Cursor", &t.Cursor}, {"cursorText", "Cursor text", &t.CursorText},
		{"selectionBackground", "Selection background", &t.SelectionBackground}, {"selectionForeground", "Selection text", &t.SelectionForeground}}
	ansi := func(from int) []themeColour {
		var out []themeColour
		for i := from; i < from+8; i++ {
			out = append(out, themeColour{"ansi." + strconv.Itoa(i), strconv.Itoa(i), &t.ANSI[i]})
		}
		return out
	}
	for _, g := range []struct {
		head   string
		colors []themeColour
	}{{"Colors", base}, {"ANSI Standard", ansi(0)}, {"ANSI Bright", ansi(8)}} {
		ui.Text(c, g.head).FontSize(13).FontWeight(600).TextColor(k.textMuted).Margin(6, 0, 0, 0)
		ui.Row(c).Wrap().Gap(10).Children(func() {
			for _, tc := range g.colors {
				ui.Column(c.Key(tc.name)).Width(66).Gap(3).AlignItems(ui.Center).Children(func() {
					w.well(c, d, tc.name, tc.label, tc.v)
					label := tc.label
					if slices.Contains(t.P3, tc.name) {
						label += " · P3"
					}
					ui.Text(c, label).FontSize(10.5).TextColor(k.textFaint).Tooltip(map[bool]string{true: "Given in Display P3 by the file it came from"}[slices.Contains(t.P3, tc.name)])
				})
			}
		})
	}
}

// well is a colour well of a theme's colour. A colour picked is sRGB:
// it loses its P3 mark.
func (w *settingsWindow) well(c *ui.Context, d *themeDraft, name, label string, v *string) {
	col := colour(*v, ui.Color{})
	if ui.ColorWell(c, &col).Label(label).Changed() {
		col.A = 255
		*v = hexOf(col)
		d.t.P3 = slices.DeleteFunc(d.t.P3, func(s string) bool { return s == name })
	}
}

// editorExtended is the extended palette: off, xterm's colours; on,
// generated from the theme, automatically or kept, and set colour by
// colour.
func (w *settingsWindow) editorExtended(c *ui.Context, k *colors, d *themeDraft) {
	t := &d.t
	ui.Text(c, "Extended Palette").FontSize(13).FontWeight(600).TextColor(k.textMuted).Margin(6, 0, 0, 0)
	// The switches' labels say what they do, as Rex's do.
	switchRow := func(title, label, help string, v bool, set func(bool)) {
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			ui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, title).FontSize(13).TextColor(k.text)
				ui.Text(c, help).FontSize(11.5).TextColor(k.textFaint)
			})
			if ui.Switch(c, &v).Label(label).Changed() {
				set(v)
			}
		})
	}
	switchRow("Extended palette", map[bool]string{false: "Turn On Extended Palette", true: "Turn Off Extended Palette"}[t.PaletteGenerate], "Colours 16 to 255 come from this theme, generated and then set one by one; off, they are xterm's, as many programs expect.",
		t.PaletteGenerate, func(v bool) { t.PaletteGenerate = v })
	if !t.PaletteGenerate {
		return
	}
	switchRow("Automatically regenerate palette", "Regenerate the palette automatically", "The generated colours follow the theme's background, text and ANSI Standard colours; off, they stay as they are.",
		len(t.PaletteBase) == 0, func(v bool) {
			t.PaletteBase = nil
			if !v {
				t.PaletteBase = keptBase(*t)
			}
		})
	switchRow("Harmonious", "Order generated colours from the background", "The generated colours run from the background's to the text's, not from dark to light.",
		t.PaletteHarmonious, func(v bool) {
			t.PaletteHarmonious = v
			if len(t.PaletteBase) > 0 {
				t.PaletteBase = keptBase(*t)
			}
		})
	ui.Row(c).Gap(8).Children(func() {
		show := map[bool]string{false: "Show extended palette", true: "Hide extended palette"}[d.extended]
		if ui.Button(c, show).Clicked() {
			d.extended = !d.extended
		}
		if len(t.PaletteBase) > 0 && ui.Button(c, "Regenerate Palette").Clicked() {
			t.PaletteBase = keptBase(*t)
		}
		if n := len(t.PaletteOverrides); n > 0 && ui.Button(c, fmt.Sprintf("Reset Overrides (%d)", n)).Clicked() {
			t.PaletteOverrides = nil
		}
	})
	ui.Text(c, "Panes still show xterm's colours 16 to 255: GoRex's terminal view takes 16 colours of a theme until MyGo's can take them all.").FontSize(11.5).TextColor(k.textFaint)
	if !d.extended {
		return
	}
	pal := t.palette()
	// Rows of 20 colours: 12 rows hold the 240.
	for row := 16; row < 256; row += 20 {
		ui.Row(c.Key(row)).Gap(4).Children(func() {
			for i := row; i < row+20; i++ {
				col := ui.Hex(pal[i])
				well := ui.ColorWell(c.Key(i), &col).Label("Color "+strconv.Itoa(i)).Size(22, 22)
				if _, set := t.PaletteOverrides[i]; set {
					well.Border(2, k.text).Tooltip(fmt.Sprintf("%d, set by hand", i))
				} else {
					well.Tooltip(strconv.Itoa(i))
				}
				if well.Changed() {
					if t.PaletteOverrides == nil {
						t.PaletteOverrides = map[int]string{}
					}
					col.A = 255
					t.PaletteOverrides[i] = hexOf(col)
				}
			}
		})
	}
}

// keptBase are the colours 16 to 255 the theme generates now, to keep
// when its colours change.
func keptBase(t theme) map[int]string {
	t.PaletteBase, t.PaletteOverrides = nil, nil
	pal := t.palette()
	out := map[int]string{}
	for i := 16; i < 256; i++ {
		out[i] = pal[i]
	}
	return out
}
