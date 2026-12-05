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

// The theme cards' sizes, as measured on Rex's Settings (shot 02-b, at
// one pixel a point): the card, and the space between it and its name.
const themeCardW, themeCardH, themeCardGap = 110, 67, 6

// themeCards are a Light or Dark Mode's themes as Rex's theme cards, in a
// row that scrolls under Rex's groups, Custom, Default and Built-in, the
// chosen one ringed in its theme's accent. A click chooses a card's
// theme; its menu edits, duplicates or deletes it (Rex's card keeps the
// three; their titles are inferred).
func (w *settingsWindow) themeCards(c *ui.Context, k *colors, dark bool) {
	cur := themeOf(dark)
	ring := semanticOf(cur)["accent"]
	ui.ScrollHorizontal(c).Gap(14).Padding(10, 0).Children(func() {
		first := true
		for _, g := range themeChoices(dark) {
			if len(g.themes) == 0 {
				continue
			}
			if !first {
				ui.Divider(c).Margin(22, 0, 26, 0)
			}
			first = false
			ui.Column(c).Gap(6).Children(func() {
				ui.Text(c, strings.Fields(g.title)[0]).FontSize(12).FontWeight(500).TextColor(k.textMuted).Margin(0, 0, 0, 4)
				ui.Row(c).Gap(2).Children(func() {
					for _, t := range g.themes {
						w.themeCard(c, k, t, dark, t.ID == cur.ID, ring)
					}
				})
			})
		}
	})
}

// themeCard is a theme's card: a preview of its colours, Rex's "Aa" in
// its text, the "~/" chip in its selection, a bar in its cursor's colour
// and its colours 0 to 7, with its name under it.
func (w *settingsWindow) themeCard(c *ui.Context, k *colors, t theme, dark, chosen bool, ring ui.Color) {
	custom := slices.ContainsFunc(prefs.CustomThemes, func(x theme) bool { return x.ID == t.ID })
	card := ui.Column(c).Gap(themeCardGap-4).AlignItems(ui.Center).Cursor(ui.CursorPointer).Role(ui.RoleButton)
	if card.Clicked() {
		w.s.chooseTheme(t, dark)
	}
	card.ContextMenu(func(m *ui.Menu) {
		if custom && m.Item("Edit…").Chosen() {
			w.edit(t, dark, false)
		}
		if m.Item("Duplicate…").Chosen() {
			d := t
			d.ID, d.Name = "", freeName(t.Name+" Copy")
			w.edit(d, dark, true)
		}
		if custom && m.Item("Delete…").Chosen() {
			w.askDeleteTheme(t)
		}
	})
	card.Children(func() {
		// The box leaves room for the ring: 3 points and a gap of 1.
		box := ui.Box(c).Size(themeCardW+8, themeCardH+8).Draw(func(p *ui.Painter, r ui.Rect) {
			if chosen {
				p.Stroke(r, ring, 14, 3)
			}
			paintThemeCard(p, ui.Rect{X: r.X + 4, Y: r.Y + 4, W: themeCardW, H: themeCardH}, t)
		})
		if chosen && w.reveal {
			box.ScrollIntoView()
		}
		name := ui.Text(c, t.Name).FontSize(11).TextColor(k.textMuted).NoWrap().Ellipsis("…").MaxWidth(themeCardW + 4)
		if chosen {
			name.FontWeight(700).TextColor(k.text)
		}
	})
}

// paintThemeCard paints a theme's preview in r, laid out as Rex's (shot
// 02-b): "Aa", the "~/" chip and the cursor along the top, the eight
// colours overlapping along the bottom.
func paintThemeCard(p *ui.Painter, r ui.Rect, t theme) {
	bg, fg := ui.Hex(t.Background), ui.Hex(t.Foreground)
	p.Fill(r, bg, 10)
	p.Stroke(r, fg.Alpha(0.1), 10, 1)
	p.RichText(r.X+12, r.Y+12, 40, ui.Span{Text: "Aa", Size: 17, Color: fg})
	chip := ui.Rect{X: r.X + 51, Y: r.Y + 12, W: 26, H: 22}
	p.Fill(chip, colour(t.SelectionBackground, fg.Alpha(0.2)), 5)
	p.RichText(chip.X+5, chip.Y+3, chip.W, ui.Span{Text: "~/", Size: 13, Weight: 700, Color: colour(t.SelectionForeground, fg)})
	p.Fill(ui.Rect{X: r.X + 83, Y: r.Y + 12, W: 11, H: 22}, colour(t.Cursor, fg), 3)
	for i, s := range t.ANSI[:8] {
		dot := ui.Rect{X: r.X + 6 + float32(i)*12, Y: r.Y + r.H - 20, W: 13, H: 13}
		p.Fill(dot, ui.Hex(s), 6.5)
		p.Stroke(ui.Rect{X: dot.X - 1, Y: dot.Y - 1, W: dot.W + 2, H: dot.H + 2}, bg, 7.5, 1.5)
	}
}

// themeHeading is what a Light or Dark Mode's heading holds after its
// name, as Rex's: "— Active" on the mode the window shows, and the
// accent's "⊕ New", which opens the editor on a new theme of the mode
// from its theme's colours.
func (w *settingsWindow) themeHeading(c *ui.Context, k *colors, dark bool) {
	mode := map[bool]string{false: "Light", true: "Dark"}[dark]
	if c.Theme().Dark == dark {
		ui.Text(c, "— Active").FontSize(13).TextColor(k.textFaint)
	}
	ui.Spacer(c)
	link := ui.Row(c).Gap(4).AlignItems(ui.Center).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("New " + mode + " Theme")
	if link.Clicked() {
		t := themeOf(dark)
		t.ID, t.Name = "", "Untitled "+mode+" Theme"
		w.edit(t, dark, true)
	}
	link.Children(func() {
		ui.Icon(c, icon("circle-plus")).Size(13, 13).TextColor(k.working)
		ui.Text(c, "New").FontSize(13).TextColor(k.working)
	})
}

// importControl imports a theme file chosen in the file panel.
func (w *settingsWindow) importControl(c *ui.Context, k *colors) {
	if ui.Button(c, "Import").Disabled(w.app() == nil).Clicked() {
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
	ui.Text(c, "Panes show these colours while Use Extended Theme Palette is on for the appearance; off, xterm's.").FontSize(11.5).TextColor(k.textFaint)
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
