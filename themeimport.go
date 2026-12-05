package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/egoist/mygo"
	"go.mitchellh.com/libghostty"
)

// Import Theme File reads a Ghostty theme or an iTerm colour file into a
// custom theme and chooses it for the appearance its background suits,
// as Rex's does.

// ghosttyThemesDir is where the file panel opens: the themes Ghostty's
// app ships, as Rex's panel opens (inferred from its binary).
const ghosttyThemesDir = "/Applications/Ghostty.app/Contents/Resources/ghostty/themes"

// importTheme imports the theme file at path, which must be absolute: the
// app cannot know the directory a command ran in.
func (s *shared) importTheme(path string) (theme, error) {
	if !filepath.IsAbs(path) {
		return theme{}, fmt.Errorf("%q is not an absolute path: give the whole path, as \"$PWD/%s\"", path, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return theme{}, fmt.Errorf("the theme file could not be read: %w", err)
	}
	t, err := parseThemeFile(data)
	if err != nil {
		return theme{}, err
	}
	// The file's name, which for a Ghostty theme may hold dots, names it.
	name := filepath.Base(path)
	if ext := filepath.Ext(name); ext == ".itermcolors" || ext == ".conf" {
		name = strings.TrimSuffix(name, ext)
	}
	t.ID, t.Name = newThemeID(), freeName(cmp.Or(strings.TrimSpace(name), "Imported Theme"))
	prefs.CustomThemes = append(prefs.CustomThemes, t)
	s.chooseTheme(t, t.dark())
	return t, nil
}

// nameTaken reports whether a theme other than the one of ID has the
// name, in any case.
func nameTaken(name, id string) bool {
	same := func(t theme) bool { return t.ID != id && strings.EqualFold(t.Name, name) }
	return strings.EqualFold(name, defaultLight.Name) || slices.ContainsFunc(prefs.CustomThemes, same) || slices.ContainsFunc(builtIns(), same)
}

// freeName is name, or with the first number after it no theme has.
func freeName(name string) string {
	for n, try := 2, name; ; n, try = n+1, fmt.Sprintf("%s %d", name, n) {
		if !nameTaken(try, "") {
			return try
		}
	}
}

// parseThemeFile reads an iTerm colour file, a property list, or else a
// Ghostty theme.
func parseThemeFile(data []byte) (theme, error) {
	switch {
	case bytes.HasPrefix(data, []byte("bplist")):
		// shortcut: binary property lists are refused; read them if iTerm
		// files saved so turn up.
		return theme{}, errors.New("the iTerm colour file is a binary property list: save it from iTerm again, as XML")
	case bytes.Contains(data[:min(len(data), 512)], []byte("<plist")):
		return parseITermTheme(data)
	case !utf8.Valid(data):
		return theme{}, errors.New("the file is neither a Ghostty theme, which is UTF-8 text, nor an iTerm colour file")
	}
	return parseGhosttyTheme(data)
}

// complete checks that a theme read has a background and a foreground,
// and gives it the Default's colours of programs it lacks.
func (t *theme) complete(set map[string]bool) error {
	var missing []string
	for _, k := range []string{"background", "foreground"} {
		if !set[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the theme lacks a valid colour for its %s", strings.Join(missing, " and "))
	}
	def := defaultTheme(t.dark())
	for i := range t.ANSI {
		if t.ANSI[i] == "" {
			t.ANSI[i] = def.ANSI[i]
		}
	}
	return nil
}

// field is where a theme keeps the colour of a key of Ghostty's or a
// name of Rex's.
func (t *theme) field(key string) *string {
	switch key {
	case "background":
		return &t.Background
	case "foreground":
		return &t.Foreground
	case "cursor-color", "cursor":
		return &t.Cursor
	case "cursor-text", "cursorText":
		return &t.CursorText
	case "selection-background", "selectionBackground":
		return &t.SelectionBackground
	case "selection-foreground", "selectionForeground":
		return &t.SelectionForeground
	}
	return nil
}

// rexName is Rex's name of a colour of Ghostty's key.
var rexName = map[string]string{"background": "background", "foreground": "foreground", "cursor-color": "cursor", "cursor-text": "cursorText",
	"selection-background": "selectionBackground", "selection-foreground": "selectionForeground"}

// parseGhosttyTheme reads a theme in Ghostty's configuration's lines.
// Colours a theme leaves out, or that Ghostty takes from the cell, it
// leaves to the terminal; colours 16 to 255 it sets are kept over the
// palette Ghostty would show with them: generated, with palette-generate,
// or else xterm's.
func parseGhosttyTheme(data []byte) (theme, error) {
	var t theme
	set := map[string]bool{}
	overrides := map[int]string{}
	p3 := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, value, ok := strings.Cut(line, "=")
		if !ok || line[0] == '#' {
			continue
		}
		key, value = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"`)
		switch key {
		case "palette":
			i, c, err := libghostty.ParsePaletteEntry(value)
			if err != nil {
				continue // as Rex, a malformed entry is skipped
			}
			if i < 16 {
				t.ANSI[i], set["ansi."+strconv.Itoa(int(i))] = hexRGB(c), true
			} else {
				overrides[int(i)] = hexRGB(c)
			}
		case "palette-generate":
			t.PaletteGenerate = value == "true"
		case "palette-harmonious":
			t.PaletteHarmonious = value == "true"
		case "window-colorspace":
			p3 = value == "display-p3"
		default:
			f := t.field(key)
			if f == nil || rexName[key] == "" {
				continue
			}
			c, err := libghostty.ParseColor(value)
			if err != nil {
				continue // cell-foreground, cell-background or not a colour
			}
			*f, set[rexName[key]] = hexRGB(c), true
		}
	}
	if err := t.complete(set); err != nil {
		return theme{}, err
	}
	if len(overrides) > 0 {
		if !t.PaletteGenerate {
			// Ghostty shows xterm's colours beside those set: keep them.
			t.PaletteBase = map[int]string{}
			xterm := libghostty.DefaultPalette()
			for i := 16; i < 256; i++ {
				t.PaletteBase[i] = hexRGB(xterm[i])
			}
		}
		t.PaletteGenerate, t.PaletteOverrides = true, overrides
	}
	if p3 {
		for k := range set {
			t.P3 = append(t.P3, k)
		}
		for i := range overrides {
			t.P3 = append(t.P3, "palette."+strconv.Itoa(i))
		}
		slices.Sort(t.P3)
	}
	return t, nil
}

func hexRGB(c libghostty.ColorRGB) string { return fmt.Sprintf("#%02x%02x%02x", c.R, c.G, c.B) }

// plistNode is an element of a property list in XML.
type plistNode struct {
	XMLName xml.Name
	Text    string      `xml:",chardata"`
	Nodes   []plistNode `xml:",any"`
}

// dict is a dictionary's entries by key.
func (n plistNode) dict() map[string]plistNode {
	out := map[string]plistNode{}
	for i := 0; i+1 < len(n.Nodes); i += 2 {
		if n.Nodes[i].XMLName.Local == "key" {
			out[strings.TrimSpace(n.Nodes[i].Text)] = n.Nodes[i+1]
		}
	}
	return out
}

// iTermNames are Rex's names of the colours of iTerm's keys, the 16 of
// programs aside.
var iTermNames = map[string]string{"Background Color": "background", "Foreground Color": "foreground", "Cursor Color": "cursor",
	"Cursor Text Color": "cursorText", "Selection Color": "selectionBackground", "Selected Text Color": "selectionForeground"}

// parseITermTheme reads an iTerm colour file, a property list of colours
// by key, each of red, green and blue components from 0 to 1 in a colour
// space: those in P3 are marked so.
// shortcut: iTerm's (Light) and (Dark) variants of a key are ignored;
// read them if files with only those turn up.
func parseITermTheme(data []byte) (theme, error) {
	var root plistNode
	if err := xml.Unmarshal(data, &root); err != nil || len(root.Nodes) == 0 || root.Nodes[0].XMLName.Local != "dict" {
		return theme{}, errors.New("the file is not an iTerm colour file: it holds no property list of colours")
	}
	var t theme
	set := map[string]bool{}
	for key, v := range root.Nodes[0].dict() {
		name := iTermNames[key]
		var f *string
		if n, ok := strings.CutPrefix(key, "Ansi "); ok {
			i, err := strconv.Atoi(strings.TrimSuffix(n, " Color"))
			if err != nil || i < 0 || i > 15 || !strings.HasSuffix(n, " Color") {
				continue
			}
			name, f = "ansi."+strconv.Itoa(i), &t.ANSI[i]
		} else if name != "" {
			f = t.field(name)
		} else {
			continue
		}
		c := v.dict()
		var rgb [3]uint8
		ok := true
		for j, comp := range []string{"Red Component", "Green Component", "Blue Component"} {
			x, err := strconv.ParseFloat(strings.TrimSpace(c[comp].Text), 64)
			ok = ok && err == nil
			rgb[j] = uint8(math.Round(math.Min(math.Max(x, 0), 1) * 255))
		}
		if !ok {
			continue
		}
		*f, set[name] = fmt.Sprintf("#%02x%02x%02x", rgb[0], rgb[1], rgb[2]), true
		if strings.TrimSpace(c["Color Space"].Text) == "P3" {
			t.P3 = append(t.P3, name)
		}
	}
	slices.Sort(t.P3)
	if err := t.complete(set); err != nil {
		return theme{}, err
	}
	return t, nil
}

// askImportTheme asks for a theme file with the file panel, and imports
// the one chosen.
func (a *App) askImportTheme() {
	dir := ""
	if _, err := os.Stat(ghosttyThemesDir); err == nil {
		dir = ghosttyThemesDir
	}
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: a.win, Title: "Import Theme File", ButtonLabel: "Import",
			Message: "Choose a Ghostty theme or an iTerm colour file.", DefaultPath: dir})
		if err != nil || len(paths) == 0 {
			return
		}
		a.update(func() { a.importThemeFile(paths[0]) })
	}()
}

// importThemeFile imports a theme file, saying what failed.
func (a *App) importThemeFile(path string) {
	t, err := a.importTheme(path)
	if err != nil {
		a.err = "Import Theme File: " + err.Error()
		return
	}
	a.say("Imported "+t.Name, "")
}
