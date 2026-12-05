package migrate

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Ghostty is what Ghostty's configuration sets of its look: its theme,
// the colour lines it sets over the theme, in order, and its fonts.
type Ghostty struct {
	// Files are the files read, includes too.
	Files []string
	// Theme is the theme line's value: a name or a path, or light: and
	// dark: ones.
	Theme   string
	Colours []string
	// Fonts are the font families, the first the font, the rest its
	// fallbacks; FontSize is 0 when none is set.
	Fonts    []string
	FontSize float64
}

// ghosttyAppThemes is where Ghostty's app keeps the themes it ships.
const ghosttyAppThemes = "/Applications/Ghostty.app/Contents/Resources/ghostty/themes"

// colourKeys are the configuration's keys a theme sets.
var colourKeys = map[string]bool{"background": true, "foreground": true, "cursor-color": true, "cursor-text": true,
	"selection-background": true, "selection-foreground": true, "palette": true, "palette-generate": true,
	"palette-harmonious": true, "window-colorspace": true}

// ReadGhostty reads Ghostty's configuration, and the files it includes
// with config-file, as Ghostty does: each include after the file that
// names it, a later line winning. It fails when Ghostty has none.
func ReadGhostty(e Env) (Ghostty, error) {
	var g Ghostty
	var read func(path string, depth int, optional bool) error
	read = func(path string, depth int, optional bool) error {
		if depth > 8 {
			return fmt.Errorf("Ghostty's config-file includes go more than eight deep at %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if optional && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		g.Files = append(g.Files, path)
		var includes []string
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			key, value, ok := strings.Cut(line, "=")
			if !ok || strings.HasPrefix(line, "#") {
				continue
			}
			key, value = strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"`)
			switch {
			case key == "config-file":
				includes = append(includes, value)
			case key == "theme":
				g.Theme = value
			case key == "font-family":
				if value == "" {
					g.Fonts = nil // an empty one starts the list again
				} else {
					g.Fonts = append(g.Fonts, value)
				}
			case key == "font-size":
				if n, err := strconv.ParseFloat(value, 64); err == nil && n > 0 {
					g.FontSize = n
				}
			case colourKeys[key]:
				g.Colours = append(g.Colours, key+" = "+value)
			}
		}
		for _, inc := range includes {
			opt := strings.HasPrefix(inc, "?")
			inc = strings.Trim(strings.TrimPrefix(inc, "?"), `"`)
			if rest, ok := strings.CutPrefix(inc, "~/"); ok {
				inc = filepath.Join(e.Home, rest)
			} else if !filepath.IsAbs(inc) {
				inc = filepath.Join(filepath.Dir(path), inc)
			}
			if err := read(inc, depth+1, opt); err != nil {
				return err
			}
		}
		return nil
	}
	for _, p := range ghosttyFiles(e) {
		if err := read(p, 0, true); err != nil {
			return Ghostty{}, err
		}
	}
	if len(g.Files) == 0 {
		return Ghostty{}, fmt.Errorf("no Ghostty configuration was found in %s", strings.Join(ghosttyFiles(e), ", "))
	}
	return g, nil
}

// ThemeName is the theme Ghostty shows in light or dark mode: the
// light: or dark: one of a pair, else the one theme.
func (g Ghostty) ThemeName(dark bool) string {
	want := map[bool]string{false: "light", true: "dark"}[dark]
	if !strings.Contains(g.Theme, ":") || filepath.IsAbs(g.Theme) {
		return g.Theme
	}
	for _, part := range strings.Split(g.Theme, ",") {
		mode, name, ok := strings.Cut(strings.TrimSpace(part), ":")
		if ok && strings.TrimSpace(mode) == want {
			return strings.TrimSpace(name)
		}
	}
	return ""
}

// ThemeFile is the file of a theme Ghostty names: a path, or a name in
// the user's themes folder, then in those Ghostty's app ships; "" when
// none is there.
func (e Env) ThemeFile(name string) string {
	if name == "" {
		return ""
	}
	try := []string{filepath.Join(e.configHome(), "ghostty", "themes", name), filepath.Join(ghosttyAppThemes, name)}
	if filepath.IsAbs(name) {
		try = []string{name}
	}
	for _, p := range try {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}
