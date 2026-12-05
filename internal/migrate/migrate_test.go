package migrate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testEnv is an Env of a test home with files written into it, by their
// paths in the home.
func testEnv(t *testing.T, files map[string]string) Env {
	home := t.TempDir()
	for name, text := range files {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Env{Home: home, Getenv: func(string) string { return "" }}
}

// TestPrompt checks that the agent is asked to read the files found, and
// no others, and to back up an init.lua that exists before writing it.
func TestPrompt(t *testing.T) {
	// given
	// ... a home with a tmux and a Ghostty configuration, and no Zellij one
	e := testEnv(t, map[string]string{".tmux.conf": "set -g prefix C-a\n", ".config/ghostty/config": "keybind = cmd+t=new_tab\n"})

	// when
	// ... the sources are found, and the prompt written for an init.lua that exists
	sources := Find(e)
	p := Prompt(sources, Target{Config: "/h/.config/rex/init.lua", Exists: true, Rex: "/Apps/GoRex.app/bin/rex", Day: "2026-12-05"})

	// then
	// ... it names tmux's and Ghostty's files, the backup, and the checks against the file
	var names []string
	for _, s := range sources {
		names = append(names, s.Name)
	}
	want := []string{"- tmux: " + filepath.Join(e.Home, ".tmux.conf"), "- Ghostty: " + filepath.Join(e.Home, ".config/ghostty/config"),
		"init.lua.bak-2026-12-05", "REX_CONFIG=/h/.config/rex/init.lua /Apps/GoRex.app/bin/rex config check"}
	if !reflect.DeepEqual(names, []string{"tmux", "Ghostty"}) || strings.Contains(p, "Zellij:") {
		t.Errorf("sources %v, prompt:\n%s", names, p)
	}
	for _, w := range want {
		if !strings.Contains(p, w) {
			t.Errorf("the prompt lacks %q:\n%s", w, p)
		}
	}
}

// TestReadGhostty checks that Ghostty's configuration is read with its
// includes, after the file naming them, and the theme of each mode.
func TestReadGhostty(t *testing.T) {
	// given
	// ... a configuration with a theme pair, colours, fonts and an include
	// that sets the background again and a missing optional one
	e := testEnv(t, map[string]string{
		".config/ghostty/config":           "theme = light:Day Glow,dark:Night Owl\nconfig-file = extra\nconfig-file = ?missing\nbackground = #101010\nfont-family = \"JetBrainsMono NFM\"\nfont-family = Symbols Nerd Font\nfont-size = 14\n",
		".config/ghostty/extra":            "background = #202020\npalette = 1=#ff0000\n",
		".config/ghostty/themes/Night Owl": "background = #011627\nforeground = #d6deeb\n",
	})

	// when
	// ... it is read
	g, err := ReadGhostty(e)

	// then
	// ... the include's lines come after the file's, and each mode has its theme
	want := Ghostty{Files: []string{filepath.Join(e.Home, ".config/ghostty/config"), filepath.Join(e.Home, ".config/ghostty/extra")},
		Theme: "light:Day Glow,dark:Night Owl", Colours: []string{"background = #101010", "background = #202020", "palette = 1=#ff0000"},
		Fonts: []string{"JetBrainsMono NFM", "Symbols Nerd Font"}, FontSize: 14}
	if err != nil || !reflect.DeepEqual(g, want) {
		t.Errorf("read %+v, %v", g, err)
	}
	if g.ThemeName(false) != "Day Glow" || g.ThemeName(true) != "Night Owl" || e.ThemeFile("Night Owl") != filepath.Join(e.Home, ".config/ghostty/themes/Night Owl") {
		t.Errorf("light %q, dark %q, file %q", g.ThemeName(false), g.ThemeName(true), e.ThemeFile("Night Owl"))
	}
}
