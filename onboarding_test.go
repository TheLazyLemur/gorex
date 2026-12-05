//go:build darwin || linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gorex/internal/rex"
)

// writeHome writes files into the test's home, by their paths in it.
func writeHome(t *testing.T, files map[string]string) {
	t.Helper()
	home, _ := os.UserHomeDir()
	for name, text := range files {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// noAgentDirs keeps the agents' configuration in the test's home.
func noAgentDirs(t *testing.T) {
	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "OPENCODE_CONFIG_DIR", "PI_CODING_AGENT_DIR"} {
		t.Setenv(name, "")
	}
}

// TestOnboarding checks that Open Onboarding Session… shows a session
// whose pane walks through the steps the block keeps, following a step
// another client sets, and that the migration step starts the agent
// chosen right of the walkthrough with a prompt naming the files found.
func TestOnboarding(t *testing.T) {
	// given
	// ... a home with a tmux configuration and Claude Code's folder, and a
	// stand-in for claude that writes its prompt to a file
	keepPrefs(t)
	noAgentDirs(t)
	a, tt := newTestApp(t)
	writeHome(t, map[string]string{".tmux.conf": "set -g prefix C-a\n", ".claude/.keep": ""})
	home, _ := os.UserHomeDir()
	got := filepath.Join(home, "prompt.txt")
	agent := filepath.Join(home, "agent.sh")
	if err := os.WriteFile(agent, []byte("#!/bin/sh\nprintf '%s' \"$1\" > "+got+"\nsleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := agentProgram
	agentProgram = func(string) string { return agent }
	t.Cleanup(func() { agentProgram = saved })
	other, err := rex.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	// when
	// ... it opens, Continue goes to the look, another client sets the
	// migrate step, and Migrate with Claude Code is clicked
	run(a, "client.onboarding", nil)
	tt.Frame()
	walkPane := func() *Pane {
		if t := a.tab(); t != nil && t.Focus != nil && t.Focus.walk != nil {
			return t.Focus
		}
		return nil
	}
	p := walkPane()
	if p == nil {
		t.Fatalf("no walkthrough; texts %q", tt.Texts())
	}
	first := tt.HasText("Get started with GoRex")
	if err := tt.Click("Continue"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	look := tt.HasText("Look and feel") && tt.HasText("Color scheme")
	attached := other.Call("session.attach", map[string]any{"session_id": a.session}, nil)
	setErr := other.Call(rex.OnboardingCreator+".set_step", map[string]any{"session_id": a.session, "block_id": p.Block, "args": map[string]any{"step": "migrate"}}, nil)
	waitFor(t, tt, "the migrate step", func() bool { return tt.HasText("Migrate with Claude Code") })
	if err := tt.Click("Migrate with Claude Code"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	var prompt []byte
	waitFor(t, tt, "the agent's prompt", func() bool {
		prompt, _ = os.ReadFile(got)
		return len(prompt) > 0
	})

	// then
	// ... the session is the onboarding's, its steps went as the block
	// did, and the agent runs right of the walkthrough, asked to migrate
	// tmux's file into the test's init.lua
	panes := a.tab().panes()
	if !first || !look || attached != nil || setErr != nil || len(a.tabs) != 1 || len(panes) != 2 || panes[0] != p || a.tab().Root.Vertical {
		t.Errorf("first step %v, look %v, attach %v, set %v, %d tabs, panes %v", first, look, attached, setErr, len(a.tabs), panes)
	}
	for _, w := range []string{filepath.Join(home, ".tmux.conf"), os.Getenv("REX_CONFIG")} {
		if !strings.Contains(string(prompt), w) {
			t.Errorf("the prompt lacks %q:\n%s", w, prompt)
		}
	}
}

// TestMigrateGhostty checks that the look step takes Ghostty's theme,
// with the colours its configuration sets over it, and its fonts.
func TestMigrateGhostty(t *testing.T) {
	// given
	// ... a Ghostty configuration naming a theme of the user's, setting
	// its background again and two fonts, and the walkthrough on its look
	t.Cleanup(applyThemes) // after keepPrefs puts the settings back
	keepPrefs(t)
	noAgentDirs(t)
	a, tt := newTestApp(t)
	writeHome(t, map[string]string{
		".config/ghostty/config":      "theme = Mine\nbackground = #101010\nfont-family = Iosevka\nfont-family = Symbols Nerd Font\nfont-size = 15\n",
		".config/ghostty/themes/Mine": "background = #fafafa\nforeground = #202020\npalette = 1=#aa0000\n",
	})
	run(a, "client.onboarding", nil)
	tt.Frame()
	a.goStep(a.tab().Focus, "styling")
	tt.Frame()

	// when
	// ... Use Ghostty's Theme and Font is clicked
	if err := tt.Click("Use Ghostty's Theme and Font"); err != nil {
		t.Fatalf("%v; texts %q", err, tt.Texts())
	}
	tt.Frame()

	// then
	// ... a custom theme from Mine with Ghostty's background is chosen for
	// both appearances, and the fonts are the terminal's
	light, dark := themeOf(false), themeOf(true)
	if light.Name != "Migrated from Ghostty" || light.ID != dark.ID || light.Background != "#101010" || light.Foreground != "#202020" || light.ANSI[1] != "#aa0000" {
		t.Errorf("light %+v, dark %+v", light, dark)
	}
	if prefs.FontName != "Iosevka" || prefs.FallbackFonts != "Symbols Nerd Font" || prefs.FontSize != 15 {
		t.Errorf("font %q, fallbacks %q, size %v", prefs.FontName, prefs.FallbackFonts, prefs.FontSize)
	}
}
