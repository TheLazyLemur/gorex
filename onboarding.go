package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/agentskill"
	"gorex/internal/migrate"
	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// Open Onboarding Session… opens a session whose pane, an onboarding
// block, walks a new user through setting GoRex up, as Rex's does: its
// look, Ghostty's theme and font, the agents' skill, and a coding agent,
// in a pane beside it, moving the key bindings of tmux, Zellij and
// Ghostty into init.lua. The server keeps the step, so every client
// showing the block shows the same one; each client draws the steps.

// walkSteps are the walkthrough's steps, by the names GoRex gives them
// on the block, the first's empty. Rex's names are its app's own and
// unpublished: a client shows the first step for a name it lacks.
var walkSteps = []struct{ id, title, help string }{
	{"", "Get started with GoRex", "Choose how GoRex looks, set up your coding agents, and bring your key bindings over from tmux, Zellij or Ghostty. Every step can be skipped."},
	{"styling", "Look and feel", "Choose a colour scheme, where the tabs go, and the themes for light and dark."},
	{"integrations", "Agents", "Install GoRex's skill and session hook in the coding agents on this Mac, so that they can drive GoRex."},
	{"migrate", "Migrate your key bindings", "Choose an agent to move the key bindings of tmux, Zellij and Ghostty into init.lua. It works in a pane beside this one, and asks you when it needs to."},
	{"finish", "Keys worth knowing", "A few keys from your keymap."},
}

// migrateAgents are the agents that can do the migration, with how each
// takes a first prompt, as Rex's app starts them.
var migrateAgents = []struct{ id, flag string }{{"claude", ""}, {"codex", ""}, {"opencode", "--prompt"}}

// agentProgram is the program an agent runs as; tests give a stand-in.
var agentProgram = func(id string) string { return id }

// walk is an onboarding pane's walkthrough: the block's step and its
// generation, and what the steps found.
type walk struct {
	gen  int
	step string
	// sources are the programs whose key bindings can move, ghostty
	// Ghostty's look, nil without a configuration of Ghostty's.
	sources []migrate.Source
	ghostty *migrate.Ghostty
	// found are the names of the agents on this Mac, agents the IDs of
	// those that can migrate.
	found  []string
	agents []string
	// prompt is the migration's prompt, for Copy Prompt.
	prompt string
	// settings draws the look's settings as the Settings window does.
	settings *settingsWindow
}

// openOnboarding opens an onboarding session and shows it, as
// client.onboarding does.
func (a *App) openOnboarding() {
	id, err := onboardingSession(a.client)
	if err != nil {
		a.err = "Open Onboarding Session: " + err.Error()
		return
	}
	a.showSession(id)
}

// onboardingSession makes a session of one onboarding block.
// The label is GoRex's: Rex's is unpublished.
func onboardingSession(c *rex.Client) (string, error) {
	var s struct {
		ID string `json:"session_id"`
	}
	layout := map[string]any{"block": map[string]any{"flavor": rex.OnboardingFlavor}}
	err := c.Call("session.create", map[string]any{"label": "Onboarding", "initial_windows": []any{map[string]any{"layout": layout}}}, &s)
	return s.ID, err
}

// loadWalk gives an onboarding pane its walkthrough: the step the block
// is on, and what the steps find on this machine.
func (a *App) loadWalk(p *Pane) {
	env := migrate.ThisAccount()
	w := &walk{sources: migrate.Find(env), settings: &settingsWindow{s: a.shared}}
	if g, err := migrate.ReadGhostty(env); err == nil {
		w.ghostty = &g
	}
	if e, err := agentskill.ThisAccount(); err == nil {
		st := agentskill.Report(e, false)
		for _, h := range st.Harnesses {
			if h.Detected {
				w.found = append(w.found, agentskill.Name(h.ID))
			}
		}
		for _, m := range migrateAgents {
			if slices.ContainsFunc(st.Harnesses, func(h agentskill.AgentStatus) bool { return h.ID == m.id && h.Detected }) {
				w.agents = append(w.agents, m.id)
			}
		}
	}
	p.walk = w
	var out json.RawMessage
	if a.client.Call(rex.OnboardingCreator+".state", map[string]any{"session_id": a.session, "block_id": p.Block, "args": map[string]any{}}, &out) == nil {
		a.takeStep(p, out)
	}
}

// takeStep takes a state of the block's, from state, set_step or
// step_changed, unless it is no newer than the one the pane has.
func (a *App) takeStep(p *Pane, raw json.RawMessage) {
	var st struct {
		Generation int    `json:"generation"`
		Step       string `json:"step"`
	}
	if p.walk == nil || json.Unmarshal(raw, &st) != nil || st.Generation < p.walk.gen {
		return
	}
	p.walk.gen, p.walk.step = st.Generation, st.Step
}

// goStep moves the walkthrough to a step.
func (a *App) goStep(p *Pane, step string) {
	var out json.RawMessage
	if err := a.client.Call(rex.OnboardingCreator+".set_step", map[string]any{"session_id": a.session, "block_id": p.Block, "args": map[string]any{"step": step}}, &out); err != nil {
		a.err = err.Error()
		return
	}
	a.takeStep(p, out)
}

// stepIndex is the index of the step the pane shows: the first for a
// name GoRex does not know.
func (w *walk) stepIndex() int {
	return max(slices.IndexFunc(walkSteps, func(s struct{ id, title, help string }) bool { return s.id == w.step }), 0)
}

// walkView draws an onboarding pane: its step, and Back and Continue.
func (a *App) walkView(c *ui.Context, k *colors, p *Pane) {
	w := p.walk
	if w == nil {
		return
	}
	i := w.stepIndex()
	st := walkSteps[i]
	ui.Scroll(c).Fill().Children(func() {
		ui.Column(c).Padding(28, 32).Gap(12).MaxWidth(620).Children(func() {
			ui.Text(c, fmt.Sprintf("Step %d of %d", i+1, len(walkSteps))).FontSize(11.5).TextColor(k.textFaint)
			ui.Text(c, st.title).FontSize(22).FontWeight(650).TextColor(k.text)
			ui.Text(c, st.help).FontSize(13).TextColor(k.textMuted)
			switch st.id {
			case "styling":
				a.stylingStep(c, k, w)
			case "integrations":
				found := "No coding agent GoRex knows was found on this Mac."
				if len(w.found) > 0 {
					found = "Found: " + strings.Join(w.found, ", ") + "."
				}
				ui.Text(c, found).FontSize(12.5).TextColor(k.textMuted)
				ui.Row(c).Children(func() {
					if ui.Button(c, "Set Up Agents").Disabled(len(w.found) == 0).Clicked() {
						a.later(c, a.installForAgents)
					}
				})
			case "migrate":
				a.migrateStep(c, k, p)
			case "finish":
				a.finishStep(c, k)
			}
			ui.Row(c).Gap(8).Margin(12, 0, 0, 0).Children(func() {
				if i > 0 && ui.Button(c, "Back").Clicked() {
					a.later(c, func() { a.goStep(p, walkSteps[i-1].id) })
				}
				if i+1 < len(walkSteps) && ui.Button(c, "Continue").Clicked() {
					a.later(c, func() { a.goStep(p, walkSteps[i+1].id) })
				}
			})
		})
	})
}

// walkLook are the settings the look step shows, by Rex's keys.
var walkLook = []string{"interface.appearance.scheme", "interface.toolbar.layout"}

// stylingStep shows the colour scheme, the toolbar layout and the
// themes, and takes Ghostty's theme and font when Ghostty has a
// configuration.
func (a *App) stylingStep(c *ui.Context, k *colors, w *walk) {
	sw := w.settings
	sw.sections(c, k, sw.settingsOf(func(st *setting) bool { return slices.Contains(walkLook, st.key) }), false)
	ui.Text(c, "Themes").FontSize(13).FontWeight(600).TextColor(k.textMuted).Margin(8, 0, 0, 2)
	ui.Column(c).Radius(10).Background(k.card).Border(1, k.cardBorder).Padding(10, 14).Gap(10).Children(func() {
		for _, dark := range []bool{false, true} {
			st := settingNamed(themeSetting(dark).key)
			ui.Row(c).Gap(16).AlignItems(ui.Center).Children(func() {
				ui.Text(c, st.title).FontSize(13).TextColor(k.text).Grow(1)
				var names []string
				for _, g := range themeChoices(dark) {
					for _, t := range g.themes {
						names = append(names, t.Name)
					}
				}
				sel := themeOf(dark).Name
				if ui.Combobox(c, &sel, slices.Compact(names)).Width(220).Label(st.title).Changed() {
					sw.apply(st, sel)
				}
			})
		}
	})
	if sw.err != "" {
		ui.Text(c, sw.err).FontSize(12).TextColor(k.failed)
	}
	if g := w.ghostty; g != nil {
		ui.Text(c, ghosttyFound(*g)).FontSize(12.5).TextColor(k.textMuted).Margin(8, 0, 0, 0)
		ui.Row(c).Children(func() {
			if ui.Button(c, "Use Ghostty's Theme and Font").Clicked() {
				a.later(c, func() { a.migrateGhostty(*g) })
			}
		})
	}
}

// ghosttyFound says what Ghostty's configuration sets of its look.
func ghosttyFound(g migrate.Ghostty) string {
	var parts []string
	switch light, dark := g.ThemeName(false), g.ThemeName(true); {
	case light == dark && light != "":
		parts = append(parts, "the theme "+light)
	case light != "" || dark != "":
		parts = append(parts, fmt.Sprintf("the themes %s for light and %s for dark", cmp.Or(light, "none"), cmp.Or(dark, "none")))
	}
	switch n := len(g.Colours); {
	case n == 1:
		parts = append(parts, "a colour over it")
	case n > 1:
		parts = append(parts, fmt.Sprintf("%d colours over it", n))
	}
	if len(g.Fonts) > 0 {
		parts = append(parts, "the font "+g.Fonts[0])
	}
	if len(parts) == 0 {
		return "Ghostty's configuration sets no theme or font."
	}
	return "Ghostty's configuration sets " + strings.Join(parts, ", ") + "."
}

// migrateGhostty takes Ghostty's theme and font, as Rex's Migrate Theme
// from Ghostty Config does: a theme of each appearance Ghostty names, a
// custom one, Migrated from Ghostty, when its configuration sets colours
// over the theme or the theme is not one GoRex has; and its font
// families, the first the terminal font and the rest its fallbacks.
func (a *App) migrateGhostty(g migrate.Ghostty) {
	env := migrate.ThisAccount()
	var done []string
	for _, dark := range []bool{false, true} {
		name := g.ThemeName(dark)
		if name == "" && len(g.Colours) == 0 {
			continue
		}
		if t, ok := findTheme(name, dark); ok && name != "" && len(g.Colours) == 0 && t.Name == name {
			a.chooseTheme(t, dark)
			done = append(done, t.Name)
			continue
		}
		var base []byte
		if name != "" {
			f := env.ThemeFile(name)
			if f == "" {
				a.err = fmt.Sprintf("Use Ghostty's theme: GoRex cannot find Ghostty's theme %q", name)
				return
			}
			b, err := os.ReadFile(f)
			if err != nil {
				a.err = "Use Ghostty's theme: " + err.Error()
				return
			}
			base = b
		}
		t, err := parseGhosttyTheme(append(append(base, '\n'), strings.Join(g.Colours, "\n")...))
		if err != nil {
			a.err = "Use Ghostty's theme: " + err.Error()
			return
		}
		t.ID, t.Name = newThemeID(), freeName("Migrated from Ghostty")
		prefs.CustomThemes = append(prefs.CustomThemes, t)
		a.chooseTheme(t, dark)
		done = append(done, t.Name)
		if name == g.ThemeName(!dark) {
			a.chooseTheme(t, !dark) // one theme for both
			break
		}
	}
	if len(g.Fonts) > 0 {
		prefs.FontName, prefs.FallbackFonts = g.Fonts[0], strings.Join(g.Fonts[1:], ", ")
		if g.FontSize > 0 {
			prefs.FontSize = float32(g.FontSize)
		}
		saveSettings()
		a.fontsChanged()
		done = append(done, g.Fonts[0])
	}
	a.say("Migrated your Ghostty settings", strings.Join(slices.Compact(done), ", "))
}

// migrateStep offers the agents found, each starting in a pane right of
// the walkthrough with the prompt, and the prompt to copy for another.
func (a *App) migrateStep(c *ui.Context, k *colors, p *Pane) {
	w := p.walk
	if len(w.sources) == 0 {
		ui.Text(c, "GoRex found no configuration of tmux, Zellij or Ghostty to migrate.").FontSize(12.5).TextColor(k.textMuted)
		return
	}
	for _, s := range w.sources {
		ui.Text(c, s.Name+": "+strings.Join(s.Files, ", ")).FontSize(12).TextColor(k.textMuted).Selectable()
	}
	if w.prompt == "" {
		w.prompt = migratePrompt(w.sources)
	}
	ui.Row(c).Gap(8).Children(func() {
		for _, id := range w.agents {
			if ui.Button(c, "Migrate with "+agentskill.Name(id)).Clicked() {
				a.later(c, func() { a.startMigration(p, id) })
			}
		}
		if ui.Button(c, "Copy Prompt").Tooltip("Paste it into any agent, in a GoRex terminal or another").Clicked() {
			a.services.WriteClipboard(w.prompt)
			a.say("Copied the migration prompt", "")
		}
	})
	if len(w.agents) == 0 {
		ui.Text(c, "No coding agent GoRex starts (Claude Code, Codex, OpenCode) was found: copy the prompt into yours.").FontSize(12).TextColor(k.textFaint)
	}
}

// migratePrompt is the prompt that has an agent migrate the sources'
// key bindings into the configuration file.
func migratePrompt(sources []migrate.Source) string {
	config := rexlua.ConfigPath()
	_, err := os.Stat(config)
	cli := "rex"
	if d := binDir(); d != "" {
		cli = filepath.Join(d, "rex")
	}
	return migrate.Prompt(sources, migrate.Target{Config: config, Exists: err == nil, Rex: cli, Day: time.Now().Format("2006-01-02")})
}

// startMigration opens a pane right of the walkthrough running the agent
// with the prompt, through the user's shell, which finds it on its PATH.
// shortcut: Rex's step then follows the agent's pane (working, asking,
// problems found, reloaded); GoRex's leaves the pane to say so. Upgrade
// with the program status the pane's header already shows.
func (a *App) startMigration(p *Pane, id string) {
	argv := []string{agentProgram(id)}
	for _, m := range migrateAgents {
		if m.id == id && m.flag != "" {
			argv = append(argv, m.flag)
		}
	}
	argv = append(argv, p.walk.prompt)
	home, _ := os.UserHomeDir()
	layout := &rex.LayoutNode{Block: &rex.LayoutBlock{Flavor: rex.ShellFlavor, Options: &rex.BlockOptions{Dir: home, Command: argv}}}
	a.call("session.new_split", map[string]any{"anchor_id": p.Block, "direction": "horizontal", "side": "after", "layout": layout, "focus": true}, nil)
	a.sync()
}

// walkKeys are the actions whose keys the last step shows.
var walkKeys = []string{"client.palette.toggle", "session.switch", "client.tab.new", "pane.split.right", "pane.split.down", "client.settings"}

// finishStep lists a few keys from the keymap, each with its action.
func (a *App) finishStep(c *ui.Context, k *colors) {
	ui.Column(c).Radius(10).Background(k.card).Border(1, k.cardBorder).Padding(6, 14).Children(func() {
		for _, name := range walkKeys {
			keys := a.keysOf(name, nil)
			act := actionNamed(name)
			if len(keys) == 0 || act == nil {
				continue
			}
			ui.Row(c).Gap(16).Padding(6, 0).Children(func() {
				ui.Text(c, act.title).FontSize(13).TextColor(k.text).Grow(1)
				ui.Text(c, keyLabel(keys[0])).FontSize(13).TextColor(k.textMuted)
			})
		}
	})
}
