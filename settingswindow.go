package main

import (
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// settingsWindow is the Settings window, which client.settings opens: a
// page of Rex's at a time, or what a search finds on every page.
type settingsWindow struct {
	s   *shared
	win *mygo.Window
	// page is the page shown, query what the search field holds, and
	// filter the Shortcuts page's filter; findReq and filterReq ask the
	// two fields for the focus.
	page, query, filter string
	// shown is the page the last frame showed, and mark the key of the
	// settings a link marks there (goTo).
	shown, mark        string
	findReq, filterReq bool
	// recording is the action the window records a key for.
	recording *recording
	err       string
	report    serverReport
	hosts     []hostEntry
	label     string
	// editing is the theme the theme editor changes, shown while
	// editorOpen.
	editing    *themeDraft
	editorOpen bool
}

// showSettings opens Settings, or brings it to the front, as
// client.settings does.
func (a *App) showSettings() {
	s := a.shared
	if w := s.settings; w != nil {
		if w.win != nil {
			w.win.Focus()
		}
		return
	}
	w := &settingsWindow{s: s, page: "general", label: prefs.ClientLabel}
	s.settings = w
	if s.makeWindow != nil {
		w.win = mygo.NewWindow(mygo.WindowOptions{Title: "Settings", Width: 860, Height: 640, MinWidth: 640, MinHeight: 420,
			StateKey: "settings", Content: ui.View(w.view)})
		w.win.OnClosed(func() { s.settings = nil })
	}
	w.refresh()
}

// refresh reads again what the pages show of the server, the hosts and
// the agents.
func (w *settingsWindow) refresh() {
	readAgents()
	go func() {
		r := w.s.report()
		var out struct {
			Hosts []hostEntry `json:"hosts"`
		}
		if err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) }); err != nil {
			log.Printf("hosts.list: %v", err)
		}
		w.update(func() { w.report, w.hosts = r, out.Hosts })
	}()
}

func (w *settingsWindow) update(fn func()) {
	if w.win != nil {
		w.win.Update(fn)
	} else {
		fn()
	}
}

// copyConfigPath copies where the configuration file is, as Copy Config
// File Path does.
func (a *App) copyConfigPath() {
	a.services.WriteClipboard(rexlua.ConfigPath())
	a.say("Copied config file path", "")
}

func (w *settingsWindow) view(c *ui.Context) {
	k := colorsOf(c)
	c.Root().Background(k.bgBottom)
	if c.Shortcut(ui.Cmd, ui.KeyF) {
		w.findReq = true
	}
	// ⌥⌘F focuses the Shortcuts page's filter, as Rex's does.
	if c.Shortcut(ui.Cmd|ui.Alt, ui.KeyF) {
		w.page, w.query, w.filterReq = "shortcuts", "", true
	}
	// Choosing a page ends a search.
	if w.page != w.shown {
		w.shown, w.query, w.mark = w.page, "", ""
	}
	ui.Row(c).Fill().AlignItems(ui.Stretch).Children(func() {
		ui.Column(c).Width(210).Padding(14, 10).Gap(8).Background(k.card).Children(func() {
			// A text input: SearchField's Focus does not reach its input.
			find := ui.TextInput(c, &w.query).Placeholder("Search").Label("Search Settings")
			if w.findReq {
				find.Focus()
				w.findReq = false
			}
			// The sidebar chooses through the pointer later, as input
			// comes: it must be the window's own.
			ui.Sidebar(c, &w.page, func() {
				for i, p := range settingsPages {
					if i > 0 && p.group != settingsPages[i-1].group {
						ui.Divider(c).Margin(4, 0)
					}
					ui.SidebarItem(c, p.id, nil, p.title)
				}
			})
		})
		ui.Scroll(c).Grow(1).MinWidth(0).MinHeight(0).Children(func() {
			ui.Column(c).Padding(20, 24).Gap(10).Children(func() {
				if w.err != "" {
					ui.Text(c, w.err).FontSize(12.5).TextColor(k.failed).Selectable()
				}
				w.recorder(c, k)
				if strings.TrimSpace(w.query) != "" {
					w.results(c, k)
					return
				}
				ui.Text(c, pageTitle(w.page)).FontSize(20).FontWeight(650).TextColor(k.text)
				if w.page == "shortcuts" {
					w.shortcutsPage(c, k)
					return
				}
				w.sections(c, k, w.settingsOf(func(st *setting) bool { return st.page == w.page }), false)
			})
		})
	})
	w.themeEditor(c, k)
}

// goTo shows what a settings link names, its path after settings: a
// page, as server, or a group or a setting by its key's parts, as
// terminal/cursor, whose rows it marks, as Rex's links do.
func (w *settingsWindow) goTo(path string) {
	key := strings.ReplaceAll(path, "/", ".")
	w.query, w.mark = "", ""
	if slices.ContainsFunc(settingsPages, func(p settingsPage) bool { return p.id == key }) {
		w.page, w.shown = key, key
		return
	}
	for _, st := range settingsList {
		if key != "" && (st.key == key || strings.HasPrefix(st.key, key+".")) {
			w.page, w.shown, w.mark = st.page, st.page, key
			return
		}
	}
}

// settingsOf are the settings keep holds that show now.
func (w *settingsWindow) settingsOf(keep func(*setting) bool) []*setting {
	return slices.DeleteFunc(slices.Clone(settingsList), func(st *setting) bool {
		return !keep(st) || st.shown != nil && !st.shown()
	})
}

// sections draws settings in cards, a card a section, each under its
// section's name, and its page's too when where.
func (w *settingsWindow) sections(c *ui.Context, k *colors, list []*setting, where bool) {
	for len(list) > 0 {
		n := 1
		for n < len(list) && list[n].page == list[0].page && list[n].section == list[0].section {
			n++
		}
		group := list[:n]
		list = list[n:]
		head := group[0].section
		if where {
			head = pageTitle(group[0].page) + " › " + head
		}
		ui.Text(c, head).FontSize(13).FontWeight(600).TextColor(k.textMuted).Margin(8, 0, 0, 2)
		ui.Column(c).Radius(10).Background(k.card).Border(1, k.cardBorder).Padding(2, 14).Children(func() {
			for i, st := range group {
				if i > 0 {
					ui.Divider(c)
				}
				w.settingRow(c, k, st)
			}
		})
	}
}

// results are the settings whose page, section, title or help hold
// every word of the search.
func (w *settingsWindow) results(c *ui.Context, k *colors) {
	words := strings.Fields(strings.ToLower(w.query))
	found := w.settingsOf(func(st *setting) bool {
		text := strings.ToLower(strings.Join([]string{pageTitle(st.page), st.section, st.title, st.act, st.key, st.help}, " "))
		return !slices.ContainsFunc(words, func(word string) bool { return !strings.Contains(text, word) })
	})
	if len(found) == 0 {
		ui.Text(c, "No settings match “"+strings.TrimSpace(w.query)+"”.").FontSize(13).TextColor(k.textFaint)
		return
	}
	w.sections(c, k, found, true)
}

// settingRow draws a setting: its title and help, and its control, or
// the unit that brings it.
func (w *settingsWindow) settingRow(c *ui.Context, k *colors, st *setting) {
	row := ui.Row(c).Gap(16).Padding(10, 0).AlignItems(ui.Center)
	if w.mark != "" && (st.key == w.mark || strings.HasPrefix(st.key, w.mark+".")) {
		row.Padding(10, 8).Radius(8).Background(k.panelSel)
	}
	if st.later != "" {
		row.Opacity(0.55)
	}
	row.Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(3).Children(func() {
			ui.Text(c, st.title).FontSize(13).TextColor(k.text)
			if st.help != "" {
				ui.Text(c, st.help).FontSize(11.5).TextColor(k.textFaint)
			}
			for v, unit := range st.lacks {
				ui.Text(c, fmt.Sprintf("%s is not in GoRex yet (%s).", st.labels[slices.Index(st.values, v)], unit)).FontSize(11.5).TextColor(k.textFaint)
			}
			if st.later != "" {
				ui.Text(c, laterText(st.later)).FontSize(11.5).TextColor(k.textFaint)
			}
		})
		if st.later == "" {
			w.control(c, k, st)
		}
	})
	if st.kind == statusSetting && st.later == "" {
		w.statusSwitches(c, k, st)
	}
}

// laterText says why a setting is not in GoRex.
func laterText(later string) string {
	if strings.HasPrefix(later, "unit ") || strings.HasPrefix(later, "phase ") {
		return "Not in GoRex yet: " + later + " brings it."
	}
	return "Not in GoRex: " + later + "."
}

// control draws the control of a setting's kind.
func (w *settingsWindow) control(c *ui.Context, k *colors, st *setting) {
	switch st.kind {
	case toggleSetting:
		v := st.get().(bool)
		if ui.Switch(c, &v).Label(st.title).Changed() {
			w.apply(st, v)
		}
	case choiceSetting:
		var labels []string
		for i, v := range st.values {
			if _, lacked := st.lacks[v]; !lacked {
				labels = append(labels, st.labels[i])
			}
		}
		sel := st.labels[slices.Index(st.values, st.get().(string))]
		if ui.Select(c, &sel, labels).Width(170).Label(st.title).Changed() {
			w.apply(st, st.values[slices.Index(st.labels, sel)])
		}
	case numberSetting:
		v := st.get().(float64)
		if ui.Stepper(c, &v, st.lo, st.hi, st.step).Label(st.title).Changed() {
			w.apply(st, v)
		}
	case statusSetting:
		p := st.get().(statusPref)
		if ui.Switch(c, &p.Enabled).Label(st.title).Changed() {
			w.apply(st, p)
		}
	case rowSetting, textSetting:
		st.row(w, c, k)
	}
}

// statusSwitches are what a state's programs do, under its row while
// it is on. GoRex has no sounds yet.
func (w *settingsWindow) statusSwitches(c *ui.Context, k *colors, st *setting) {
	p := st.get().(statusPref)
	if !p.Enabled {
		return
	}
	ui.Row(c).Gap(16).Padding(0, 0, 10, 0).Children(func() {
		for _, f := range []struct {
			label string
			v     *bool
		}{{"Tabs", &p.Tabs}, {"Notifications", &p.Notifications}, {"Dock badge", &p.DockBadge}} {
			if ui.Checkbox(c, f.v, f.label).Changed() {
				w.apply(st, p)
			}
		}
		if ui.Checkbox(c, &p.Sound, "Sound").Changed() {
			w.apply(st, p)
		}
		names := strings.Split(statusSoundOf, ", ")
		if p.Sound && ui.Select(c, &p.SoundName, names).Width(110).Label(st.title+" sound").Changed() {
			w.apply(st, p)
			desktop.sound(p.SoundName, num(prefs.SoundVolume, 100))
		}
	})
}

// apply changes a setting from the window, saying what failed.
func (w *settingsWindow) apply(st *setting, v any) {
	w.err = ""
	if err := w.s.change(st, v); err != nil {
		w.err = st.title + ": " + err.Error()
	}
}

// app is the window the Settings window acts through: the front one,
// nil when none is open.
func (w *settingsWindow) app() *App { return w.s.front() }

func (w *settingsWindow) serverStatus(c *ui.Context, k *colors) {
	r := w.report
	ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
		switch {
		case r.err != nil:
			ui.Text(c, "Not answering").FontSize(12.5).TextColor(k.failed).Tooltip(r.err.Error())
		case r.Status.PID != 0:
			ui.Text(c, fmt.Sprintf("Running for %s, PID %d", time.Since(r.Status.StartedAt).Round(time.Minute), r.Status.PID)).FontSize(12.5).TextColor(k.textMuted)
		}
		if ui.Button(c, "Restart Server…").Disabled(w.app() == nil).Clicked() {
			w.app().askRestartServer()
		}
	})
}

func (w *settingsWindow) serverVersion(c *ui.Context, k *colors) {
	v := w.report.Version
	if v.RexVersion != "" {
		ui.Text(c, build(v.RexVersion, v.Platform, v.Commit)+fmt.Sprintf(", API revision %d", v.APIRevision)).FontSize(12.5).TextColor(k.textMuted).Selectable()
	}
}

func (w *settingsWindow) clientLabel(c *ui.Context, k *colors) {
	if ui.TextInput(c, &w.label).Width(200).Placeholder("No label").Label("Label").Changed() {
		prefs.ClientLabel = w.label
		saveSettings()
		go labelClient(w.s.client, w.label)
	}
}

// labelClient gives the app's connection the label set in Settings, as
// Rex's app labels its own.
func labelClient(c *rex.Client, label string) {
	if err := c.Call("client.set_label", map[string]any{"label": label}, nil); err != nil {
		log.Printf("client.set_label: %v", err)
	}
}

func (w *settingsWindow) remoteHosts(c *ui.Context, k *colors) {
	ui.Column(c).Gap(6).AlignItems(ui.End).Children(func() {
		for _, h := range w.hosts {
			ui.Text(c, h.Label).FontSize(12.5).TextColor(k.textMuted)
		}
		ui.Row(c).Gap(8).Children(func() {
			for _, b := range []struct{ label, page string }{{"Add Remote Host…", "client.host.add"}, {"Remove Host…", "client.host.remove"}} {
				if ui.Button(c, b.label).Disabled(w.app() == nil).Clicked() {
					a := w.app()
					a.run(actionNamed(b.page), nil)
					a.do(func() { a.win.Focus() })
				}
			}
		})
	})
}

func (w *settingsWindow) quickTerminalKey(c *ui.Context, k *colors) {
	w.keyControls(c, k, "client.quick_terminal.toggle", "Toggle Quick Terminal", prefs.GlobalShortcuts["client.quick_terminal.toggle"])
}

func (w *settingsWindow) localAPI(c *ui.Context, k *colors) {
	url := rex.Endpoint(rex.SocketPath())
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, url).FontSize(12).Font(termFont.Family).TextColor(k.textMuted).Selectable()
		if ui.Button(c, "Copy").Clicked() {
			c.Services().WriteClipboard(url)
		}
	})
}
