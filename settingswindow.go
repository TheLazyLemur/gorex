package main

import (
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// reveal is set in the frame a page is chosen, to scroll what it
	// chose into view.
	reveal bool
	// history are the pages shown, at the one shown, which the toolbar's
	// back and forward go through.
	history []string
	at      int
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
	// sheet is the Tailscale sheet open, and tsHost the Preferred
	// Hostname field's text (tailnet.go).
	sheet  *tailnetSheet
	tsHost *string
	// hostSheet is the Edit Host sheet open (hostsheet.go).
	hostSheet *hostSheet
	// agentNote is SSH agent status's, as last checked (sshagent.go).
	agentNote string
	// posted are changes queued for the next frame of a window without a
	// screen window (post), under postMu.
	postMu sync.Mutex
	posted []func()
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
		// The title bar's place is the sidebar's and the toolbar's, the
		// window's controls in the sidebar, as Rex's (shot 02-b).
		w.win = mygo.NewWindow(mygo.WindowOptions{Title: "Settings", Width: 860, Height: 640, MinWidth: 640, MinHeight: 420,
			TitleBarStyle: mygo.TitleBarHidden, TrafficLightPosition: &mygo.Point{X: 20, Y: 20},
			StateKey: "settings", Content: ui.View(w.view)})
		w.win.OnClosed(func() { s.settings = nil })
	}
	w.refresh()
}

// refresh reads again what the pages show of the server, the hosts and
// the agents.
func (w *settingsWindow) refresh() {
	readAgents()
	g, sock := chosenAgent()
	go func() {
		if _, err := w.s.followTailnet(); err != nil {
			log.Printf("following Tailscale: %v", err)
		}
		r := w.s.report()
		var out struct {
			Hosts []hostEntry `json:"hosts"`
		}
		if err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) }); err != nil {
			log.Printf("hosts.list: %v", err)
		}
		note := agentStatus(g, sock, out.Hosts)
		w.post(func() { w.report, w.hosts, w.agentNote = r, out.Hosts, note })
	}()
}

func (w *settingsWindow) update(fn func()) {
	if w.win != nil {
		w.win.Update(fn)
	} else {
		fn()
	}
}

// post is update for a goroutine other than the main thread's: without a
// window, fn waits for the next frame instead of running on that goroutine.
func (w *settingsWindow) post(fn func()) {
	if w.win != nil {
		w.win.Update(fn)
		return
	}
	w.postMu.Lock()
	w.posted = append(w.posted, fn)
	w.postMu.Unlock()
}

// copyConfigPath copies where the configuration file is, as Copy Config
// File Path does.
func (a *App) copyConfigPath() {
	a.services.WriteClipboard(rexlua.ConfigPath())
	a.say("Copied config file path", "")
}

func (w *settingsWindow) view(c *ui.Context) {
	w.postMu.Lock()
	fns := w.posted
	w.posted = nil
	w.postMu.Unlock()
	for _, fn := range fns {
		fn()
	}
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
	w.reveal = w.page != w.shown
	if w.reveal {
		w.shown, w.query, w.mark = w.page, "", ""
	}
	if len(w.history) == 0 || w.history[w.at] != w.page {
		w.history = append(w.history[:min(w.at+1, len(w.history))], w.page)
		w.at = len(w.history) - 1
	}
	// Rex's measures (shot 02-b, a point a pixel): the sidebar 8 in from
	// the window's edges, 206 wide.
	ui.Row(c).Fill().AlignItems(ui.Stretch).Children(func() {
		ui.Column(c).Width(206).Shrink(0).Margin(8).Radius(12).Background(k.track).Border(1, k.trackBorder).Clip().Children(func() {
			ui.Box(c).Height(42).Shrink(0).DragWindow()
			w.searchField(c, k)
			// The sidebar chooses through the pointer later, as input
			// comes: it must be the window's own.
			ui.Sidebar(c, &w.page, func() {
				for i, p := range settingsPages {
					w.sidebarRow(c, k, p, i > 0 && p.group != settingsPages[i-1].group)
				}
			}).Grow(1).MinHeight(0).Background(ui.Transparent).Padding(10, 10).Gap(0)
		})
		ui.Column(c).Grow(1).MinWidth(0).MinHeight(0).Children(func() {
			w.toolbar(c, k)
			ui.Scroll(c).Grow(1).MinWidth(0).MinHeight(0).Children(func() {
				ui.Column(c).Padding(6, 22, 20, 12).Gap(10).Children(func() {
					if w.err != "" {
						ui.Text(c, w.err).FontSize(12.5).TextColor(k.failed).Selectable()
					}
					w.recorder(c, k)
					if strings.TrimSpace(w.query) != "" {
						w.results(c, k)
						return
					}
					if w.page == "shortcuts" {
						w.shortcutsPage(c, k)
						return
					}
					w.sections(c, k, w.settingsOf(func(st *setting) bool { return st.page == w.page }), false)
				})
			})
		})
	})
	w.themeEditor(c, k)
	w.tailnetSheets(c, k)
	w.editHostSheet(c, k)
}

// searchField is Rex's Search Settings: a capsule with a magnifier.
func (w *settingsWindow) searchField(c *ui.Context, k *colors) {
	ui.Row(c).Height(28).Shrink(0).Margin(0, 15, 4, 15).Padding(0, 10).Gap(6).AlignItems(ui.Center).Radius(14).Background(k.hover).Children(func() {
		ui.Icon(c, icon("search")).Size(14, 14).TextColor(k.textMuted)
		// A text input: SearchField's Focus does not reach its input.
		find := ui.TextInput(c, &w.query).Grow(1).Placeholder("Search Settings").Label("Search Settings").
			Background(ui.Transparent).Border(0, ui.Transparent).Padding(0)
		if w.findReq {
			find.Focus()
			w.findReq = false
		}
	})
}

// pageIcon is a page's icon in the sidebar: a glyph on a rounded square
// shaded from top to bottom, the colours sampled from Rex's (shot 02-b),
// whose own are its artwork; ink is the glyph's colour, white when "".
type pageIcon struct{ glyph, from, to, ink string }

var pageIcons = map[string]pageIcon{
	"general":       {"settings-2", "#b3b9bf", "#8f949d", ""},
	"remoteHosts":   {"globe", "#d06eff", "#a738fe", ""},
	"interface":     {"", "#3b3b3e", "#1c1c1e", ""},
	"themes":        {"palette", "#48bdfa", "#f7772e", ""},
	"terminal":      {"terminal", "#3c4938", "#192013", "#8fd16b"},
	"shortcuts":     {"command", "#6c6c6c", "#4e5052", ""},
	"integrations":  {"layout-grid", "#3a3b3d", "#151515", "#ff7ac0"},
	"notifications": {"bell", "#ff906e", "#ff5c38", ""},
	"developer":     {"file-code", "#b9c4c9", "#889ab0", ""},
}

// sidebarRow is a page's row in the sidebar, as Rex's: its icon and
// title, the chosen one on a soft fill, a group's first row with space
// above it; Server's shows the server's orb and status.
func (w *settingsWindow) sidebarRow(c *ui.Context, k *colors, p settingsPage, starts bool) {
	server := p.id == "server"
	row := ui.SidebarItem(c, p.id, nil, p.title).Height(32).Padding(0, 6, 0, 34).Radius(8).TextColor(k.text).FontSize(13)
	if server {
		row.Height(40).Padding(0, 6, 12, 34)
	}
	if starts {
		row.Margin(13, 0, 0, 0)
	}
	if w.page == p.id {
		row.Background(k.hover)
	}
	status, failed := "", w.report.err != nil
	switch {
	case failed:
		status = "Not answering"
	case w.report.Status.PID != 0:
		status = "Running"
	}
	row.DrawOver(func(pt *ui.Painter, r ui.Rect) {
		box := ui.Rect{X: r.X + 6, Y: r.Y + (r.H-20)/2, W: 20, H: 20}
		if server {
			box = ui.Rect{X: r.X + 5, Y: r.Y + (r.H-22)/2, W: 22, H: 22}
			from, to := ui.Hex("#f266b4"), ui.Hex("#76b3fa")
			if failed || status == "" {
				from, to = k.textFaint, k.textMuted
			}
			pt.FillGradient(box, ui.LinearGradient{From: from, To: to, Angle: 180}, 11)
			pt.RichText(r.X+34, r.Y+21, r.W-40, ui.Span{Text: status, Size: 10.5, Color: k.textMuted})
			return
		}
		ic := pageIcons[p.id]
		pt.FillGradient(box, ui.LinearGradient{From: ui.Hex(ic.from), To: ui.Hex(ic.to), Angle: 180}, 5)
		if ic.glyph == "" { // Interface: the window's three controls, as Rex's
			for i, col := range []string{"#ff5f57", "#febc2e", "#28c840"} {
				pt.Fill(ui.Rect{X: box.X + 3.5 + float32(i)*4.75, Y: box.Y + 3.5, W: 3.5, H: 3.5}, ui.Hex(col), 1.75)
			}
			return
		}
		ink := ui.Hex("#ffffff")
		if ic.ink != "" {
			ink = ui.Hex(ic.ink)
		}
		pt.Icon(icon(ic.glyph), ui.Rect{X: box.X + 3.5, Y: box.Y + 3.5, W: 13, H: 13}, ink)
	})
}

// toolbar is the page's toolbar, as Rex's: back and forward through the
// pages shown in a capsule, and the page's title.
func (w *settingsWindow) toolbar(c *ui.Context, k *colors) {
	title := pageTitle(w.page)
	if strings.TrimSpace(w.query) != "" {
		title = "Search Results"
	}
	ui.Row(c).Height(36).Shrink(0).Margin(8, 0, 8, 1).Gap(16).AlignItems(ui.Center).DragWindow().Children(func() {
		ui.Row(c).Height(36).Radius(18).Background(k.track).Border(1, k.trackBorder).AlignItems(ui.Center).Padding(0, 4).Children(func() {
			for _, b := range []struct {
				glyph, label string
				to           int
			}{{"chevron-left", "Back", w.at - 1}, {"chevron-right", "Forward", w.at + 1}} {
				if b.to > w.at {
					ui.Box(c).Width(1).Height(20).Background(k.tabSep)
				}
				ok := b.to >= 0 && b.to < len(w.history)
				btn := iconButton(c, k, b.glyph, b.label, 28, 15).Disabled(!ok).Opacity(map[bool]float32{true: 1, false: 0.4}[ok])
				if btn.Clicked() && ok {
					w.at = b.to
					w.page, w.query = w.history[b.to], ""
				}
			}
		})
		ui.Text(c, title).FontSize(15).FontWeight(700).TextColor(k.text)
	})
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
		switch {
		case where && head == "":
			head = pageTitle(group[0].page)
		case where:
			head = pageTitle(group[0].page) + " › " + head
		}
		// Rex's (shot 02-b): the heading over the rows' text, 13 above the
		// box, the box borderless, its text 10 in. A section without a name
		// has none, as Rex's Remote Hosts list.
		if head != "" {
			ui.Row(c).AlignItems(ui.Center).Gap(4).Margin(8, 0, 3, 10).Children(func() {
				ui.Text(c, head).FontSize(13).FontWeight(600).TextColor(k.text)
				if h := group[0].heading; h != nil {
					h(w, c, k)
				}
			})
		}
		ui.Column(c).Radius(10).Background(k.box).Padding(0, 12, 0, 10).Children(func() {
			for i, st := range group {
				if i > 0 {
					ui.Divider(c)
				}
				w.settingRow(c, k, st)
			}
		})
		if f := group[0].foot; f != nil {
			f(w, c, k)
		}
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
	if st.wide {
		st.row(w, c, k)
		return
	}
	row := ui.Row(c).Gap(16).Padding(8, 0).AlignItems(ui.Center)
	if w.mark != "" && (st.key == w.mark || strings.HasPrefix(st.key, w.mark+".")) {
		row.Padding(8, 8).Radius(8).Background(k.panelSel)
	}
	if st.later != "" {
		row.Opacity(0.55)
	}
	row.Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
			ui.Text(c, st.title).FontSize(13).TextColor(k.text)
			if st.help != "" {
				ui.Text(c, st.help).FontSize(11).TextColor(k.textFaint)
			}
			for v, unit := range st.lacks {
				ui.Text(c, fmt.Sprintf("%s is not in GoRex yet (%s).", st.labels[slices.Index(st.values, v)], unit)).FontSize(11).TextColor(k.textFaint)
			}
			if st.later != "" {
				ui.Text(c, laterText(st.later)).FontSize(11).TextColor(k.textFaint)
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
		// Rex shows the value in a field beside its stepper.
		// shortcut: the value is read-only text, not a field to type in; make it one if typing a value matters.
		v := st.get().(float64)
		ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, strconv.FormatFloat(v, 'f', -1, 64)).FontSize(13).TextColor(k.text)
			if ui.Stepper(c, &v, st.lo, st.hi, st.step).Label(st.title).Changed() {
				w.apply(st, v)
			}
		})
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
		for _, h := range w.s.conns {
			if h.client != nil {
				go labelClient(h.client, w.label)
			}
		}
	}
}

// labelClient gives the app's connection the label set in Settings, as
// Rex's app labels its own.
func labelClient(c *rex.Client, label string) {
	if err := c.Call("client.set_label", map[string]any{"label": label}, nil); err != nil {
		log.Printf("client.set_label: %v", err)
	}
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
