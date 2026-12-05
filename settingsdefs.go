package main

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"

	"gorex/internal/agentskill"
)

// The Settings window lists Rex's settings on Rex's pages, in Rex's
// sections, by Rex's titles, from Rex's Mac Settings page and its app's
// binary; the help under each is GoRex's own. A setting GoRex does not
// have yet is listed, disabled, naming the unit that brings it. A setting
// with an action, client.setting.<key>, has Rex's name, title and
// arguments.

// settingsPage is a page of the Settings window, in Rex's order. Rex's
// sidebar groups its pages (server, general, customize, configure,
// developer, from its binary); the groups' lines are GoRex's guess at
// how it shows them.
type settingsPage struct {
	id, title string
	group     int
}

var settingsPages = []settingsPage{
	{"server", "Server", 0},
	{"general", "General", 1}, {"remoteHosts", "Remote Hosts", 1},
	{"interface", "Interface", 2}, {"themes", "Themes", 2}, {"terminal", "Terminal", 2}, {"shortcuts", "Shortcuts", 2},
	{"integrations", "Integrations", 3}, {"notifications", "Notifications", 3},
	{"developer", "Developer", 4},
}

// pageTitle is a page's title.
func pageTitle(id string) string {
	i := slices.IndexFunc(settingsPages, func(p settingsPage) bool { return p.id == id })
	return settingsPages[i].title
}

type settingKind int

const (
	toggleSetting settingKind = iota
	choiceSetting
	numberSetting
	// statusSetting is what Rex does for programs in one state.
	statusSetting
	// rowSetting draws a row of its own.
	rowSetting
	// textSetting draws a row of its own too, and its action takes the
	// text to set.
	textSetting
)

// setting is a setting of the Settings window.
type setting struct {
	page, section, title string
	// key is Rex's, whose action is client.setting.<key>, titled act;
	// none for a setting Rex has no action for.
	key, act string
	help     string
	kind     settingKind
	// values are a choice's, as the action spells them, and labels as
	// the window shows them; lacks the values GoRex has not yet, with the
	// unit that brings them.
	values, labels []string
	lacks          map[string]string
	// windowOnly are values the window offers that Rex's action does not
	// take.
	windowOnly []string
	// lo, hi and step bound a number, def its default.
	lo, hi, step, def float64
	// later is the unit that brings a setting GoRex does not have yet.
	later string
	// get is the setting's value: a bool, a string, a float64 or a
	// statusPref, as its kind; set changes it, saved.
	get func() any
	set func(s *shared, v any) error
	// row draws a rowSetting's control, or the whole row when wide.
	row  func(w *settingsWindow, c *ui.Context, k *colors)
	wide bool
	// heading draws what its section's heading holds after the name, and
	// foot what goes under its section's box.
	heading, foot func(w *settingsWindow, c *ui.Context, k *colors)
	// shown reports whether the setting shows now; nil, always.
	shown func() bool
}

// statusPref is what the app does for programs in a state, as Rex's
// Program Activity has it per state.
type statusPref struct {
	Enabled       bool   `json:"enabled"`
	Tabs          bool   `json:"tabs"`
	Notifications bool   `json:"notifications"`
	DockBadge     bool   `json:"dock_badge"`
	Sound         bool   `json:"sound"`
	SoundName     string `json:"sound_name"`
}

// statusDefaults are what Rex's app does by default, inferred from its
// Settings page: working programs show in tabs only, the others notify
// and count on the Dock badge too.
var statusDefaults = map[string]statusPref{
	"working": {Enabled: true, Tabs: true, SoundName: "loading"},
	"blocked": {Enabled: true, Tabs: true, Notifications: true, DockBadge: true, Sound: true, SoundName: "attention"},
	"error":   {Enabled: true, Tabs: true, Notifications: true, DockBadge: true, Sound: true, SoundName: "error"},
	"done":    {Enabled: true, Tabs: true, Notifications: true, DockBadge: true, Sound: true, SoundName: "success"},
}

// statusOf is what the app does for programs in a state; for idle, or a
// state it does not know, nothing.
func statusOf(state string) statusPref {
	if p, ok := prefs.StatusPrefs[state]; ok {
		return p
	}
	return statusDefaults[state]
}

// inTabs reports whether tabs show programs in a state.
func inTabs(state string) bool {
	p := statusOf(state)
	return on(prefs.StatusInTabs) && p.Enabled && p.Tabs
}

// onDock reports whether programs in a state count on the Dock badge.
func onDock(state string) bool {
	p := statusOf(state)
	return on(prefs.ActivityDockBadge) && p.Enabled && p.DockBadge
}

// notifies reports whether programs in a state raise a system
// notification while the app is in the background.
func notifies(state string) bool {
	p := statusOf(state)
	return on(prefs.ActivityNotices) && p.Enabled && p.Notifications
}

// inActivity reports whether Activity lists programs in a state.
func inActivity(state string) bool {
	if rank(state) == rank("idle") {
		return on(prefs.IdleInActivity)
	}
	return statusOf(state).Enabled
}

// boolOf reads and writes a setting that is on unless set off.
func boolOf(p **bool) (func() any, func(*shared, any) error) {
	return func() any { return on(*p) }, func(s *shared, v any) error {
		b := v.(bool)
		*p = &b
		return nil
	}
}

// later lists settings GoRex has not yet, on a page's section, as
// toggles the unit brings.
func later(unit, page, section string, titles ...string) []*setting {
	var out []*setting
	for _, t := range titles {
		out = append(out, &setting{page: page, section: section, title: t, later: unit})
	}
	return out
}

const (
	phaseRemote   = "phase 6"
	outOfScope    = "out of scope"
	oneBuildOnly  = "not needed: GoRex's app and server are one build"
	statusSoundOf = "attention, warning, error, success, ready, loading, tap"
)

var typography, terminalRest = terminalSettings()

var tailscaleServer, tailscaleNotices, tailscaleDeveloper = tailscaleSettings()

// settingsList are the settings, by page in Rex's order. Within a page a
// section's settings follow one another, in the order Rex lists them.
var settingsList = slices.Concat(
	[]*setting{
		{page: "server", section: "Rex Server", title: "Server status", kind: rowSetting, help: "Whether GoRex's server runs, since when, and its version.", row: (*settingsWindow).serverStatus},
		{page: "server", section: "Rex Server", title: "Compatibility", later: oneBuildOnly},
		{page: "server", section: "Pair from Another Device", title: "Remote Address", kind: rowSetting, help: "The address other devices of your tailnet reach this Mac's server at, and codes they scan for it and the saved hosts.",
			row: (*settingsWindow).remoteAddress},
		{page: "server", section: "Server Version", title: "Installed", kind: rowSetting, help: "The server this app runs on.", row: (*settingsWindow).serverVersion},
	},
	tailscaleServer,
	later(outOfScope, "general", "App Version", "Software Update", "Update Channel"),
	[]*setting{
		{page: "general", section: "Client Info", title: "Label", kind: rowSetting, help: "What client lists and rex -C call this app.", row: (*settingsWindow).clientLabel},
		{page: "general", section: "Client Info", title: "Remote Control", help: "Lets rex do and other clients run actions in this app.", get: func() any { return on(prefs.RemoteControl) },
			set: func(_ *shared, v any) error { b := v.(bool); prefs.RemoteControl = &b; return nil }},
	},
	generalSettings(),
	[]*setting{
		{page: "remoteHosts", title: "Remote hosts", kind: rowSetting, wide: true, help: "The hosts the app can switch to.", row: (*settingsWindow).hostRows, foot: (*settingsWindow).addHostButton},
	},
	later(outOfScope, "remoteHosts", "Install Rex on Other Devices", "Use on iOS and iPadOS"),
	[]*setting{
		{page: "remoteHosts", section: "Install Rex on Other Devices", title: "Set up a new server", kind: rowSetting, wide: true,
			help: "How to install a server on another machine.", row: (*settingsWindow).newServerCard},
	},
	later(phaseRemote, "remoteHosts", "SSH", "SSH agent", "SSH agent socket", "SSH agent status"),
	[]*setting{
		{page: "interface", section: "Appearance", title: "Color scheme", key: "interface.appearance.scheme", act: "Color Scheme", kind: choiceSetting,
			help: "Light, dark, or as the system is.", values: []string{"auto", "light", "dark"}, labels: []string{"Auto", "Light", "Dark"},
			get: func() any { return map[string]string{"": "auto"}[prefs.Appearance] + prefs.Appearance },
			set: func(s *shared, v any) error {
				prefs.Appearance = strings.TrimPrefix(v.(string), "auto")
				applyAppearance()
				if w := s.front(); w != nil {
					w.keysChanged()
				}
				return nil
			}},
	},
	interfaceSettings(),
	[]*setting{
		{page: "interface", section: "Quick Terminal", title: "Shortcut", kind: rowSetting, help: "Shows or hides the quick terminal from any app.", row: (*settingsWindow).quickTerminalKey},
	},
	quickSettings(),
	[]*setting{themeSetting(false), extendedSetting(false), themeSetting(true), extendedSetting(true)},
	[]*setting{
		{page: "themes", section: "Import Theme", title: "Import a Ghostty or iTerm theme file", kind: rowSetting, help: "Themes are matched to an appearance based on their background color.",
			row: (*settingsWindow).importControl},
	},
	typography,
	[]*setting{
		{page: "terminal", section: "Typography", title: "Font size", key: "terminal.typography.size", act: "Terminal Font Size", kind: numberSetting,
			help: "The size of terminal text, in points, that Reset Font Size returns to.", lo: 6, hi: 40, step: 1, def: defaultFontSize,
			get: func() any { return float64(prefs.FontSize) },
			set: func(s *shared, v any) error {
				prefs.FontSize = float32(v.(float64))
				termFont = terminalFont()
				return nil
			}},
	},
	terminalRest,
	[]*setting{
		{page: "integrations", section: "Coding Agents", title: "Integrate with available agents", help: "Installs GoRex's skill and session hook into Claude Code, Codex, OpenCode and Pi, as rex skill setup does.",
			get: func() any { return agentState.integrated }, set: func(_ *shared, v any) error { return integrateAgents(v.(bool), agentState.naming) }},
		{page: "integrations", section: "Agent Behavior", title: "Let agents name sessions", help: "Agents label their session after their task, from their next session.",
			get: func() any { return agentState.naming }, set: func(_ *shared, v any) error { return integrateAgents(true, v.(bool)) },
			shown: func() bool { return agentState.integrated }},
		{page: "notifications", section: "In-App Notifications", title: "Notification position", key: "notifications.overview.position", act: "Notification Position", kind: choiceSetting,
			help: "Where notices show in the window.", values: noticePositions,
			labels: []string{"Top Left", "Top Center", "Top Right", "Bottom Left", "Bottom Center", "Bottom Right"},
			get:    func() any { return noticePosition() }, set: func(_ *shared, v any) error { prefs.NotificationPosition = v.(string); return nil }},
		{page: "notifications", section: "Program Activity", title: "Show activity in tabs", key: "notifications.activity.tab_activity", act: "Show Activity in Tabs",
			help: "Tabs and the sidebar show what their programs report: working, blocked, failed or done."},
		{page: "notifications", section: "Program Activity", title: "Include idle processes in activity", key: "notifications.activity.idle_in_activity", act: "Include Idle Processes in Activity",
			help: "Activity keeps listing programs that say they are idle."},
		{page: "notifications", section: "Program Activity", title: "Animate blocked tabs", help: "The icon of a tab whose program waits pulses; off, it stays still.",
			get: func() any { return !prefs.StillBlockedTabs }, set: func(_ *shared, v any) error { prefs.StillBlockedTabs = !v.(bool); return nil }},
		{page: "notifications", section: "Program Activity", title: "Show system notifications", key: "notifications.activity.system_notifications", act: "Show System Notifications",
			help: "While GoRex is in the background, a program's report raises a system notification, which opens its tab."},
		{page: "notifications", section: "Program Activity", title: "Badge Dock icon", key: "notifications.activity.dock_badge", act: "Badge Dock Icon",
			help: "The Dock icon counts the tabs whose programs wait, failed or finished unseen."},
		toggleOn("notifications", "Program Activity", "Play sounds", "notifications.activity.sounds", "Play Activity Sounds",
			"Programs that block, fail or finish play the sound their state names below.", &prefs.ActivitySounds),
		number("notifications", "Program Activity", "Sound volume", "notifications.activity.sound_volume", "Activity Sound Volume",
			"How loud the sounds play, in percent of their own volume.", &prefs.SoundVolume, 0, 200, 10, 100),
	},
	statusSettings(),
	[]*setting{
		{page: "notifications", section: "System Notifications", title: "Terminal notifications", key: "notifications.macos.terminal_notifications", act: "Terminal Notifications",
			help: "Programs can notify with OSC 9 or OSC 777."},
	},
	tailscaleNotices,
	[]*setting{
		{page: "developer", section: "Developer Mode", title: "Developer Mode", help: "Shows the settings below.",
			get: func() any { return prefs.DeveloperMode }, set: func(_ *shared, v any) error { prefs.DeveloperMode = v.(bool); return nil }},
	},
	developerOnly([]*setting{then(choice("developer", "Experimental Features", "Terminal anchoring", "developer.experimental.terminal_anchor", "Terminal Anchoring",
		"Terminal text sits at the top of each pane, or at the bottom, the room left over above it.", &prefs.TerminalAnchor, "top",
		[]string{"top", "bottom"}, []string{"Top", "Bottom"}), anchorChanged)}),
	developerOnly([]*setting{{page: "developer", section: "Experimental Features", title: "New quick switcher", key: "developer.experimental.new_quick_switcher", act: "New Quick Switcher",
		help: "Go to Anything, Go to Session and View Activity share one list, with views of sessions, blocks and programs reporting activity.",
		get:  func() any { return prefs.NewQuickSwitcher }, set: func(_ *shared, v any) error { prefs.NewQuickSwitcher = v.(bool); return nil }}}),
	developerOnly([]*setting{then(toggle("developer", "Experimental Features", "Advanced appearance", "", "",
		"Shows Advanced customization on the Interface page, for window transparency and the inactive appearance.", &prefs.AdvancedAppearance),
		func(s *shared) { s.windowVibrancy() })}),
	tailscaleDeveloper,
	developerOnly([]*setting{{page: "developer", section: "Local API", title: "Local API URL", kind: rowSetting, help: "Where GoRex's server listens on this machine.", row: (*settingsWindow).localAPI}}),
	developerOnly(later(outOfScope, "developer", "Web Client Origins", "Allowed origins", "Origin pattern")),
)

// The toggles above with Rex's keys and no get read and write these.
func init() {
	fields := map[string]**bool{
		"notifications.activity.tab_activity":         &prefs.StatusInTabs,
		"notifications.activity.idle_in_activity":     &prefs.IdleInActivity,
		"notifications.activity.system_notifications": &prefs.ActivityNotices,
		"notifications.activity.dock_badge":           &prefs.ActivityDockBadge,
		"notifications.macos.terminal_notifications":  &prefs.TerminalNotices,
	}
	for _, s := range settingsList {
		if p, ok := fields[s.key]; ok {
			s.get, s.set = boolOf(p)
		}
	}
}

// developerOnly shows settings only in Developer Mode, as Rex does.
func developerOnly(ss []*setting) []*setting {
	for _, s := range ss {
		s.shown = func() bool { return prefs.DeveloperMode }
	}
	return ss
}

// statusSettings are Program Activity's settings of each state.
func statusSettings() []*setting {
	var out []*setting
	for _, st := range []struct{ state, title string }{{"working", "Working"}, {"blocked", "Blocked"}, {"error", "Error"}, {"done", "Done"}} {
		out = append(out, &setting{page: "notifications", section: "Program Activity", title: st.title, key: "notifications.activity.status_" + st.state,
			act: st.title + " Status Activity", kind: statusSetting, help: fmt.Sprintf("What a program does that reports it is %s: its tab, notifications and the Dock badge.", strings.ToLower(st.title)),
			get: func() any { return statusOf(st.state) },
			set: func(_ *shared, v any) error {
				if prefs.StatusPrefs == nil {
					prefs.StatusPrefs = map[string]statusPref{}
				}
				prefs.StatusPrefs[st.state] = v.(statusPref)
				return nil
			}})
	}
	return out
}

// noticePositions are where notices show, as Rex's Notification Position
// spells them.
var noticePositions = []string{"top_left", "top_center", "top_right", "bottom_left", "bottom_center", "bottom_right"}

// noticePosition is where notices show: at the top in the middle unless
// set, as GoRex showed them (Rex's default is unpublished).
func noticePosition() string {
	if slices.Contains(noticePositions, prefs.NotificationPosition) {
		return prefs.NotificationPosition
	}
	return "top_center"
}

// agentState is what the agents have installed, as the Settings window
// last read it.
var agentState struct{ integrated, naming bool }

// readAgents reads what the agents of the account's home have installed:
// integrated when one has GoRex's skill current.
func readAgents() {
	agentState.integrated, agentState.naming = false, true
	e, err := agentskill.ThisAccount()
	if err != nil {
		return
	}
	for _, h := range agentskill.Report(e, false).Harnesses {
		if len(h.Items) > 0 && h.Items[0].State == agentskill.Current {
			agentState.integrated = true
			if h.SessionNaming != nil {
				agentState.naming = *h.SessionNaming
			}
		}
	}
}

// integrateAgents installs GoRex's skill and hook into the agents found,
// naming sessions or not, or removes them from every agent.
func integrateAgents(integrate, naming bool) error {
	defer readAgents()
	e, err := agentskill.ThisAccount()
	if err != nil {
		return err
	}
	var r agentskill.Result
	if integrate {
		r, err = agentskill.Setup(e, agentskill.Options{SessionNaming: &naming})
	} else {
		r, err = agentskill.Remove(e, agentskill.Options{})
	}
	if err != nil {
		return err
	}
	_, err = stepsDone(r)
	return err
}

// stepsDone are the agents a setup or removal changed, and an error
// naming those it failed for.
func stepsDone(r agentskill.Result) ([]string, error) {
	var done, failed []string
	for _, st := range r.Steps {
		for _, id := range st.Harnesses {
			name := agentskill.Name(id)
			switch {
			case st.Change == agentskill.Failed || st.Change == agentskill.Conflict:
				failed = append(failed, fmt.Sprintf("%s's %s: %s", name, st.Kind, cmp.Or(st.Error, "another skill called rex is there")))
			case !slices.Contains(done, name):
				done = append(done, name)
			}
		}
	}
	if len(failed) > 0 {
		return done, errors.New(strings.Join(failed, "; "))
	}
	return done, nil
}

// settingNamed is the setting of a key, nil for none.
func settingNamed(key string) *setting {
	i := slices.IndexFunc(settingsList, func(s *setting) bool { return s.key == key })
	if i < 0 {
		return nil
	}
	return settingsList[i]
}

// change sets a setting, saves the settings and redraws every window.
func (s *shared) change(st *setting, v any) error {
	err := st.set(s, v)
	saveSettings()
	s.redraw()
	return err
}

// settingActions are the actions of the settings GoRex has, in the order
// of Rex's list of actions: notifications first, the interface's sections
// mostly as its page has them, but for the four named here, and the
// General page's interface settings last.
func settingActions() []*action {
	var out []*action
	for _, st := range settingsList {
		if st.key != "" && st.later == "" {
			out = append(out, st.action())
		}
	}
	order := []string{"notifications", "interface.appearance", "interface.toolbar", "interface.tab_behavior", "interface.tab_closing", "interface",
		"interface.app_icon", "interface.launch", "themes", "terminal", "remote_hosts", "developer"}
	rankOf := func(act *action) int {
		key := strings.TrimPrefix(act.name, "client.setting.")
		rank := -1
		for i, o := range order {
			if strings.HasPrefix(key, o+".") && (rank < 0 || len(o) > len(order[rank])) {
				rank = i
			}
		}
		return rank
	}
	slices.SortStableFunc(out, func(x, y *action) int { return rankOf(x) - rankOf(y) })
	return out
}

// action is client.setting.<key>, with Rex's arguments: a toggle's value,
// else toggled; a choice's, else the next; a number's value, steps up or
// down, or reset; a state's switches, else all of it toggled.
func (st *setting) action() *action {
	boolean := map[string]any{"type": "boolean"}
	act := &action{name: "client.setting." + st.key, title: st.act, group: "Settings"}
	fail := func(a *App, err error) {
		if err != nil {
			a.err = st.act + ": " + err.Error()
		}
	}
	switch st.kind {
	case toggleSetting:
		act.args = argsOf(map[string]any{"value": boolean})
		act.run = func(a *App, args map[string]any) {
			v, ok := args["value"].(bool)
			if !ok {
				v = !st.get().(bool)
			}
			fail(a, a.change(st, v))
		}
	case choiceSetting:
		values := slices.DeleteFunc(slices.Clone(st.values), func(v string) bool { return slices.Contains(st.windowOnly, v) })
		act.args = argsOf(map[string]any{"value": map[string]any{"type": "string", "enum": values}})
		act.run = func(a *App, args map[string]any) {
			v, ok := args["value"].(string)
			if !ok {
				v = st.next()
			}
			if unit, lacked := st.lacks[v]; lacked || !slices.Contains(values, v) {
				fail(a, fmt.Errorf("GoRex has no %q yet (%s)", v, unit))
				return
			}
			fail(a, a.change(st, v))
		}
	case numberSetting:
		integer := map[string]any{"type": "integer"}
		act.args = map[string]any{"type": "object", "minProperties": 1, "properties": map[string]any{
			"value": map[string]any{"type": "number"}, "increase": integer, "decrease": integer, "reset": boolean}}
		act.run = func(a *App, args map[string]any) {
			v := st.get().(float64)
			if r, _ := args["reset"].(bool); r {
				v = st.def
			}
			if n, ok := args["value"].(float64); ok {
				v = n
			}
			up, _ := args["increase"].(float64)
			down, _ := args["decrease"].(float64)
			v = math.Min(math.Max(v+(up-down)*st.step, st.lo), st.hi)
			fail(a, a.change(st, v))
		}
	case statusSetting:
		act.args = argsOf(map[string]any{"value": boolean, "tabs": boolean, "notifications": boolean, "dock_badge": boolean, "sound": boolean,
			"sound_name": map[string]any{"type": "string", "enum": strings.Split(statusSoundOf, ", ")}})
		act.run = func(a *App, args map[string]any) {
			p := st.get().(statusPref)
			if len(args) == 0 {
				p.Enabled = !p.Enabled
			}
			for name, f := range map[string]*bool{"value": &p.Enabled, "tabs": &p.Tabs, "notifications": &p.Notifications, "dock_badge": &p.DockBadge, "sound": &p.Sound} {
				if v, ok := args[name].(bool); ok {
					*f = v
				}
			}
			if v, ok := args["sound_name"].(string); ok {
				p.SoundName = v
			}
			fail(a, a.change(st, p))
		}
	case textSetting:
		act.args = argsOf(map[string]any{"value": map[string]any{"type": "string"}}, "value")
		act.run = func(a *App, args map[string]any) {
			v, _ := args["value"].(string)
			fail(a, a.change(st, v))
		}
	default:
		panic("a setting of no action's kind has a key: " + st.key)
	}
	return act
}

// next is the choice after the setting's value, of those GoRex has and
// the action takes.
func (st *setting) next() string {
	i := slices.Index(st.values, st.get().(string))
	for {
		i = (i + 1) % len(st.values)
		if _, lacked := st.lacks[st.values[i]]; !lacked && !slices.Contains(st.windowOnly, st.values[i]) {
			return st.values[i]
		}
	}
}
