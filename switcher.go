package main

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
)

// The New Quick Switcher's views, as Rex's names them: the sessions, the
// blocks of every session, and the blocks whose programs report their
// status.
const (
	switchSessions = iota
	switchBlocks
	switchActivity
)

var switcherViews = []string{"Sessions", "Blocks", "Activity"}

// openList opens Go to Anything's, Change Session…'s or View Activity…'s
// list, kind; with Rex's New Quick Switcher on, the one list at its view
// instead, or that view of it when it is open at another.
// Inferred: which view Go to Anything opens at (Blocks); Rex's binary
// names the views' list, not which action shows which.
func (a *App) openList(kind paletteKind, view int) {
	if !prefs.NewQuickSwitcher {
		a.togglePalette(kind)
		return
	}
	if a.paletteOpen && a.paletteFor == paletteSwitcher && a.switcherView != view {
		a.switcherView, a.paletteSel = view, 0
		return
	}
	a.togglePalette(paletteSwitcher)
	a.switcherView = view
}

// switcherItems are the New Quick Switcher's rows in its view, under
// their host and, but for sessions, their session, each with its state
// and how long ago it reported it, those match keeps.
// shortcut: a block whose program reports nothing shows no state or age,
// where Rex's may show it idle since its last output; GoRex's app keeps
// no such time for blocks of other sessions.
func (a *App) switcherItems(match func(string) bool) []paletteItem {
	host := a.hostName()
	var items []paletteItem
	for _, ss := range a.worldSessions() {
		tabs, _ := a.sessionTabs(ss.ID)
		if a.switcherView == switchSessions {
			var best statusRecord
			found := false
			for _, t := range tabs {
				if r, ok := a.world.tabStatus(t); ok && (!found || r.urgent(best)) {
					best, found = r, true
				}
			}
			if match(ss.Label) {
				items = append(items, paletteItem{title: ss.Label, detail: fmt.Sprintf("%d tabs", len(tabs)), host: host, glyph: "layout-grid",
					state: stateAge(best, found), run: func() { a.goToSession(ss.ID) }})
			}
			continue
		}
		for _, t := range tabs {
			for _, p := range t.panes() {
				r, ok := a.world.blockStatus(p.Block)
				if a.switcherView == switchActivity && !(ok && inActivity(r.State)) {
					continue
				}
				name, detail := p.label()
				if r.App != "" && p.name == "" {
					name = r.App
				}
				if s := r.say(); s != "" {
					detail = s
				}
				if match(ss.Label + " " + name + " " + detail) {
					items = append(items, paletteItem{title: name, detail: detail, host: host, group: ss.Label, glyph: paneProgram(p).Glyph,
						state: stateAge(r, ok), run: func() { a.openTab(ss.ID, t.WID, p.Block) }})
				}
			}
		}
	}
	return items
}

// stateAge is a record's state and how long ago it was reported, as
// "Done 22h"; nothing without one.
func stateAge(r statusRecord, ok bool) string {
	if !ok {
		return ""
	}
	return strings.TrimSpace(states[rank(r.State)].title + " " + ago(r.UpdatedAt))
}

// ago is how long ago t was, in its largest whole unit, as "22h".
func ago(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := max(time.Since(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// searchItems are the command palette's rows above its commands for a
// query, as Rex's searches sessions and tabs with its commands: the tabs
// of every session whose names match, each with its host and session,
// then the sessions.
// Inferred: where Rex lists the sessions; its palette's placeholder
// names them, the rows seen were tabs and commands.
func (a *App) searchItems(match func(string) bool) []paletteItem {
	host := a.hostName()
	var tabs, sessions []paletteItem
	for _, ss := range a.worldSessions() {
		if match(ss.Label) {
			sessions = append(sessions, paletteItem{title: ss.Label, detail: host, group: "Sessions", glyph: "layout-grid", run: func() { a.goToSession(ss.ID) }})
		}
		ts, _ := a.sessionTabs(ss.ID)
		for _, t := range ts {
			if name, detail := t.label(); match(name + " " + detail) {
				tabs = append(tabs, paletteItem{title: name, detail: host + " · " + ss.Label, group: "Tabs", glyph: tabGlyph(t), run: func() { a.openTab(ss.ID, t.WID, "") }})
			}
		}
	}
	return append(tabs, sessions...)
}

// paletteTitles are the command palette's titles of settings that Rex's
// gives words of their own, from its binary: a toggle's to turn it on,
// then off, a choice's or a number's to change it. The others' are
// "Enable" and "Disable", or "Change", and the action's title.
var paletteTitles = map[string][]string{
	"notifications.activity.tab_activity":         {"Show Activity in Tabs", "Hide Activity in Tabs"},
	"notifications.activity.system_notifications": {"Show System Notifications", "Hide System Notifications"},
	"notifications.activity.dock_badge":           {"Enable Dock Icon Badge", "Disable Dock Icon Badge"},
	"notifications.activity.idle_in_activity":     {"Include Idle Processes in Activity", "Exclude Idle Processes from Activity"},
	"terminal.keyboard.sequence_hints":            {"Show Key Sequence Hints", "Hide Key Sequence Hints"},
	"terminal.path_browser.recent_paths":          {"Show Recently Used Paths", "Hide Recently Used Paths"},
	"interface.launch.show_window":                {"Enable Show Window on Launch", "Disable Show Window on Launch"},
	"terminal.advanced_fonts.ligatures":           {"Enable Terminal Font Ligatures", "Disable Terminal Font Ligatures"},
	"interface.app_icon.show_app_icon":            {"Change App Icon Visibility"},
	"interface.tabs.color":                        {"Change Tab Icon Color"},
	"terminal.keyboard.option":                    {"Change Option Key Behavior"},
	"terminal.cursor.blink":                       {"Change Cursor Blink Interval"},
}

// settingRow makes an action's palette row its setting's, as Rex's
// palette shows settings: a toggle's says what choosing it does, and a
// choice's or a number's shows the value it has and opens its values.
func (a *App) settingRow(it *paletteItem, st *setting) {
	words := paletteTitles[st.key]
	switch st.kind {
	case toggleSetting:
		if len(words) < 2 {
			words = []string{"Enable " + st.act, "Disable " + st.act}
		}
		it.title = words[0]
		if st.get().(bool) {
			it.title = words[1]
		}
	case choiceSetting, numberSetting:
		it.title = "Change " + st.act
		if len(words) == 1 {
			it.title = words[0]
		}
		it.detail, it.more = st.shownValue(), true
		it.run = func() { a.openValues(st) }
	}
}

// shownValue is a choice's or a number's value as the palette shows it.
func (st *setting) shownValue() string {
	if st.kind == numberSetting {
		return strconv.FormatFloat(st.get().(float64), 'f', -1, 64)
	}
	if i := slices.Index(st.values, st.get().(string)); i >= 0 && i < len(st.labels) {
		return st.labels[i]
	}
	return st.get().(string)
}

// openValues opens the palette on a setting's values, the one it has
// selected, or for a number on a field to type one.
func (a *App) openValues(st *setting) {
	a.togglePalette(paletteValues)
	a.valueSetting = st
	a.paletteSel = max(slices.Index(a.valueItemValues(), st.get()), 0)
}

// valueItemValues are the values the palette lists for the setting, as
// its action takes them.
func (a *App) valueItemValues() []any {
	st := a.valueSetting
	var out []any
	for _, v := range st.values {
		if _, lacked := st.lacks[v]; !lacked && !slices.Contains(st.windowOnly, v) {
			out = append(out, v)
		}
	}
	return out
}

// valueItems are the rows of a setting's values, those match keeps.
func (a *App) valueItems(match func(string) bool) []paletteItem {
	st := a.valueSetting
	act := actionNamed("client.setting." + st.key)
	var items []paletteItem
	for _, v := range a.valueItemValues() {
		label := v.(string)
		if i := slices.Index(st.values, label); i < len(st.labels) {
			label = st.labels[i]
		}
		if !match(label) {
			continue
		}
		glyph := "command"
		if v == st.get() {
			glyph = "check"
		}
		items = append(items, paletteItem{title: label, glyph: glyph, run: func() { act.run(a, map[string]any{"value": v}) }})
	}
	return items
}

// setTypedValue sets the number setting whose values the palette asks
// for to the number typed.
func (a *App) setTypedValue(text string) {
	n, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil {
		a.err = a.valueSetting.act + ": " + strconv.Quote(text) + " is not a number"
		return
	}
	actionNamed("client.setting."+a.valueSetting.key).run(a, map[string]any{"value": n})
}

// switcherKeys move the New Quick Switcher between its views: Tab to the
// next, ⇧Tab to the one before.
// Inferred: Rex's keys for the views are not in its binary's text.
func (a *App) switcherKeys(c *ui.Context) {
	if a.paletteFor != paletteSwitcher {
		return
	}
	n := len(switcherViews)
	switch {
	case c.Shortcut(0, ui.KeyTab):
		a.switcherView, a.paletteSel = (a.switcherView+1)%n, 0
	case c.Shortcut(ui.Shift, ui.KeyTab):
		a.switcherView, a.paletteSel = (a.switcherView+n-1)%n, 0
	}
}

// switcherBar draws the New Quick Switcher's views, the one shown
// selected; clicking one shows it.
func (a *App) switcherBar(c *ui.Context, k *colors) {
	ui.Row(c).Padding(8, 12).Gap(6).BorderWidth(0, 0, 1, 0).BorderColor(k.panelBorder).Children(func() {
		for i, v := range switcherViews {
			b := ui.Text(c.Key("view "+v), v).FontSize(12.5).FontWeight(500).Padding(3, 10).Radius(10).Cursor(ui.CursorPointer).Role(ui.RoleButton)
			switch {
			case i == a.switcherView:
				b.Background(k.panelSel).TextColor(k.text)
			case b.Hovered():
				b.Background(k.hover).TextColor(k.textMuted)
			default:
				b.TextColor(k.textMuted)
			}
			if b.Clicked() {
				a.switcherView, a.paletteSel = i, 0
			}
		}
	})
}

// cmdEnter is how the palette's footer shows ⌘↩.
func cmdEnter() string {
	if runtime.GOOS == "darwin" {
		return "⌘↩"
	}
	return "Ctrl+↩"
}

// bindKey has ⌘↩ in the command palette change the selected action's
// shortcut, as Change Shortcut… would once that action is chosen.
func (a *App) bindKey(c *ui.Context, in ui.Element, it paletteItem) {
	if it.bind == nil {
		return
	}
	in.HandleInput(func(ev ui.InputEvent) bool {
		if ev.Kind != ui.InputKeyDown || ev.Mods != ui.Cmd || ev.Key != ui.KeyEnter {
			return false
		}
		a.paletteOpen = false
		it.bind()
		c.Invalidate()
		return true
	})
}

// paletteFooter draws the command palette's keys for the selected row:
// Change Keybinding (⌘↩) for an action, and Action (↩).
func (a *App) paletteFooter(c *ui.Context, k *colors, it paletteItem) {
	hint := func(label, key string) {
		ui.Text(c, label).FontSize(12).TextColor(k.textMuted)
		ui.Text(c, key).FontSize(12).TextColor(k.textFaint).Padding(1, 6).Radius(5).Background(k.hover)
	}
	ui.Row(c).Padding(8, 14).Gap(6).AlignItems(ui.Center).BorderWidth(1, 0, 0, 0).BorderColor(k.panelBorder).Children(func() {
		ui.Spacer(c)
		if it.bind != nil {
			hint("Change Keybinding", cmdEnter())
			ui.Box(c).Width(8)
		}
		hint("Action", "↩")
	})
}
