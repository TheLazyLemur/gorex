package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// The Shortcuts page of Settings lists every action with its keys and
// where each comes from, records, removes and resets them in the layer of
// recorded shortcuts Change Shortcut… keeps, copies that layer as Lua,
// and takes up a change made to it on disk.

// shortcutsPage draws the Shortcuts page.
func (w *settingsWindow) shortcutsPage(c *ui.Context, k *colors) {
	a := w.app()
	if a == nil {
		ui.Text(c, "Open a window to change shortcuts.").FontSize(13).TextColor(k.textFaint)
		return
	}
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		f := ui.TextInput(c, &w.filter).Placeholder("Filter").Label("Filter Shortcuts").Grow(1)
		if w.filterReq {
			f.Focus()
			w.filterReq = false
		}
		if ui.Button(c, "Copy Config File Path").Clicked() {
			a.copyConfigPath()
		}
		if ui.Button(c, "Copy as Lua").Clicked() {
			c.Services().WriteClipboard(shortcutsLua(prefs.Shortcuts))
		}
		if ui.Button(c, "Reset All").Clicked() {
			go func() {
				res, err := mygo.Dialog.Message(mygo.MessageOptions{Parent: w.win, Type: mygo.MessageWarning,
					Message: "Reset every shortcut recorded in GoRex?",
					Detail:  "The keys go back to the configuration file's and GoRex's own. Copy as Lua keeps a copy to paste into init.lua.",
					Buttons: []string{"Reset All", "Cancel"}})
				if err == nil && res.Button == 0 {
					a.update(a.resetAllShortcuts)
				}
			}()
		}
	})
	q := strings.ToLower(strings.TrimSpace(w.filter))
	match := func(title, name string) bool {
		return q == "" || strings.Contains(strings.ToLower(title), q) || strings.Contains(name, q)
	}
	card := func(head string, rows func()) {
		ui.Text(c, head).FontSize(13).FontWeight(600).TextColor(k.textMuted).Margin(8, 0, 0, 2)
		ui.Column(c).Radius(10).Background(k.card).Border(1, k.cardBorder).Padding(2, 14).Children(rows)
	}
	var global []*action
	for _, name := range globalActions {
		if act := actionNamed(name); match(act.title, name) {
			global = append(global, act)
		}
	}
	if len(global) > 0 {
		card("Global", func() {
			for _, act := range global {
				w.shortcutRow(c, k, a, act.name, act.title, true)
			}
		})
	}
	for i := 0; i < len(actions); {
		group := actions[i].group
		var in []*action
		for ; i < len(actions) && actions[i].group == group; i++ {
			if act := actions[i]; !slices.Contains(globalActions, act.name) && match(act.title, act.name) {
				in = append(in, act)
			}
		}
		if len(in) > 0 {
			card(group, func() {
				for _, act := range in {
					w.shortcutRow(c, k, a, act.name, act.title, false)
				}
			})
		}
	}
	var lua []serverAction
	for _, sa := range a.serverActions {
		if sa.Kind == "lua" && match(sa.Title, sa.Name) {
			lua = append(lua, sa)
		}
	}
	if len(lua) > 0 {
		card("Configuration File", func() {
			for _, sa := range lua {
				w.shortcutRow(c, k, a, sa.Name, sa.Title, false)
			}
		})
	}
}

// shortcutRow draws an action's keys, each with where it comes from and
// a button that removes it, a button to record another, and one to reset
// the action's recorded changes; under them, keys another action shares.
func (w *settingsWindow) shortcutRow(c *ui.Context, k *colors, a *App, name, title string, global bool) {
	if global {
		ui.Row(c).Gap(10).Padding(8, 0).AlignItems(ui.Center).Children(func() {
			ui.Text(c, title).FontSize(13).TextColor(k.text).Grow(1).MinWidth(0)
			w.keyControls(c, k, name, title, prefs.GlobalShortcuts[name])
		})
		return
	}
	mine := slices.DeleteFunc(slices.Clone(a.bound), func(b keyBinding) bool { return b.Mode != "" || b.Action != name })
	var clashes []string
	ui.Row(c).Gap(10).Padding(8, 0).AlignItems(ui.Center).Children(func() {
		ui.Text(c, title).FontSize(13).TextColor(k.text).Grow(1).MinWidth(0)
		for _, b := range mine {
			label := sequenceLabel(b.Keys)
			ui.Row(c).Gap(5).Padding(2, 4, 2, 8).Radius(6).Background(k.hover).AlignItems(ui.Center).Children(func() {
				ui.Text(c, label).FontSize(12).TextColor(k.text)
				ui.Text(c, sourceLabel(b.Source)).FontSize(10.5).TextColor(k.textFaint)
				if iconButton(c, k, "x", "Remove "+label, 18, 11).Clicked() {
					a.removeShortcut(name, b.Keys, b.Source)
				}
			})
			for _, o := range a.bound {
				// Rex's own defaults share keys (⌘W): only a key changed clashes.
				if o.Mode == "" && o.Action != name && slices.Equal(o.Keys, b.Keys) && (o.Source != "default" || b.Source != "default") {
					clashes = append(clashes, fmt.Sprintf("%s is also %s's (%s).", label, actionTitle(a, o.Action), sourceLabel(o.Source)))
				}
			}
		}
		if ui.Button(c, "Record…").Label("Record a shortcut for " + title).Clicked() {
			w.recording = &recording{name, title}
		}
		if changed(name) && ui.Button(c, "Reset").Label("Reset "+title).Clicked() {
			w.askReset(a, name, title)
		}
	})
	for _, s := range clashes {
		ui.Text(c, s).FontSize(11.5).TextColor(k.attention).Padding(0, 0, 8, 0)
	}
}

// keyControls show a global action's key, and buttons that record and
// remove it.
func (w *settingsWindow) keyControls(c *ui.Context, k *colors, name, title, key string) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		label := "None"
		if key != "" {
			label = keyLabel(key)
		}
		ui.Text(c, label).FontSize(12.5).TextColor(k.textMuted)
		if ui.Button(c, "Record…").Label("Record a shortcut for " + title).Disabled(w.app() == nil).Clicked() {
			w.recording = &recording{name, title}
		}
		if key != "" && ui.Button(c, "Remove").Label("Remove the shortcut of "+title).Disabled(w.app() == nil).Clicked() {
			w.app().setShortcut(name, "")
		}
	})
}

// recorder takes the next key pressed as the shortcut the window records,
// added to the action's: Escape gives up.
// shortcut: as Change Shortcut…'s, keys the Edit menu takes never reach it.
func (w *settingsWindow) recorder(c *ui.Context, k *colors) {
	rec, a := w.recording, w.app()
	if rec == nil || a == nil {
		w.recording = nil
		return
	}
	ui.Row(c).Gap(10).Padding(10, 14).Radius(10).Background(k.panel).Border(1, k.panelBorder).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "Press the new shortcut for "+rec.title).FontSize(13).FontWeight(600).TextColor(k.text).Grow(1)
		ui.Text(c, "Escape cancels.").FontSize(12).TextColor(k.textFaint)
		box := ui.Box(c.Key("gorex.settings.record")).Size(0, 0).Focusable().HandleInput(func(ev ui.InputEvent) bool {
			if ev.Kind != ui.InputKeyDown {
				return true
			}
			if !(ev.Mods == 0 && ev.Key == ui.KeyEscape) {
				key, ok := spell(ev.Mods, ev.Key)
				if !ok {
					return true
				}
				a.addShortcut(rec.name, key)
			}
			w.recording = nil
			c.Invalidate()
			return true
		})
		if !box.Focused() {
			box.Focus()
		}
	})
}

// addShortcut gives an action key too, above the configuration file's:
// another action recorded on the key loses it, and a removal of the key
// from the action goes. A global action's key replaces its one.
func (a *App) addShortcut(name, key string) {
	if slices.Contains(globalActions, name) {
		a.setGlobalShortcut(name, key)
		return
	}
	l := &prefs.Shortcuts
	l.Bindings = slices.DeleteFunc(l.Bindings, func(b keyBinding) bool { return slices.Equal(b.Keys, []string{key}) })
	l.Removals = slices.DeleteFunc(l.Removals, func(r keyRemoval) bool { return r.Action == name && slices.Equal(r.Keys, []string{key}) })
	l.Bindings = append(l.Bindings, keyBinding{Keys: []string{key}, Action: name})
	a.shortcutsChanged()
}

// removeShortcut takes keys off an action: a recorded binding goes, and
// one of a layer beneath is removed by the recorded layer.
func (a *App) removeShortcut(name string, keys []string, source string) {
	l := &prefs.Shortcuts
	if source == shortcutLayer {
		l.Bindings = slices.DeleteFunc(l.Bindings, func(b keyBinding) bool { return b.Action == name && slices.Equal(b.Keys, keys) })
	} else {
		l.Removals = append(l.Removals, keyRemoval{Keys: keys, Action: name})
	}
	a.shortcutsChanged()
}

// changed reports whether the recorded layer changes an action's keys.
func changed(name string) bool {
	l := prefs.Shortcuts
	return slices.ContainsFunc(l.Bindings, func(b keyBinding) bool { return b.Action == name }) ||
		slices.ContainsFunc(l.Removals, func(r keyRemoval) bool { return r.Action == name }) ||
		slices.Contains(globalActions, name) && prefs.GlobalShortcuts[name] != ""
}

// resetTakes are the keys resetting an action takes back from the other
// actions recorded on them: those the recorded layer removed from it.
func resetTakes(name string) []string {
	var out []string
	for _, r := range prefs.Shortcuts.Removals {
		if r.Action == name && slices.ContainsFunc(prefs.Shortcuts.Bindings, func(b keyBinding) bool { return b.Action != name && slices.Equal(b.Keys, r.Keys) }) {
			out = append(out, strings.Join(r.Keys, ">"))
		}
	}
	return out
}

// askReset resets an action's shortcuts, asking first when that takes a
// key another action was given, as Rex does.
func (w *settingsWindow) askReset(a *App, name, title string) {
	taken := resetTakes(name)
	if len(taken) == 0 {
		a.resetShortcut(name)
		return
	}
	labels := make([]string, len(taken))
	for i, key := range taken {
		labels[i] = sequenceLabel(strings.Split(key, ">"))
	}
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{Parent: w.win, Type: mygo.MessageWarning,
			Message: "Reset the shortcuts of " + title + "?",
			Detail:  strings.Join(labels, ", ") + " goes back to " + title + " from the action recorded on it.",
			Buttons: []string{"Reset", "Cancel"}})
		if err == nil && res.Button == 0 {
			a.update(func() { a.resetShortcut(name) })
		}
	}()
}

// resetShortcut drops what the recorded layer changes of an action, its
// keys beneath coming back, those recorded on them for another action
// going.
func (a *App) resetShortcut(name string) {
	if slices.Contains(globalActions, name) {
		a.setGlobalShortcut(name, "")
		return
	}
	l := &prefs.Shortcuts
	taken := resetTakes(name)
	l.Bindings = slices.DeleteFunc(l.Bindings, func(b keyBinding) bool {
		return b.Action == name || slices.Contains(taken, strings.Join(b.Keys, ">"))
	})
	l.Removals = slices.DeleteFunc(l.Removals, func(r keyRemoval) bool { return r.Action == name })
	a.shortcutsChanged()
}

// resetAllShortcuts drops every recorded shortcut.
func (a *App) resetAllShortcuts() {
	prefs.Shortcuts = keyLayer{}
	a.shortcutsChanged()
}

// shortcutsChanged keeps the recorded layer and has the server resolve
// the keymap again.
func (a *App) shortcutsChanged() {
	saveSettings()
	go a.loadKeymap(a.keymapArgs())
}

// shortcutsLua is the recorded layer as init.lua would spell it.
// shortcut: Change Shortcut… and the Shortcuts page record no arguments,
// so none are written; write them when a recorded binding can carry some.
func shortcutsLua(l keyLayer) string {
	var b strings.Builder
	b.WriteString("-- The shortcuts recorded in GoRex, as a configuration file binds them.\n")
	b.WriteString("-- Once they are in init.lua, Reset All on the Shortcuts page of Settings takes them out of GoRex.\n")
	for _, r := range l.Removals {
		if r.Action == "" {
			fmt.Fprintf(&b, "rex.unbind(%s)\n", luaString(strings.Join(r.Keys, ">")))
		} else {
			fmt.Fprintf(&b, "rex.unbind(%s, %s)\n", luaString(strings.Join(r.Keys, ">")), luaString(r.Action))
		}
	}
	for _, bd := range l.Bindings {
		fmt.Fprintf(&b, "rex.bind(%s, %s)\n", luaString(strings.Join(bd.Keys, ">")), luaString(bd.Action))
	}
	return b.String()
}

// luaString is s as a Lua string.
func luaString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// sequenceLabel shows a key or a sequence of keys.
func sequenceLabel(keys []string) string {
	labels := make([]string, len(keys))
	for i, key := range keys {
		labels[i] = keyLabel(key)
	}
	return strings.Join(labels, " ")
}

// sourceLabel says where a key comes from: GoRex, Settings, or a file
// and line.
func sourceLabel(source string) string {
	switch source {
	case "default":
		return "Default"
	case shortcutLayer:
		return "Settings"
	}
	return filepath.Base(source)
}

// actionTitle is an action's title, of the app's or the configuration
// file's, else its name.
func actionTitle(a *App, name string) string {
	if act := actionNamed(name); act != nil {
		return act.title
	}
	for _, sa := range a.serverActions {
		if sa.Name == name && sa.Title != "" {
			return sa.Title
		}
	}
	return name
}

// settingsWritten is when settings.json was last written or read here,
// in Unix nanoseconds: a later change is another's.
var settingsWritten atomic.Int64

// modTime is when a file last changed, in Unix nanoseconds, 0 for none.
func modTime(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

// watchSettings takes up the recorded shortcuts settings.json holds when
// another program changes it, as Rex's app takes up a change to its
// shortcuts file, checking each second. It runs once, for as long as the
// app does.
func (s *shared) watchSettings() {
	if s.watching.Swap(true) {
		return
	}
	for range time.Tick(time.Second) {
		if modTime(settingsPath()) != settingsWritten.Load() {
			if w := s.front(); w != nil {
				w.update(w.takeSettingsFile)
			}
		}
	}
}

// takeSettingsFile reads the recorded shortcuts from settings.json, on
// the main thread, and resolves the keymap again when they changed.
func (a *App) takeSettingsFile() {
	settingsWritten.Store(modTime(settingsPath()))
	var disk struct {
		Shortcuts keyLayer `json:"shortcuts"`
	}
	b, err := os.ReadFile(settingsPath())
	if err != nil || json.Unmarshal(b, &disk) != nil || reflect.DeepEqual(disk.Shortcuts, prefs.Shortcuts) {
		return
	}
	prefs.Shortcuts = disk.Shortcuts
	go a.loadKeymap(a.keymapArgs())
}
