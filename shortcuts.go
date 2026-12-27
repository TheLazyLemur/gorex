package main

import (
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"

	"gorex/internal/keys"
)

// keyLayer is a layer of the keymap the app keeps itself: the shortcuts a
// person recorded with Change Shortcut…, which client.keymap stacks above
// the configuration file as its "settings" override, as Rex's app does.
type keyLayer struct {
	Bindings []keyBinding `json:"bindings,omitempty"`
	Removals []keyRemoval `json:"removals,omitempty"`
}

// keyRemoval takes an action off keys of the layers beneath.
type keyRemoval struct {
	Keys   []string `json:"keys"`
	Action string   `json:"action,omitempty"`
}

// recording is the action Change Shortcut… records a key for.
type recording struct{ name, title string }

// editShortcut opens the palette to choose the action whose shortcut to
// change, as client.shortcuts.edit does.
func (a *App) editShortcut() {
	a.togglePalette(paletteShortcut)
}

// setShortcut makes key the action's one shortcut outside the modes,
// above the configuration file's, or with key "" leaves it none: the keys
// it has beneath come off, another action recorded on the key loses it,
// and the layer is kept in the settings.
func (a *App) setShortcut(name, key string) {
	if slices.Contains(globalActions, name) {
		a.setGlobalShortcut(name, key)
		return
	}
	l := &prefs.Shortcuts
	l.Bindings = slices.DeleteFunc(l.Bindings, func(b keyBinding) bool {
		return b.Action == name || key != "" && slices.Equal(b.Keys, []string{key})
	})
	for _, b := range a.bound {
		r := keyRemoval{Keys: b.Keys, Action: name}
		if b.Mode == "" && b.Action == name && b.Source != shortcutLayer && !slices.ContainsFunc(l.Removals, func(o keyRemoval) bool {
			return o.Action == name && slices.Equal(o.Keys, r.Keys)
		}) {
			l.Removals = append(l.Removals, r)
		}
	}
	if key != "" {
		l.Bindings = append(l.Bindings, keyBinding{Keys: []string{key}, Action: name})
	}
	saveSettings()
	go a.loadKeymap(a.keymapArgs())
}

// shortcutLayer names the layer of recorded shortcuts.
const shortcutLayer = "settings"

// recordShortcut draws Change Shortcut…'s prompt while it records, and
// takes the next key pressed as the action's shortcut: Escape gives up,
// and Backspace or Delete leaves the action without one.
// shortcut: keys the Edit menu's items take (⌘C, ⌘V, ⌘X, ⌘A, ⌘Z, ⇧⌘Z)
// never reach the prompt; record them when the Edit menu runs actions.
func (a *App) recordShortcut(c *ui.Context, k *colors) {
	if a.recording == nil {
		return
	}
	open := true
	rec := *a.recording
	done := func() {
		a.stopRecording()
		c.Invalidate()
	}
	ui.DialogBase(c, &open, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop).Justify(ui.Start).Padding(78, 0, 0, 0)
		panel.Width(420).Radius(16).Background(k.panel).Border(1, k.panelBorder).Padding(18, 20).Gap(8).
			Shadow(0, 24, 60, -8, ui.RGBA(0, 0, 0, 0.28))
		ui.Text(c, "Press the new shortcut for "+rec.title).FontSize(14.5).FontWeight(600).TextColor(k.text)
		ui.Text(c, "Escape cancels; Backspace removes the shortcut.").FontSize(12.5).TextColor(k.textFaint)
		box := ui.Box(c.Key("gorex.record")).Size(0, 0).Focusable().HandleInput(func(ev ui.InputEvent) bool {
			if ev.Kind != ui.InputKeyDown {
				return true
			}
			switch {
			case ev.Mods == 0 && ev.Key == ui.KeyEscape:
			case ev.Mods == 0 && (ev.Key == ui.KeyBackspace || ev.Key == ui.KeyDelete):
				a.setShortcut(rec.name, "")
			default:
				key, ok := spell(ev.Mods, ev.Key)
				if !ok {
					return true
				}
				a.setShortcut(rec.name, key)
			}
			done()
			return true
		})
		if !box.Focused() {
			box.Focus()
		}
	})
	if !open {
		done()
	}
}

// takeMenuKey takes a key of the menu bar's, which it runs before the
// prompt hears it, as the shortcut recorded.
func (a *App) takeMenuKey(key string) {
	if a.recording != nil {
		a.setShortcut(a.recording.name, key)
		a.stopRecording()
	}
}

// stopRecording ends Change Shortcut…, the focused pane having the
// keyboard back.
func (a *App) stopRecording() {
	a.recording = nil
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// spell is a key pressed as Rex spells it, such as shift+cmd+d; false
// when the key has no name.
func spell(mods ui.Modifiers, key ui.Key) (string, bool) {
	name := ""
	for n, k := range uiKeys {
		if k == key {
			name = n
			break
		}
	}
	if name == "" {
		return "", false
	}
	var parts []string
	for _, m := range []struct {
		mod  ui.Modifiers
		name string
	}{{ui.Ctrl, "ctrl"}, {ui.Alt, "alt"}, {ui.Shift, "shift"}, {ui.Super, "cmd"}} {
		if mods&m.mod != 0 {
			parts = append(parts, m.name)
		}
	}
	s, err := keys.Parse(strings.Join(append(parts, name), "+"))
	return s, err == nil
}
