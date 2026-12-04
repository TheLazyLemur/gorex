package main

import (
	"encoding/json"
	"fmt"
	"log"
	"runtime"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
)

// action is one of Rex's app actions that GoRex has, by Rex's name, title
// and group. Menus, the palette, keys and client.perform all run it.
// docs/specs/rex-parity/mac-actions.txt lists Rex's, and those GoRex has
// not yet.
type action struct {
	name, title, group string
	// args names the arguments it takes, as rex actions lists them: a "?"
	// after one it can go without.
	args    string
	repeats bool
	run     func(a *App, args map[string]any)
}

// actions are in the order of Rex's list, so its groups follow one
// another as Rex's palette shows them.
var actions = []*action{
	{name: "client.window.close", title: "Close Window", group: "Window", run: func(a *App, _ map[string]any) { a.closeWindowNow() }},
	{name: "client.window.fullscreen.toggle", title: "Toggle Full Screen", group: "Window", run: func(a *App, _ map[string]any) { a.toggleFullScreen() }},
	{name: "client.close", title: "Close", group: "Window", run: func(a *App, _ map[string]any) { a.closeAny() }},
	{name: "client.palette.toggle", title: "Command Palette…", group: "App", run: func(a *App, _ map[string]any) { a.togglePalette(false) }},
	{name: "client.tab.new", title: "New Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.newTab(a.currentDir()) }},
	{name: "client.tab.close", title: "Close Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.closeActiveTab() }},
	{name: "client.tab.rename", title: "Rename Tab", group: "Tab", run: func(a *App, _ map[string]any) { a.startRename() }},
	{name: "client.tab.next", title: "Show Next Tab", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.cycleTab(1) }},
	{name: "client.tab.previous", title: "Show Previous Tab", group: "Tab", repeats: true, run: func(a *App, _ map[string]any) { a.cycleTab(-1) }},
	{name: "client.tab.goto", title: "Go to Tab", group: "Tab", args: "index", run: func(a *App, args map[string]any) { a.gotoTab(args) }},
	{name: "pane.split.right", title: "Split Pane Right", group: "Pane", run: func(a *App, _ map[string]any) { a.split(false) }},
	{name: "pane.split.down", title: "Split Pane Down", group: "Pane", run: func(a *App, _ map[string]any) { a.split(true) }},
	{name: "pane.focus.left", title: "Focus Pane Left", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.moveFocus(-1, 0) }},
	{name: "pane.focus.right", title: "Focus Pane Right", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.moveFocus(1, 0) }},
	{name: "pane.focus.up", title: "Focus Pane Up", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.moveFocus(0, -1) }},
	{name: "pane.focus.down", title: "Focus Pane Down", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.moveFocus(0, 1) }},
	{name: "pane.focus_next", title: "Focus Next Pane", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusNext("session.focus_next_pane") }},
	{name: "pane.focus_previous", title: "Focus Previous Pane", group: "Pane", repeats: true, run: func(a *App, _ map[string]any) { a.focusNext("session.focus_previous_pane") }},
	{name: "pane.zoom", title: "Zoom Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.toggleZoom() }},
	{name: "pane.close", title: "Close Pane", group: "Pane", run: func(a *App, _ map[string]any) { a.closeFocused() }},
	{name: "pane.balance", title: "Balance Splits", group: "Pane", run: func(a *App, _ map[string]any) { a.equalize() }},
	{name: "pane.resize", title: "Resize Pane", group: "Pane", args: "direction, amount?", repeats: true, run: func(a *App, args map[string]any) { a.resizePane(args) }},
	{name: "pane.go_to", title: "Go to Anything…", group: "Pane", run: func(a *App, _ map[string]any) { a.togglePalette(true) }},
	{name: "client.font.increase", title: "Increase Font Size", group: "View", repeats: true, run: func(a *App, _ map[string]any) { a.setFontSize(termFont.Size + 1) }},
	{name: "client.font.decrease", title: "Decrease Font Size", group: "View", repeats: true, run: func(a *App, _ map[string]any) { a.setFontSize(termFont.Size - 1) }},
	{name: "client.font.reset", title: "Reset Font Size", group: "View", run: func(a *App, _ map[string]any) { a.setFontSize(defaultFontSize) }},
	{name: "client.config.reload", title: "Reload Config", group: "View", run: func(a *App, _ map[string]any) { a.reloadConfig() }},
}

// actionNamed is the action of that name, nil when GoRex lacks it.
func actionNamed(name string) *action {
	i := slices.IndexFunc(actions, func(act *action) bool { return act.name == name })
	if i < 0 {
		return nil
	}
	return actions[i]
}

// binding is a default key of an action: Rex's on macOS, and GoRex's
// elsewhere, both spelt as Rex spells keys. Elsewhere Control and a letter
// are the terminal's, so ⌘ becomes Ctrl+Shift, as when copying and
// pasting; Alt and Control-Alt make characters (AltGr), and Alt and a
// letter open the menus on Windows.
type binding struct {
	mac, other, action string
	args               map[string]any
}

// bindings are in the order of Rex's list. A key two actions have is the
// first one's.
var bindings = append([]binding{
	{mac: "shift+cmd+w", action: "client.window.close"},
	{mac: "ctrl+cmd+f", other: "f11", action: "client.window.fullscreen.toggle"},
	{mac: "cmd+w", other: "ctrl+shift+w", action: "client.close"},
	{mac: "shift+cmd+p", other: "ctrl+shift+p", action: "client.palette.toggle"},
	{mac: "cmd+t", other: "ctrl+shift+t", action: "client.tab.new"},
	{mac: "alt+cmd+w", action: "client.tab.close"},
	{mac: "ctrl+tab", other: "ctrl+tab", action: "client.tab.next"},
	{mac: "shift+cmd+]", other: "ctrl+pagedown", action: "client.tab.next"},
	{mac: "ctrl+shift+tab", other: "ctrl+shift+tab", action: "client.tab.previous"},
	{mac: "shift+cmd+[", other: "ctrl+pageup", action: "client.tab.previous"},
}, append(tabKeys(), []binding{
	{mac: "cmd+d", other: "ctrl+shift+d", action: "pane.split.right"},
	{mac: "shift+cmd+right", action: "pane.split.right"},
	{mac: "shift+cmd+d", other: "ctrl+shift+e", action: "pane.split.down"},
	{mac: "shift+cmd+down", action: "pane.split.down"},
	{mac: "alt+cmd+left", other: "alt+left", action: "pane.focus.left"},
	{mac: "alt+cmd+right", other: "alt+right", action: "pane.focus.right"},
	{mac: "alt+cmd+up", other: "alt+up", action: "pane.focus.up"},
	{mac: "alt+cmd+down", other: "alt+down", action: "pane.focus.down"},
	{mac: "cmd+]", other: "ctrl+shift+]", action: "pane.focus_next"},
	{mac: "cmd+[", other: "ctrl+shift+[", action: "pane.focus_previous"},
	{mac: "shift+cmd+enter", other: "ctrl+shift+enter", action: "pane.zoom"},
	{mac: "cmd+w", action: "pane.close"},
	{mac: "cmd+p", action: "pane.go_to"},
	{mac: "shift+cmd+=", action: "client.font.increase"},
	{mac: "cmd+=", other: "ctrl+=", action: "client.font.increase"},
	{mac: "cmd+-", other: "ctrl+-", action: "client.font.decrease"},
	{mac: "cmd+[Digit0]", other: "ctrl+0", action: "client.font.reset"},
}...)...)

// tabKeys are Go to Tab's: ⌘1 to ⌘9.
func tabKeys() []binding {
	var out []binding
	for i := 1; i <= 9; i++ {
		out = append(out, binding{mac: fmt.Sprintf("cmd+[Digit%d]", i), other: fmt.Sprintf("ctrl+shift+%d", i), action: "client.tab.goto", args: map[string]any{"index": i}})
	}
	return out
}

// key is the binding's key here, "" when it has none.
func (b binding) key() string {
	if runtime.GOOS == "darwin" {
		return b.mac
	}
	return b.other
}

// keysOf are the bindings of the action that have a key here.
func keysOf(name string) []binding {
	var out []binding
	for _, b := range bindings {
		if b.action == name && b.key() != "" {
			out = append(out, b)
		}
	}
	return out
}

// owns reports whether the binding is the first of its key, the one the
// key runs.
func (b binding) owns() bool {
	k := b.key()
	return k != "" && bindings[slices.IndexFunc(bindings, func(o binding) bool { return o.key() == k })].action == b.action
}

// uiKey reads a key spelt as Rex spells it, such as shift+cmd+d or
// cmd+[Digit1], for the window's shortcuts.
// shortcut: reads only the keys GoRex's bindings use; unit 3.3 brings
// rex.bind and every key Rex reads.
func uiKey(s string) (ui.Modifiers, ui.Key, bool) {
	parts := strings.Split(s, "+")
	var mods ui.Modifiers
	for _, m := range parts[:len(parts)-1] {
		mod, ok := map[string]ui.Modifiers{"shift": ui.Shift, "ctrl": ui.Ctrl, "alt": ui.Alt, "cmd": ui.Super}[m]
		if !ok {
			return 0, 0, false
		}
		mods |= mod
	}
	name := parts[len(parts)-1]
	if d, ok := strings.CutPrefix(name, "[Digit"); ok {
		name = strings.TrimSuffix(d, "]")
	}
	switch {
	case len(name) == 1 && name[0] >= 'a' && name[0] <= 'z':
		return mods, ui.KeyA + ui.Key(name[0]-'a'), true
	case len(name) == 1 && name[0] >= '0' && name[0] <= '9':
		return mods, ui.Key0 + ui.Key(name[0]-'0'), true
	}
	k, ok := map[string]ui.Key{
		"enter": ui.KeyEnter, "tab": ui.KeyTab, "left": ui.KeyLeft, "right": ui.KeyRight, "up": ui.KeyUp, "down": ui.KeyDown,
		"pageup": ui.KeyPageUp, "pagedown": ui.KeyPageDown, "f11": ui.KeyF11,
		"=": ui.KeyEqual, "-": ui.KeyMinus, "[": ui.KeyBracketLeft, "]": ui.KeyBracketRight,
	}[name]
	return mods, k, ok
}

// accelerator is the key as a menu takes it.
func accelerator(key string) string {
	head, digit, ok := strings.Cut(key, "[Digit")
	if !ok {
		return key
	}
	return head + strings.TrimSuffix(digit, "]")
}

// keyLabel is the key as the palette and tooltips show it: ⇧⌘D on macOS,
// Ctrl+Shift+D elsewhere.
func keyLabel(key string) string {
	parts := strings.Split(accelerator(key), "+")
	name := parts[len(parts)-1]
	if runtime.GOOS != "darwin" {
		for i, p := range parts {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
		return strings.Join(parts, "+")
	}
	var b strings.Builder
	for _, m := range []struct{ name, glyph string }{{"ctrl", "⌃"}, {"alt", "⌥"}, {"shift", "⇧"}, {"cmd", "⌘"}} {
		if slices.Contains(parts[:len(parts)-1], m.name) {
			b.WriteString(m.glyph)
		}
	}
	if g, ok := map[string]string{"enter": "↩", "tab": "⇥", "left": "←", "right": "→", "up": "↑", "down": "↓", "-": "−"}[name]; ok {
		name = g
	}
	b.WriteString(strings.ToUpper(name))
	return b.String()
}

// firstKey is how the palette and tooltips show the action's first key
// here, "" when it has none.
func firstKey(name string) string {
	if ks := keysOf(name); len(ks) > 0 {
		return keyLabel(ks[0].key())
	}
	return ""
}

// declareActions tells the server the actions the app performs, which
// client.inspect lists and client.perform checks.
func (a *App) declareActions() {
	declared := make([]map[string]any, len(actions))
	for i, act := range actions {
		declared[i] = map[string]any{"name": act.name, "kind": "client", "title": act.title, "category": act.group, "repeats": act.repeats}
		if act.args != "" {
			declared[i]["args"] = argsSchema(act.args)
		}
	}
	if err := a.client.Call("client.keymap", map[string]any{"actions": declared}, nil); err != nil {
		log.Printf("client.keymap: %v", err)
	}
}

// argsSchema is a JSON Schema of the arguments args names, which rex
// actions lists as it lists Rex's.
// shortcut: each argument takes any value; unit 3.3, which checks a
// binding's arguments, gives them their types.
func argsSchema(args string) map[string]any {
	props, required := map[string]any{}, []string{}
	for _, arg := range strings.Split(args, ", ") {
		name, optional := strings.CutSuffix(arg, "?")
		props[name] = map[string]any{}
		if !optional {
			required = append(required, name)
		}
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

// perform answers a client_perform_requested, on the client's goroutine:
// an action the app has runs on the main thread with the request's
// arguments, then the reply goes; the app refuses any other with
// not_supported, as Rex's app refuses an action it lacks.
func (a *App) perform(payload json.RawMessage) {
	var req struct {
		CallID string         `json:"call_id"`
		Action string         `json:"action"`
		Args   map[string]any `json:"args"`
	}
	json.Unmarshal(payload, &req)
	reply := func(result map[string]any) {
		result["call_id"] = req.CallID
		if err := a.client.Call("client.reply", result, nil); err != nil {
			log.Printf("client.reply: %v", err)
		}
	}
	act := actionNamed(req.Action)
	if act == nil {
		go reply(map[string]any{"error": map[string]any{"code": "not_supported", "message": fmt.Sprintf("GoRex has no action %q", req.Action)}})
		return
	}
	a.update(func() {
		act.run(a, req.Args)
		go reply(map[string]any{"result": nil})
	})
}
