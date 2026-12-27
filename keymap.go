package main

import (
	"context"
	"encoding/json"
	"iter"
	"log"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorex/internal/keys"
	"gorex/internal/rexlua"

	"github.com/egoist/mygo/ui"
)

// keyBinding is a binding of the keymap the server resolves for the app:
// its keys, the mode it is in, empty outside every mode, and the action
// it runs, with its arguments.
type keyBinding struct {
	Keys   []string       `json:"keys"`
	Action string         `json:"action"`
	Args   map[string]any `json:"args,omitempty"`
	Mode   string         `json:"mode,omitempty"`
	Source string         `json:"source,omitempty"`
}

// keyMode is a mode of the keymap: whether keys it does not bind are
// ignored while it is active, and the keys it keeps from the bindings
// outside it.
type keyMode struct {
	Name      string     `json:"name"`
	Exclusive bool       `json:"exclusive"`
	Blocked   [][]string `json:"blocked"`
}

// activeMode is a mode the app entered, and whether it leaves it once
// one of its own keys performs.
type activeMode struct {
	name string
	once bool
}

// loadKeymap declares the app's actions to the server with its default
// keys, and takes the keymap the server resolves from them, the
// configuration file and the app's overrides, which client.keymap lists
// in the order to try them. It runs off the main thread, so its
// arguments, which read prefs, are taken on the main thread.
// The keymap is the home server's, this machine's, on every host, as
// Rex's app installs its home server's keymap. Two requests may be under
// way at once: an answer to one asked before the one shown is let go.
func (a *App) loadKeymap(args map[string]any, asked int) {
	var km struct {
		Bindings []keyBinding   `json:"bindings"`
		Modes    []keyMode      `json:"modes"`
		Actions  []serverAction `json:"actions"`
	}
	err := a.local().client.Call("client.keymap", args, &km)
	if err != nil {
		log.Printf("client.keymap: %v", err)
		return
	}
	a.update(func() {
		if asked < a.keymapShown {
			return
		}
		a.keymapShown = asked
		a.serverActions = km.Actions
		a.bound, a.keyModes = km.Bindings, map[string]keyMode{}
		for _, m := range km.Modes {
			a.keyModes[m.Name] = m
		}
		a.pending, a.hinting = nil, false
		a.entered = slices.DeleteFunc(a.entered, func(m activeMode) bool { _, ok := a.keyModes[m.name]; return !ok })
		a.keysChanged()
	})
}

// keymapArgs are client.keymap's arguments: the app's actions, Rex's
// default keys and the shortcuts recorded with Change Shortcut…; and the
// request's number, in the order the main thread asks.
func (s *shared) keymapArgs() (args map[string]any, asked int) {
	declared := make([]map[string]any, len(actions))
	for i, act := range actions {
		declared[i] = map[string]any{"name": act.name, "kind": "client", "title": act.title, "category": act.group, "repeats": act.repeats}
		if act.args != nil {
			declared[i]["args"] = act.args
		}
	}
	// A later binding sits above an earlier one on the same key, and the
	// first of Rex's list is the one a key runs.
	var defaults []map[string]any
	for _, b := range slices.Backward(bindings) {
		if k := b.key(); k != "" {
			d := map[string]any{"keys": []string{k}, "action": b.action}
			if b.args != nil {
				d["args"] = b.args
			}
			if b.mode != "" {
				d["mode"] = b.mode
			}
			defaults = append(defaults, d)
		}
	}
	in := map[string]any{"actions": declared, "defaults": []any{map[string]any{"name": "default", "bindings": defaults}}}
	if l := prefs.Shortcuts; len(l.Bindings)+len(l.Removals) > 0 {
		// Copies: the main thread changes the layer in place (slices.DeleteFunc)
		// while client.keymap encodes these on loadKeymap's goroutine.
		in["overrides"] = []any{map[string]any{"name": shortcutLayer, "bindings": slices.Clone(l.Bindings), "removals": slices.Clone(l.Removals)}}
	}
	s.keymapAsked++
	return in, s.keymapAsked
}

// candidates are the bindings the next key may run, in the order to try
// them: those of the modes entered, the latest first, that go on from the
// keys pressed so far, then, unless a mode is exclusive, those outside
// every mode but what a mode blocks; and the keys the modes block.
func (a *App) candidates() (out []keyBinding, blocked [][]string, exclusive bool) {
	blocked, exclusive = a.eachCandidate(func(b keyBinding) { out = append(out, b) })
	return out, blocked, exclusive
}

// eachCandidate calls fn with each of candidates' bindings, in their
// order, and returns the rest of what candidates does. It copies nothing:
// the window's shortcuts ask on every frame.
func (a *App) eachCandidate(fn func(keyBinding)) (blocked [][]string, exclusive bool) {
	goesOn := func(b keyBinding) bool {
		return len(b.Keys) > len(a.pending) && slices.Equal(b.Keys[:len(a.pending)], a.pending)
	}
	for _, m := range slices.Backward(a.entered) {
		for _, b := range a.bound {
			if b.Mode == m.name && goesOn(b) {
				fn(b)
			}
		}
		blocked = append(blocked, a.keyModes[m.name].Blocked...)
		// Copy mode's keys never reach the terminal, its mode being the app's.
		if a.keyModes[m.name].Exclusive || m.name == copyModeName {
			return blocked, true
		}
	}
	for _, b := range a.bound {
		if b.Mode == "" && goesOn(b) && !slices.ContainsFunc(blocked, func(k []string) bool { return len(k) <= len(b.Keys) && slices.Equal(b.Keys[:len(k)], k) }) {
			fn(b)
		}
	}
	return blocked, false
}

// combo is a key as the window's shortcuts take it.
type combo struct {
	mods ui.Modifiers
	key  ui.Key
}

// shortcuts takes the keys the keymap gives the next key pressed, but
// those the menus run, before the terminal does: a key that ends a
// binding runs it, and one that goes on to a sequence waits for the next.
// While a sequence waits, or a mode is entered, the keymap takes every
// key, with the keyboard away from the terminal (catchKeys); Escape ends
// the sequence, or else leaves the mode entered last, unless a binding
// takes it.
func (a *App) shortcuts(c *ui.Context) {
	if a.find != nil && a.find.typing {
		return // the find bar's field has the keyboard
	}
	if a.taken == nil {
		a.taken = map[combo]bool{}
	}
	clear(a.taken)
	take := func(k combo) {
		if !a.taken[k] && c.Shortcut(k.mods, k.key) {
			a.held = a.caught
			a.later(c, func() { a.press(k) })
		}
		a.taken[k] = true
	}
	blocked, _ := a.eachCandidate(func(b keyBinding) {
		next := b.Keys[len(a.pending)]
		if mods, key, ok := uiKeyOf(next); ok && (len(a.pending) > 0 || len(a.entered) > 0 || !a.menuKeys[next]) {
			take(combo{mods, key})
		}
	})
	for _, k := range blocked {
		if mods, key, ok := uiKeyOf(k[0]); ok && len(a.pending) == 0 {
			take(combo{mods, key})
		}
	}
	if len(a.pending) > 0 || len(a.entered) > 0 {
		take(combo{0, ui.KeyEscape})
		for _, m := range []ui.Modifiers{0, ui.Shift, ui.Ctrl, ui.Alt, ui.Super, ui.Ctrl | ui.Shift, ui.Alt | ui.Shift, ui.Super | ui.Shift} {
			for k := ui.KeyEnter; k <= ui.KeyZ; k++ {
				take(combo{m, k})
			}
		}
	}
}

// press runs what the keymap gives a key pressed: the first binding on
// it whose action the app can perform, waiting for the next key when that
// one is a sequence. A key that runs nothing ends a sequence; Escape
// that no binding takes ends it, or leaves the mode entered last; in a
// mode that is not exclusive, another key goes to the focused block.
func (a *App) press(k combo) {
	if m := a.inCopyMode(); m != nil && m.waiting {
		a.copyFindChar(k)
		return
	}
	cands, blocked, exclusive := a.candidates()
	for _, b := range a.byWhen(cands) {
		next := b.Keys[len(a.pending)]
		if mods, key, ok := uiKeyOf(next); !ok || (combo{mods, key}) != k || !a.performs(b.Action) {
			continue
		}
		if len(b.Keys) > len(a.pending)+1 {
			a.pending = append(slices.Clone(a.pending), next)
			return
		}
		if b.Action == "client.key_hints.show" && len(a.pending) > 0 {
			a.hinting = true // the sequence waits on
			return
		}
		prefix := a.pending
		a.pending, a.hinting = nil, false
		if top := len(a.entered) - 1; top >= 0 && a.entered[top].once && b.Mode == a.entered[top].name {
			a.entered = a.entered[:top]
		}
		if b.Action == rexlua.Forward {
			a.forward(k, prefix)
			return
		}
		a.runAction(b.Action, b.Args, "key")
		return
	}
	isBlocked := slices.ContainsFunc(blocked, func(b []string) bool {
		mods, key, ok := uiKeyOf(b[0])
		return ok && (combo{mods, key}) == k
	})
	switch {
	case len(a.pending) > 0:
		a.pending, a.hinting = nil, false
	case k == combo{0, ui.KeyEscape} && len(a.entered) > 0 && a.entered[len(a.entered)-1].name == copyModeName:
		a.exitCopyMode()
	case k == combo{0, ui.KeyEscape} && len(a.entered) > 0:
		a.entered = a.entered[:len(a.entered)-1]
	case len(a.entered) > 0 && !exclusive && !isBlocked:
		a.forward(k, nil)
	}
}

// catchKeys keeps the keyboard, while a sequence waits or a mode is
// entered, and until the key that ended them is let go, on an element
// that takes every key and its text, so that keys reach the keymap alone;
// the focused pane has it back after.
// shortcut: a key the keymap gives to the block then goes through
// client.key with the text a US layout types; mygo gives a key's text to
// the focus even when a shortcut takes the key, so the terminal cannot
// keep the keyboard.
func (a *App) catchKeys(c *ui.Context) {
	if !a.focusedWin {
		a.held = false
	}
	if a.paletteOpen || a.renaming != nil || a.find != nil && (a.find.typing || a.find.focus) {
		a.caught, a.held = false, false // the palette or the field has the keyboard
		return
	}
	if len(a.pending) == 0 && len(a.entered) == 0 && !a.held {
		if a.caught {
			a.caught, a.held = false, false
			if t := a.tab(); t != nil {
				a.focusReq = t.Focus
			}
		}
		return
	}
	box := ui.Box(c.Key("gorex.keys")).Size(0, 0).Focusable().HandleInput(func(ev ui.InputEvent) bool {
		if ev.Kind == ui.InputKeyUp {
			a.held = false
			c.Invalidate()
		}
		return true
	})
	if !box.Focused() {
		box.Focus()
	}
	a.caught = true
}

// performs reports whether the app can run an action: one of its own, a
// key the configuration file binds to a function, or an action of the
// server's, which go to the server.
func (a *App) performs(name string) bool {
	return name == rexlua.Forward || actionNamed(name) != nil || a.serverAction(name) != nil
}

// byWhen puts first the bindings of the actions that run only at times
// and run now, and leaves out those that do not run now (action.when). It
// copies nothing: a key label asks on every frame.
func (a *App) byWhen(bs []keyBinding) iter.Seq2[int, keyBinding] {
	return func(yield func(int, keyBinding) bool) {
		for _, now := range [2]bool{true, false} {
			for i, b := range bs {
				act := actionNamed(b.Action)
				timed := act != nil && act.when != nil
				if timed != now || timed && !act.when(a) {
					continue
				}
				if !yield(i, b) {
					return
				}
			}
		}
	}
}

// serverAction is one of the server's actions, as client.keymap lists
// it: the configuration file's, or a block's.
type serverAction struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"`
	Title    string         `json:"title"`
	Category string         `json:"category"`
	Keywords string         `json:"keywords"`
	Args     map[string]any `json:"args"`
}

// serverAction is the server's action of that name, nil when it has none.
func (a *App) serverAction(name string) *serverAction {
	for i, sa := range a.serverActions {
		if sa.Name == name {
			return &a.serverActions[i]
		}
	}
	return nil
}

// runAction runs an action, as a key or the palette (origin) asks: one of
// the app's own here, else the server's with client.action, for the
// session's focused block, sent after the keys before it, then the client
// actions it queued, in order.
func (a *App) runAction(name string, args map[string]any, origin string) {
	a.runActionThen(name, args, origin, nil)
}

// runActionThen runs an action as runAction does, then calls done, if
// set, on the main thread, with the server's error for one of its own.
func (a *App) runActionThen(name string, args map[string]any, origin string, done func(error)) {
	if done == nil {
		done = func(error) {}
	}
	if act := actionNamed(name); act != nil {
		act.run(a, args)
		done(nil)
		return
	}
	in := map[string]any{"action": name, "origin": origin}
	if args != nil {
		in["args"] = args
	}
	if a.session != "" {
		in["session_id"] = a.session
	}
	c := a.client
	if !strings.Contains(name, ".") {
		// The configuration file's actions run on the home server, this
		// machine's, as Rex's app runs them, reaching the other hosts
		// through the app (relayCall).
		// shortcut: in a window showing a remote host the action is not ordered after the keys typed before it, which went to the host; order them across connections if a key bound after typing races.
		c = a.local().client
		if servers := a.actionServers(); len(servers) > 0 {
			in["servers"] = servers
		}
		if a.remote != nil {
			in["server"] = a.remote.Label
			if t := a.tab(); t != nil && t.Focus != nil {
				in["block_id"] = t.Focus.Block
			}
		}
	}
	call := c.InOrder()
	go func() {
		var out struct {
			ClientActions []struct {
				Action string         `json:"action"`
				Args   map[string]any `json:"args"`
			} `json:"client_actions"`
		}
		// An action may run 30 seconds, and its questions wait an hour.
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour+time.Minute)
		defer cancel()
		if err := call(ctx, "client.action", in, &out); err != nil {
			log.Printf("%s: %v", name, err)
			a.update(func() { done(err) })
			return
		}
		a.update(func() {
			for _, q := range out.ClientActions {
				if act := actionNamed(q.Action); act != nil {
					act.run(a, q.Args)
				} else {
					log.Printf("%s: GoRex has no action %s", name, q.Action)
				}
			}
			done(nil)
		})
	}()
}

// enterMode enters a mode the keymap has, as client.mode.enter does.
func (a *App) enterMode(args map[string]any) {
	name, _ := args["name"].(string)
	if _, ok := a.keyModes[name]; !ok {
		return
	}
	once, _ := args["once"].(bool)
	a.entered = append(a.entered, activeMode{name: name, once: once})
}

// exitMode leaves the mode entered last, or with all, every mode; copy
// mode's leaving ends it.
func (a *App) exitMode(all bool) {
	defer func() {
		if a.copy != nil && !slices.ContainsFunc(a.entered, func(m activeMode) bool { return m.name == copyModeName }) {
			a.exitCopyMode()
		}
	}()
	if all || len(a.entered) <= 1 {
		a.entered = nil
		return
	}
	a.entered = a.entered[:len(a.entered)-1]
}

// forward sends key k, pressed after the keys prefix, to the server as
// client.key for the window's session, after every key and action sent
// before it.
func (a *App) forward(k combo, prefix []string) {
	name, unshifted := clientKeyName(k.key)
	text, consumed := typedText(k, unshifted)
	var mods []string
	for _, m := range []struct {
		mod  ui.Modifiers
		name string
	}{{ui.Shift, "shift"}, {ui.Ctrl, "ctrl"}, {ui.Alt, "alt"}, {ui.Super, "super"}} {
		if k.mods&m.mod != 0 {
			mods = append(mods, m.name)
		}
	}
	params := map[string]any{"session_id": a.session, "key": map[string]any{
		"key":                 name,
		"mods":                strings.Join(mods, "+"),
		"consumed_mods":       consumed,
		"text":                text,
		"unshifted_codepoint": unshifted,
		"composing":           false,
		"action":              "press",
	}}
	if len(prefix) > 0 {
		params["prefix"] = prefix
	}
	// The key's place in the order is taken now, as it is handled; only
	// the waiting happens off the UI goroutine.
	call := a.client.InOrder()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := call(ctx, "client.key", params, nil); err != nil {
			log.Printf("client.key: %v", err)
		}
	}()
}

// typedText is the text a key types on a US layout with shift or none
// held, and the modifiers it used to, "" for none.
func typedText(k combo, unshifted int) (text, consumed string) {
	switch {
	case unshifted == 0 || k.mods&^ui.Shift != 0:
		return "", ""
	case k.mods == 0:
		return string(rune(unshifted)), ""
	case 'a' <= unshifted && unshifted <= 'z':
		return string(rune(unshifted - 'a' + 'A')), "shift"
	}
	if i := strings.IndexRune("`1234567890-=[]\\;',./ ", rune(unshifted)); i >= 0 {
		return string([]rune("~!@#$%^&*()_+{}|:\"<>? ")[i]), "shift"
	}
	return "", ""
}

// keysOf are the keys the keymap gives an action with args, or with any
// when args is nil, outside every mode, as Rex spells them: each single key
// whose first binding the app can perform is the action's, in the
// keymap's order; until the server has resolved it, the default keys.
func (a *App) keysOf(name string, args map[string]any) []string {
	var out []string
	if a.bound == nil {
		for _, b := range keysOf(name) {
			if b.owns() && (args == nil || reflect.DeepEqual(b.args, args)) {
				out = append(out, b.key())
			}
		}
		return out
	}
	for i, b := range a.byWhen(a.bound) {
		if b.Mode == "" && len(b.Keys) == 1 && b.Action == name && a.firstOn(b.Keys[0]) == i && (args == nil || sameArgs(b.Args, args)) {
			out = append(out, b.Keys[0])
		}
	}
	return out
}

// firstOn is which of the keymap's bindings a key outside every mode
// runs, or starts a sequence of: the first the app can perform, -1 when
// none.
func (a *App) firstOn(key string) int {
	for i, b := range a.byWhen(a.bound) {
		if b.Mode == "" && len(b.Keys) > 0 && b.Keys[0] == key && a.performs(b.Action) {
			return i
		}
	}
	return -1
}

// sameArgs reports whether a binding's arguments, as JSON gave them, are
// args.
func sameArgs(got, args map[string]any) bool {
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(args)
	return string(a) == string(b)
}

// keyOf is the first of the keys the keymap gives an action with args,
// "" when it has none.
func (a *App) keyOf(name string, args map[string]any) string {
	if ks := a.keysOf(name, args); len(ks) > 0 {
		return ks[0]
	}
	return ""
}

// firstKey is how the palette and tooltips show the action's key, ""
// when it has none.
func (a *App) firstKey(name string) string {
	if k := a.keyOf(name, nil); k != "" {
		return keyLabel(k)
	}
	return ""
}

// uiKeyOf is a key Rex spells, as shift+cmd+d or cmd+[Digit1], as the
// window's shortcuts take it; it reports false for a key the window
// cannot tell apart, or has not.
// shortcut: the window's letters and digits follow the layout, but its
// other keys do not, and a key named by its place is read as the key a US
// layout has there; read places apart when mygo reports them.
func uiKeyOf(spelt string) (ui.Modifiers, ui.Key, bool) {
	if v, ok := uiKeysOf.Load(spelt); ok {
		k := v.(uiKey)
		return k.mods, k.key, k.ok
	}
	mods, key, ok := parseUIKey(spelt)
	uiKeysOf.Store(spelt, uiKey{combo{mods, key}, ok})
	return mods, key, ok
}

// uiKeysOf keeps what uiKeyOf read of each key: the window asks for every
// binding's on every frame.
var uiKeysOf sync.Map

// uiKey is a key uiKeyOf read, and whether the window can tell it apart.
type uiKey struct {
	combo
	ok bool
}

// parseUIKey reads a key for uiKeyOf.
func parseUIKey(spelt string) (ui.Modifiers, ui.Key, bool) {
	s, err := keys.Parse(spelt)
	if err != nil {
		return 0, 0, false
	}
	parts := strings.Split(s, "+")
	name := parts[len(parts)-1]
	if name == "" { // the + key
		name, parts = "+", parts[:len(parts)-1]
	}
	var mods ui.Modifiers
	for _, m := range parts[:len(parts)-1] {
		mods |= map[string]ui.Modifiers{"shift": ui.Shift, "ctrl": ui.Ctrl, "alt": ui.Alt, "cmd": ui.Super}[m]
	}
	if code, ok := strings.CutPrefix(name, "["); ok && name != "[" {
		name = codeNames[strings.TrimSuffix(code, "]")]
	}
	k, ok := uiKeys[name]
	return mods, k, ok
}

// uiKeys are the window's keys by the name of a binding's key.
var uiKeys = func() map[string]ui.Key {
	m := map[string]ui.Key{
		"enter": ui.KeyEnter, "tab": ui.KeyTab, "space": ui.KeySpace, "backspace": ui.KeyBackspace, "delete": ui.KeyDelete,
		"insert": ui.KeyInsert, "home": ui.KeyHome, "end": ui.KeyEnd, "pageup": ui.KeyPageUp, "pagedown": ui.KeyPageDown,
		"left": ui.KeyLeft, "right": ui.KeyRight, "up": ui.KeyUp, "down": ui.KeyDown, "esc": ui.KeyEscape,
		"-": ui.KeyMinus, "=": ui.KeyEqual, ",": ui.KeyComma, ".": ui.KeyPeriod, "/": ui.KeySlash, ";": ui.KeySemicolon,
		"'": ui.KeyQuote, "[": ui.KeyBracketLeft, "]": ui.KeyBracketRight, "\\": ui.KeyBackslash, "`": ui.KeyBackquote,
	}
	for i := range 26 {
		m[string(rune('a'+i))] = ui.KeyA + ui.Key(i)
	}
	for i := range 10 {
		m[string(rune('0'+i))] = ui.Key0 + ui.Key(i)
	}
	for i := range 12 {
		m["f"+strconv.Itoa(i+1)] = ui.KeyF1 + ui.Key(i)
	}
	return m
}()

// codeNames are the names of the keys a binding names by their place, by
// their W3C codes, for those the window has.
var codeNames = func() map[string]string {
	m := map[string]string{
		"Backquote": "`", "Backslash": "\\", "BracketLeft": "[", "BracketRight": "]", "Comma": ",", "Equal": "=",
		"Minus": "-", "Period": ".", "Quote": "'", "Semicolon": ";", "Slash": "/", "Backspace": "backspace",
		"Enter": "enter", "Space": "space", "Tab": "tab", "Delete": "delete", "End": "end", "Home": "home",
		"Insert": "insert", "PageDown": "pagedown", "PageUp": "pageup", "ArrowDown": "down", "ArrowLeft": "left",
		"ArrowRight": "right", "ArrowUp": "up", "Escape": "esc",
	}
	for i := range 26 {
		m["Key"+string(rune('A'+i))] = string(rune('a' + i))
	}
	for i := range 10 {
		m["Digit"+string(rune('0'+i))] = string(rune('0' + i))
	}
	for i := 1; i <= 12; i++ {
		m["F"+strconv.Itoa(i)] = "f" + strconv.Itoa(i)
	}
	return m
}()

// clientKeyName is a window's key as client.key names it, and the code
// point it types without shift, 0 for none.
func clientKeyName(k ui.Key) (string, int) {
	for name, uk := range uiKeys {
		if uk != k {
			continue
		}
		if len(name) == 1 && ('a' <= name[0] && name[0] <= 'z') {
			return "key_" + name, int(name[0])
		}
		if len(name) == 1 && ('0' <= name[0] && name[0] <= '9') {
			return "digit_" + name, int(name[0])
		}
		if n, ok := map[string]string{"-": "minus", "=": "equal", ",": "comma", ".": "period", "/": "slash", ";": "semicolon",
			"'": "quote", "[": "bracket_left", "]": "bracket_right", "\\": "backslash", "`": "backquote"}[name]; ok {
			return n, int(name[0])
		}
		if n, ok := map[string]string{"esc": "escape", "pageup": "page_up", "pagedown": "page_down", "left": "arrow_left",
			"right": "arrow_right", "up": "arrow_up", "down": "arrow_down"}[name]; ok {
			return n, 0
		}
		if name == "space" {
			return name, ' '
		}
		return name, 0
	}
	return "unidentified", 0
}

// keyHints shows, while a sequence waits, the keys that can come next and
// what each runs, as Show Key Sequence Hints does, or Show Key Hints bound
// inside the sequence with the setting off.
func (a *App) keyHints(c *ui.Context, k *colors) {
	if len(a.pending) == 0 || !on(prefs.KeyHints) && !a.hinting {
		return
	}
	cands, _, _ := a.candidates()
	ui.Overlay(c, func() {
		ui.Row(c).Absolute().Left(12).Right(12).Bottom(18).Justify(ui.Center).PassThrough().Children(func() {
			ui.Column(c).Padding(10, 14).Gap(4).Radius(10).Background(k.panel).Border(1, k.panelBorder).Shadow(0, 6, 18, 0, k.shadow).Children(func() {
				ui.Text(c, strings.Join(keyLabels(a.pending), " ")).FontSize(11.5).FontWeight(600).TextColor(k.textMuted)
				for _, b := range cands {
					ui.Row(c).Gap(12).Children(func() {
						ui.Text(c, strings.Join(keyLabels(b.Keys[len(a.pending):]), " ")).FontSize(12.5).FontWeight(600).TextColor(k.text).Width(70)
						ui.Text(c, a.bindingTitle(b)).FontSize(12.5).TextColor(k.textMuted)
					})
				}
			})
		})
	})
}

// keyLabels are keys as the palette shows them.
func keyLabels(keys []string) []string {
	var out []string
	for _, key := range keys {
		out = append(out, keyLabel(key))
	}
	return out
}

// bindingTitle is the title of what a binding runs: its action's, else
// its name.
func (a *App) bindingTitle(b keyBinding) string {
	if act := actionNamed(b.Action); act != nil {
		return act.title
	}
	if sa := a.serverAction(b.Action); sa != nil && sa.Title != "" {
		return sa.Title
	}
	return b.Action
}
