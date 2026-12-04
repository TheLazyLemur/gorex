//go:build darwin || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.mitchellh.com/libghostty"
)

// client.keymap stacks a client's layers of key bindings, lowest first:
// its defaults, then the configuration file and its scripts, which GoRex
// has not until phase 3, then its overrides. A client also declares there
// the actions it performs, which client.inspect lists and client.perform
// checks.

type keymapIn struct {
	Actions       []clientAction `json:"actions,omitempty" jsonschema:"The actions the client performs itself; the server keeps the latest list for client.inspect and client.perform. Left out, bindings are not checked."`
	ServerActions string         `json:"server_actions,omitempty" jsonschema:"Which of the server's actions the result lists: all, the default, configured or none."`
	Defaults      []keyLayer     `json:"defaults,omitempty" jsonschema:"The client's built-in layers, lowest first, beneath the configuration file."`
	Overrides     []keyLayer     `json:"overrides,omitempty" jsonschema:"Layers a person recorded in the client, lowest first, above the configuration file."`
	// raw is the request as sent, for the fields a keymap refuses.
	raw json.RawMessage
}

func (in *keymapIn) UnmarshalJSON(b []byte) error {
	type plain keymapIn
	in.raw = b
	return json.Unmarshal(b, (*plain)(in))
}

type keyLayer struct {
	Name     string       `json:"name" jsonschema:"The layer's name, its bindings' source; unique, without a colon."`
	Bindings []keyBinding `json:"bindings,omitempty" jsonschema:"What the layer binds, in order: a later binding sits above an earlier one on the same key."`
	Removals []keyRemoval `json:"removals,omitempty" jsonschema:"What the layer takes off the layers beneath it."`
}

type keyBinding struct {
	Keys   []string        `json:"keys" jsonschema:"The keys, one for each in a sequence, such as cmd+k, or cmd+[KeyK] for a key by its place."`
	Action string          `json:"action" jsonschema:"The action to run."`
	Args   json.RawMessage `json:"args,omitempty" jsonschema:"The action's arguments, as an object; left out when there are none."`
	Source string          `json:"source,omitempty" jsonschema:"Where the binding comes from: a layer's name, or file:line. A request's is ignored."`
	Mode   string          `json:"mode,omitempty" jsonschema:"The mode the binding belongs to; left out outside every mode."`
}

type keyRemoval struct {
	Keys   []string `json:"keys" jsonschema:"The keys to clear, spelled as a binding's; empty, with mode, to remove the mode."`
	Action string   `json:"action,omitempty" jsonschema:"The one action to take off the keys; left out, whatever is bound."`
	Mode   string   `json:"mode,omitempty" jsonschema:"The mode to remove the keys from; left out, outside every mode."`
}

type keymapOut struct {
	Bindings    []keyBinding   `json:"bindings" jsonschema:"The bindings, in the order to try them: of those on one key, run the first whose action is available."`
	Diagnostics []diagnostic   `json:"diagnostics" jsonschema:"What is wrong in the layers, for people to read; empty when nothing is."`
	Actions     []clientAction `json:"actions,omitempty" jsonschema:"The server's actions keys can be bound to: the configuration file's, then each creator's by its name. Left out when there are none."`
	Modes       []keyMode      `json:"modes,omitempty" jsonschema:"The modes of the keymap, by name; left out when there are none."`
	Config      keymapConfig   `json:"config" jsonschema:"The configuration file the keymap comes from, whether or not it exists."`
}

type keyMode struct {
	Name      string     `json:"name" jsonschema:"The mode's name."`
	Exclusive bool       `json:"exclusive" jsonschema:"Whether keys the mode does not bind are ignored while it is active."`
	Blocked   [][]string `json:"blocked,omitempty" jsonschema:"Keys that must not reach the bindings outside the mode while it is active."`
}

type keymapConfig struct {
	Path       string `json:"path" jsonschema:"The configuration file's absolute path, whether or not it exists."`
	Exists     bool   `json:"exists" jsonschema:"Whether the file existed when the server last read it."`
	Generation uint64 `json:"generation" jsonschema:"How many times the server loaded its configuration since it started, from 1."`
	InstanceID string `json:"instance_id" jsonschema:"The server's run, as server.status gives it: a new one means the server restarted."`
	Hash       string `json:"hash" jsonschema:"The SHA-256 of the configuration, empty when there is none."`
}

func keymapMethods() []*method {
	return []*method{
		def("client.keymap", "Resolve the calling client's key bindings, and declare the actions it performs.", (*Server).clientKeymap).readsOnly().
			example(keymapIn{
				Actions:   []clientAction{{Name: "pane.split", Kind: "client", Title: "Split Pane"}},
				Defaults:  []keyLayer{{Name: "default", Bindings: []keyBinding{{Keys: []string{"cmd+d"}, Action: "pane.split", Args: json.RawMessage(`{"direction":"right"}`)}}}},
				Overrides: []keyLayer{{Name: "settings", Bindings: []keyBinding{{Keys: []string{"cmd+e"}, Action: "pane.split"}}}},
			}, keymapOut{
				Bindings:    []keyBinding{{Keys: []string{"cmd+e"}, Action: "pane.split", Source: "settings"}, {Keys: []string{"cmd+d"}, Action: "pane.split", Args: json.RawMessage(`{"direction":"right"}`), Source: "default"}},
				Diagnostics: []diagnostic{},
				Config:      keymapConfig{Path: "/path/to/init.lua", Generation: 1, InstanceID: "7d7e9aca-9a92-41b1-b849-418e76d8f84b"},
			}).
			note("The layers stack from the bottom: defaults, the configuration file and the client's scripts, then overrides. Each layer's removals take bindings off the layers beneath it, never its own.",
				"The result lists the bindings from the top layer down, a layer's later bindings before its earlier ones: of those on one key, run the first whose action the client can perform.",
				"A key the server reads comes back in its standard spelling; one it cannot read is kept as written, and only a removal spelled the same takes it off.",
				"actions, when not empty, replaces the actions the client declared, which client.inspect lists and client.perform checks; a change tells the watchers with client_changed. A binding of overrides to an action neither the client nor the server has then gets a warning.",
				"A removal that removes nothing gets a warning, but in defaults, of a key the server cannot read, or one that blocks a key in a mode.",
				"A binding or removal with a mode belongs to that mode. A removal in a mode with no action blocks its key there; one with a mode and no keys removes the whole mode beneath it.",
				"A layer with no name, a name with a colon, or one another layer of the request has; a mode of other than lowercase letters, digits, _ and -, or named root; a removal of a whole mode that names an action; a client_id; or a top-level bindings fails with bad_request.",
				"Call it again after each keymap_changed whose hash differs from the one kept."),
	}
}

// modeName is what a mode's name may be.
var modeName = regexp.MustCompile(`^[a-z0-9_-]+$`)

// shortcut: the configuration file and a client's scripts add no layers,
// the bindings' arguments are not checked against their actions, and a
// key that both runs a binding and starts a sequence gets no warning,
// until phase 3 brings init.lua and its checks.
func (s *Server) clientKeymap(c *ctrl, in keymapIn) (keymapOut, error) {
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
	if _, ok := fields["client_id"]; ok {
		return keymapOut{}, apiErr(CodeBadRequest, "client_id is not accepted: the keymap is always the calling client's")
	}
	if _, ok := fields["bindings"]; ok {
		return keymapOut{}, apiErr(CodeBadRequest, "bindings is not accepted: send the client's bindings as a layer in defaults")
	}
	if err := checkLayers(in.Defaults, in.Overrides); err != nil {
		return keymapOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(in.Actions) > 0 {
		declared := make([]clientAction, len(in.Actions))
		for i, a := range in.Actions {
			a.Args = canonicalJSON(a.Args)
			declared[i] = a
		}
		if !sameActions(c.actions, declared) {
			c.actions = declared
			s.clientChanged(c)
		}
	}
	server := serverActions()
	out := keymapOut{Diagnostics: []diagnostic{}, Config: keymapConfig{
		Path: s.opts.Config, Generation: s.configGen, InstanceID: s.instance,
	}}
	if out.Config.Path == "" {
		out.Config.Path = filepath.Join(s.dir, "init.lua")
	}
	var known map[string]bool
	if len(in.Actions) > 0 {
		known = map[string]bool{}
		for _, a := range slices.Concat(in.Actions, server) {
			known[a.Name] = true
		}
	}
	km := keymap{}
	for i, l := range slices.Concat(in.Defaults, in.Overrides) {
		km.layer(l, i < len(in.Defaults), known, &out.Diagnostics)
	}
	out.Bindings, out.Modes = km.bindings, km.modeList()
	if out.Bindings == nil {
		out.Bindings = []keyBinding{}
	}
	if in.ServerActions != "none" && in.ServerActions != "configured" {
		out.Actions = server
	}
	return out, nil
}

// checkLayers checks the layers' names and modes.
func checkLayers(defaults, overrides []keyLayer) error {
	names := map[string]bool{}
	for i, l := range slices.Concat(defaults, overrides) {
		where := fmt.Sprintf("defaults[%d]", i)
		if i >= len(defaults) {
			where = fmt.Sprintf("overrides[%d]", i-len(defaults))
		}
		switch {
		case l.Name == "":
			return apiErr(CodeBadRequest, "%s: a layer needs a name, which its bindings give as their source", where)
		case strings.Contains(l.Name, ":"):
			return apiErr(CodeBadRequest, "%s: layer name %q has a colon, which a file:line source has", where, l.Name)
		case names[l.Name]:
			return apiErr(CodeBadRequest, "%s: another layer of the request is named %q", where, l.Name)
		}
		names[l.Name] = true
		for j, b := range l.Bindings {
			if err := checkMode(b.Mode); err != nil {
				return apiErr(CodeBadRequest, "%s (%s): bindings[%d]: %v", where, l.Name, j, err)
			}
		}
		for j, r := range l.Removals {
			if err := checkMode(r.Mode); err != nil {
				return apiErr(CodeBadRequest, "%s (%s): removals[%d]: %v", where, l.Name, j, err)
			}
			if len(r.Keys) == 0 && r.Mode != "" && r.Action != "" {
				return apiErr(CodeBadRequest, "%s (%s): removals[%d]: a removal of the whole mode %q names no action, but this one names %q", where, l.Name, j, r.Mode, r.Action)
			}
		}
	}
	return nil
}

func checkMode(mode string) error {
	if mode != "" && (!modeName.MatchString(mode) || mode == "root") {
		return fmt.Errorf("mode %q is not one of lowercase letters, digits, _ and -, other than root", mode)
	}
	return nil
}

// keymap is the bindings of the layers stacked so far, the top one's
// first, and the modes they bind, block or remove.
type keymap struct {
	bindings []keyBinding
	modes    map[string]*keyMode
}

// layer puts a layer on the stack: its removals take bindings off those
// beneath, then its bindings go on top. known, when set, are the actions
// a binding of a layer that is not a default may name without a warning.
func (km *keymap) layer(l keyLayer, isDefault bool, known map[string]bool, diags *[]diagnostic) {
	for _, r := range l.Removals {
		keys, readable := spellKeys(r.Keys)
		if len(r.Keys) == 0 && r.Mode != "" {
			km.bindings = slices.DeleteFunc(km.bindings, func(b keyBinding) bool { return b.Mode == r.Mode })
			delete(km.modes, r.Mode)
			continue
		}
		n := len(km.bindings)
		km.bindings = slices.DeleteFunc(km.bindings, func(b keyBinding) bool {
			return b.Mode == r.Mode && slices.Equal(b.Keys, keys) && (r.Action == "" || b.Action == r.Action)
		})
		blocks := r.Mode != "" && r.Action == ""
		if blocks {
			m := km.mode(r.Mode)
			if !slices.ContainsFunc(m.Blocked, func(k []string) bool { return slices.Equal(k, keys) }) {
				m.Blocked = append(m.Blocked, keys)
			}
		}
		if len(km.bindings) == n && !isDefault && readable && !blocks {
			key := strings.Join(keys, " ")
			where := key
			if r.Mode != "" {
				where = r.Mode + "/" + key
			}
			msg := fmt.Sprintf("nothing is bound to %q", where)
			if r.Action != "" {
				msg = fmt.Sprintf("%q is not bound to %q", r.Action, where)
			}
			*diags = append(*diags, diagnostic{Severity: "warning", Source: l.Name, Message: msg, Action: r.Action, Key: key, Mode: r.Mode})
		}
	}
	for _, b := range l.Bindings {
		b.Keys, _ = spellKeys(b.Keys)
		b.Args, b.Source = canonicalJSON(b.Args), l.Name
		if b.Mode != "" {
			km.mode(b.Mode)
		}
		km.bindings = slices.Insert(km.bindings, 0, b)
		if known != nil && !isDefault && !known[b.Action] {
			*diags = append(*diags, diagnostic{Severity: "warning", Source: l.Name, Message: fmt.Sprintf("unknown action %q", b.Action),
				Action: b.Action, Key: strings.Join(b.Keys, " "), Mode: b.Mode})
		}
	}
}

// mode returns a mode of the keymap, adding it when it has none.
func (km *keymap) mode(name string) *keyMode {
	if km.modes == nil {
		km.modes = map[string]*keyMode{}
	}
	if km.modes[name] == nil {
		km.modes[name] = &keyMode{Name: name}
	}
	return km.modes[name]
}

// modeList returns the keymap's modes, sorted by name.
func (km *keymap) modeList() []keyMode {
	var out []keyMode
	for _, m := range km.modes {
		out = append(out, *m)
	}
	slices.SortFunc(out, func(a, b keyMode) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// modifiers are the names a key's modifiers may have.
var modifiers = []string{"shift", "ctrl", "control", "alt", "opt", "option", "super", "cmd", "command"}

// spellKey returns a key in its standard spelling, lowercase, and
// whether the server can read it: modifiers joined to a key with +, the
// key a character, a key's name as client.key has it, or a key by its
// place, its W3C code in brackets, as [KeyK]. A key it cannot read is
// kept as written.
//
// shortcut: modifiers keep the order and the names they were written
// with, and keys have no other names, as left for arrow_left; phase 3
// reads keys as init.lua writes them.
func spellKey(key string) (string, bool) {
	parts := strings.Split(key, "+")
	for i, p := range parts {
		last := i == len(parts)-1
		switch lower := strings.ToLower(p); {
		case !last && slices.Contains(modifiers, lower):
			parts[i] = lower
		case !last:
			return key, false
		case strings.HasPrefix(p, "[") && strings.HasSuffix(p, "]") && knownCode(p[1:len(p)-1]):
		case utf8.RuneCountInString(p) == 1:
			parts[i] = lower
		case knownKey(lower):
			parts[i] = lower
		default:
			return key, false
		}
	}
	return strings.Join(parts, "+"), true
}

// spellKeys spells each key of a sequence, reporting whether the server
// can read them all; a sequence with one it cannot is kept as written.
func spellKeys(keys []string) ([]string, bool) {
	out := make([]string, len(keys))
	for i, k := range keys {
		s, ok := spellKey(k)
		if !ok {
			return slices.Clone(keys), false
		}
		out[i] = s
	}
	return out, true
}

// knownKey reports whether a name is a key's, as client.key names it.
func knownKey(name string) bool {
	k, err := libghostty.ParseKey(name)
	return err == nil && (k != libghostty.KeyUnidentified || name == "unidentified")
}

// knownCode reports whether a W3C key code, as KeyK or ArrowUp, names a
// key: its name is the code in snake case, as key_k or arrow_up.
func knownCode(code string) bool {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && (unicode.IsUpper(r) || unicode.IsDigit(r) && !unicode.IsDigit(rune(code[i-1]))) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	name := b.String()
	return code != "" && (knownKey(name) || knownKey(strings.ReplaceAll(name, "_", "")))
}

// serverActions are the server's actions keys can be bound to: each
// creator's block actions and methods, by creator then name.
func serverActions() []clientAction {
	var out []clientAction
	for _, cr := range creators {
		var mine []clientAction
		for name, m := range cr.methods {
			a := clientAction{Name: cr.name + "." + name, Kind: "block", Description: m.description}
			if i := slices.IndexFunc(cr.actions, func(a clientAction) bool { return a.Name == name }); i >= 0 {
				a = cr.actions[i]
				a.Name, a.Kind = cr.name+"."+name, "block"
			} else {
				a.Args, _ = json.Marshal(m.args)
			}
			mine = append(mine, a)
		}
		slices.SortFunc(mine, func(a, b clientAction) int { return strings.Compare(a.Name, b.Name) })
		out = append(out, mine...)
	}
	return out
}

// sameActions reports whether two lists of actions are the same.
func sameActions(a, b []clientAction) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return a != nil && bytes.Equal(ja, jb)
}

// canonicalJSON writes a JSON value again with its objects' keys sorted.
func canonicalJSON(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	out, _ := json.Marshal(v)
	return out
}
