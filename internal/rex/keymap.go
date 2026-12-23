//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gorex/internal/keys"
	"gorex/internal/rexlua"
)

// client.keymap stacks a client's layers of key bindings, lowest first:
// its defaults, then the configuration file and its scripts, then its
// overrides. A client also declares there
// the actions it performs, which client.inspect lists and client.perform
// checks.

type keymapIn struct {
	Actions       []clientAction `json:"actions,omitempty" jsonschema:"The actions the client performs itself; the server keeps the latest list for client.inspect and client.perform. Left out, bindings are not checked." rex:"[]apitypes.Action"`
	ServerActions string         `json:"server_actions,omitempty" jsonschema:"Which of the server's actions the result lists: all, the default, configured or none." rex:"apitypes.ActionListing"`
	Defaults      []keyLayer     `json:"defaults,omitempty" jsonschema:"The client's built-in layers, lowest first, beneath the configuration file." rex:"[]apitypes.KeymapLayer"`
	Overrides     []keyLayer     `json:"overrides,omitempty" jsonschema:"Layers a person recorded in the client, lowest first, above the configuration file." rex:"[]apitypes.KeymapLayer"`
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
	// file marks the configuration file's layer, whose bindings and
	// removals each have their own source, and which declares modes.
	file     bool
	declared []declaredMode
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
	// source is where the configuration file removed it.
	source string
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
	Hash       string `json:"hash" jsonschema:"Identifies the keymap the configuration produced in this load, as a SHA-256 in lowercase hexadecimal. A load that produces the same keymap has the same hash. Empty if there's no file."`
}

func keymapMethods() []*method {
	return []*method{
		def("client.keymap", "Resolve the calling client's key bindings, and declare the actions it performs.", (*Server).clientKeymap).readsOnly().asCaller().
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
				"A layer with no name, a name with a colon, or one another layer of the request has; a mode of other than lowercase letters, digits, _ and -, or named root; a removal of a whole mode that names an action; another client's client_id; or a top-level bindings fails with bad_request.",
				"Call it again after each keymap_changed whose hash differs from the one kept."),
	}
}

// modeName is what a mode's name may be.
var modeName = regexp.MustCompile(`^[a-z0-9_-]+$`)

func (s *Server) clientKeymap(c *ctrl, in keymapIn) (keymapOut, error) {
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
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
	creators := s.offered()
	server := slices.Concat(s.configActions(), serverActions(creators))
	out := keymapOut{Diagnostics: configDiagnostics(s.config), Config: keymapConfig{
		Path: s.config.Path, Exists: s.config.Exists, Generation: s.configGen, InstanceID: s.instance, Hash: s.config.Hash,
	}}
	km := keymap{diags: &out.Diagnostics, creators: creators}
	if len(in.Actions) > 0 {
		km.known = map[string]bool{}
		for _, a := range slices.Concat(in.Actions, server) {
			km.known[a.Name] = true
		}
	}
	layers := slices.Concat(in.Defaults, []keyLayer{fileLayer(s.keyConfig), fileLayer(c.scripts)}, in.Overrides)
	if c.scripts != nil {
		out.Diagnostics = append(out.Diagnostics, configDiagnostics(c.scripts)...)
	}
	for i, l := range layers {
		km.layer(l, i < len(in.Defaults))
	}
	km.check()
	out.Bindings, out.Modes = km.bindings, km.modeList()
	if out.Bindings == nil {
		out.Bindings = []keyBinding{}
	}
	switch in.ServerActions {
	case "none":
	case "configured":
		out.Actions = s.configActions()
	default:
		out.Actions = server
	}
	return out, nil
}

// fileLayer is the configuration file's layer of the keymap: what it
// bound, removed and declared as it last loaded to its end.
func fileLayer(c *rexlua.Config) keyLayer {
	l := keyLayer{file: true}
	if c == nil {
		return l
	}
	for _, b := range c.Bindings {
		l.Bindings = append(l.Bindings, keyBinding{Keys: b.Keys, Action: b.Action, Args: b.Args, Source: b.Source, Mode: b.Mode})
	}
	for _, r := range c.Removals {
		l.Removals = append(l.Removals, keyRemoval{Keys: r.Keys, Action: r.Action, Mode: r.Mode, source: r.Source})
	}
	for _, m := range c.Modes {
		l.declared = append(l.declared, declaredMode{name: m.Name, exclusive: m.Exclusive, source: m.Source})
	}
	return l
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
// first, the modes they bind, block or declare, and what is wrong in
// them.
type keymap struct {
	bindings []keyBinding
	modes    map[string]*keyMode
	creators []*blockCreator // the server's
	// declared are the modes a layer declares, by name, at the source of
	// their latest declaration, in the order they came.
	declared []declaredMode
	// enters are the bindings of layers but defaults that enter a mode,
	// in the order they came, which check finds the modes of.
	enters []keyBinding
	// known, when set, are the actions a binding of a layer that is not a
	// default may name without a warning.
	known map[string]bool
	// defaults are the names of the defaults' layers, their bindings'
	// sources.
	defaults map[string]bool
	diags    *[]diagnostic
}

// declaredMode is a mode a layer declares, as rex.mode does.
type declaredMode struct {
	name      string
	exclusive bool
	source    string
}

// warn adds a warning about a binding, or with b's fields empty, about
// the keymap.
func (km *keymap) warn(source, msg string, b keyBinding) {
	*km.diags = append(*km.diags, diagnostic{Severity: "warning", Source: source, Message: msg, Action: b.Action, Key: strings.Join(b.Keys, " "), Mode: b.Mode})
}

// layer puts a layer on the stack: its removals take bindings off those
// beneath, then its declarations and bindings go on top. A binding the
// layer already has is left out, with a warning but in defaults.
func (km *keymap) layer(l keyLayer, isDefault bool) {
	if isDefault {
		if km.defaults == nil {
			km.defaults = map[string]bool{}
		}
		km.defaults[l.Name] = true
	}
	for _, r := range l.Removals {
		source := l.Name
		if l.file {
			source = r.source
		}
		keys, readable := spellKeys(r.Keys)
		if len(r.Keys) == 0 && r.Mode != "" {
			km.bindings = slices.DeleteFunc(km.bindings, func(b keyBinding) bool { return b.Mode == r.Mode })
			km.declared = slices.DeleteFunc(km.declared, func(d declaredMode) bool { return d.name == r.Mode })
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
			where := strings.Join(keys, " ")
			if r.Mode != "" {
				where = r.Mode + "/" + where
			}
			msg := fmt.Sprintf("nothing is bound to %q", where)
			if r.Action != "" {
				msg = fmt.Sprintf("%q is not bound to %q", r.Action, where)
			}
			km.warn(source, msg, keyBinding{Keys: keys, Action: r.Action, Mode: r.Mode})
		}
	}
	for _, d := range l.declared {
		km.declared = slices.DeleteFunc(km.declared, func(o declaredMode) bool { return o.name == d.name })
		km.declared = append(km.declared, d)
		km.mode(d.name).Exclusive = d.exclusive
	}
	var mine []keyBinding
	for _, b := range l.Bindings {
		b.Keys, _ = spellKeys(b.Keys)
		b.Args = canonicalJSON(b.Args)
		if !l.file {
			b.Source = l.Name
		}
		if i := slices.IndexFunc(mine, func(o keyBinding) bool { return sameBinding(o, b) }); i >= 0 {
			if !isDefault {
				km.warn(b.Source, fmt.Sprintf("%s binds %q to %q already, so this same binding does nothing", mine[i].Source, modeKey(b), b.Action), b)
			}
			continue
		}
		mine = append(mine, b)
		if b.Mode != "" {
			km.mode(b.Mode)
		}
		km.bindings = slices.Insert(km.bindings, 0, b)
		if isDefault {
			continue
		}
		if km.known != nil && b.Action != rexlua.Forward && !km.known[b.Action] {
			km.warn(b.Source, fmt.Sprintf("unknown action %q", b.Action), b)
		} else if km.known != nil {
			if msg := serverArgsProblem(km.creators, b.Action, b.Args); msg != "" {
				km.warn(b.Source, msg, b)
			}
		}
		if b.Action == "client.mode.enter" {
			km.enters = append(km.enters, b)
		}
	}
}

// sameBinding reports whether two bindings bind the same keys, in the
// same mode, to the same action with the same arguments.
func sameBinding(a, b keyBinding) bool {
	return a.Mode == b.Mode && slices.Equal(a.Keys, b.Keys) && a.Action == b.Action && bytes.Equal(a.Args, b.Args)
}

// modeKey is a binding's keys as the configuration file writes them in a
// message: the mode and a slash before them, when it has one.
func modeKey(b keyBinding) string {
	if b.Mode == "" {
		return strings.Join(b.Keys, " ")
	}
	return b.Mode + "/" + strings.Join(b.Keys, " ")
}

// check warns, once every layer is on the stack, of a mode declared with
// nothing bound in it, a binding that enters a mode the keymap has not,
// and a key that both runs a binding and starts a sequence, about the one
// beneath, which never runs; but when both are defaults.
func (km *keymap) check() {
	for _, d := range km.declared {
		if !slices.ContainsFunc(km.bindings, func(b keyBinding) bool { return b.Mode == d.name }) {
			km.warn(d.source, fmt.Sprintf("mode %q is declared, but nothing is bound in it", d.name), keyBinding{Mode: d.name})
		}
	}
	for _, b := range km.enters {
		var args struct {
			Name any `json:"name"`
		}
		json.Unmarshal(b.Args, &args)
		if name, ok := args.Name.(string); ok && km.modes[name] == nil {
			km.warn(b.Source, fmt.Sprintf("there is no mode %q to enter", name), b)
		}
	}
	type stack struct{ mode, key string }
	seen := map[stack]bool{}
	for i, top := range km.bindings {
		at := stack{top.Mode, firstKey(top)}
		if seen[at] {
			continue
		}
		seen[at] = true
		j := slices.IndexFunc(km.bindings[i+1:], func(b keyBinding) bool {
			return b.Mode == top.Mode && firstKey(b) == at.key && (len(b.Keys) > 1) != (len(top.Keys) > 1)
		})
		if j < 0 {
			continue
		}
		below := km.bindings[i+1+j]
		if km.defaults[below.Source] && km.defaults[top.Source] {
			continue
		}
		if len(top.Keys) > 1 {
			km.warn(below.Source, fmt.Sprintf("%q (%s) never runs, as key sequence %q (%s), above it, starts with its key", modeKey(below), below.Source, modeKey(top), top.Source), below)
		} else {
			km.warn(below.Source, fmt.Sprintf("key sequence %q (%s) never starts, as %q (%s), above it, binds its first key to %q", modeKey(below), below.Source, modeKey(top), top.Source, top.Action), below)
		}
	}
}

// firstKey is the first key of a binding.
func firstKey(b keyBinding) string {
	if len(b.Keys) == 0 {
		return ""
	}
	return b.Keys[0]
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

// spellKey returns a key in Rex's standard spelling, and whether the
// server can read it; one it cannot is kept as written.
func spellKey(key string) (string, bool) {
	s, err := keys.Parse(key)
	if err != nil {
		return key, false
	}
	return s, true
}

// spellKeys spells each key of a sequence, reporting whether the server
// can read them all; a sequence with one it cannot is kept as written.
func spellKeys(ks []string) ([]string, bool) {
	out := make([]string, len(ks))
	for i, k := range ks {
		s, ok := spellKey(k)
		if !ok {
			return slices.Clone(ks), false
		}
		out[i] = s
	}
	return out, true
}

// serverArgsProblem is what is wrong with a binding's arguments for one
// of the server's actions, empty when nothing is or the action is not
// the server's: a block action takes none, and a block method's must
// match its input schema, none counting as {}.
func serverArgsProblem(creators []*blockCreator, action string, args json.RawMessage) string {
	dot := strings.LastIndexByte(action, '.')
	if dot < 0 {
		return ""
	}
	for _, cr := range creators {
		if cr.name != action[:dot] || cr.methodSet()[action[dot+1:]] == nil {
			continue
		}
		if _, isAction := cr.action(action[dot+1:]); isAction {
			if args != nil {
				return fmt.Sprintf("%q is an action of blocks, which takes no arguments", action)
			}
			return ""
		}
		schema := cr.methodSet()[action[dot+1:]].args
		if schema == nil { // a plugin's method that says nothing of its arguments
			return ""
		}
		resolved, err := schema.CloneSchemas().Resolve(nil)
		if err != nil {
			return ""
		}
		var v any = map[string]any{}
		if args != nil {
			json.Unmarshal(args, &v)
		}
		if err := resolved.Validate(v); err != nil {
			return fmt.Sprintf("arguments for %q: %s", action, validationMessage(err))
		}
	}
	return ""
}

// serverActions are the server's actions keys can be bound to: each
// creator's block actions and methods, by creator then name.
func serverActions(creators []*blockCreator) []clientAction {
	var out []clientAction
	for _, cr := range creators {
		var mine []clientAction
		for name, m := range cr.methodSet() {
			a := clientAction{Name: cr.name + "." + name, Kind: "block", Description: m.description}
			if i := slices.IndexFunc(cr.actions, func(a clientAction) bool { return a.Name == name }); i >= 0 {
				a = cr.actions[i]
				a.Name, a.Kind = cr.name+"."+name, "block"
			} else if m.args != nil {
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
