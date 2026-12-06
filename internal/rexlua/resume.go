package rexlua

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// ResumeRule is a Program Resume trust rule: a command the server may
// start again by itself after a restart, where it was set, and the
// settings of the file that changed a part of it.
type ResumeRule struct {
	Name    string          `json:"name"`
	BuiltIn bool            `json:"built_in,omitempty"`
	Source  string          `json:"source"`
	Rule    json.RawMessage `json:"rule"`
	KeptEnv []string        `json:"kept_env,omitempty"`
	Changes []Change        `json:"changes,omitempty"`
}

// Change is a setting that changed a part of a rule.
type Change struct {
	Key    string `json:"key"`
	Source string `json:"source"`
}

// Setting is a setting the file made, its value as it stands once the
// file has loaded, and the settings that changed parts of it.
type Setting struct {
	Key     string   `json:"key"`
	Value   any      `json:"value"`
	Source  string   `json:"source"`
	Members []Change `json:"members,omitempty"`
}

// OmittedRule is a rule that is not in force: removed, or left out for
// a mistake in it.
type OmittedRule struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

// resumeRules are Rex's built-in rules, as its rex config check --json
// reports them with no configuration file.
//
//go:embed resume-rules.json
var resumeRules []byte

// BuiltInResumeRules are the rules in force when the configuration file
// changes none.
func BuiltInResumeRules() []ResumeRule {
	var out []ResumeRule
	if err := json.Unmarshal(resumeRules, &out); err != nil {
		panic(err)
	}
	return out
}

// ruleMembers are the members a trust rule may have.
var ruleMembers = []string{"command", "flags", "except", "env", "dir", "detect", "run", "refuse"}

// setting is one call of rex.set, in the order the file made them.
type setting struct {
	key, source string
	value       any
}

func init() {
	bodies["rex.set"] = (*run).set
}

// set is rex.set: it checks a setting and keeps it for the file's report
// and the server, which reads them. As Rex's, it knows only the resume
// ones: any other key is a warning, and a mistake an error, either way a
// line with no effect.
func (r *run) set(L *lua.LState) int {
	key, ok := L.Get(1).(lua.LString)
	if !ok {
		r.fail(L, "rex.set: expected the setting's name as a string, got "+L.Get(1).Type().String(), "")
		return 0
	}
	if L.Get(2) == lua.LNil {
		r.fail(L, fmt.Sprintf("rex.set(%q): expected a value, got nil. Set an item to false to remove it", key), "")
		return 0
	}
	v, err := goValue(L.Get(2))
	if err != nil {
		r.fail(L, fmt.Sprintf("rex.set(%q): a value may only hold tables, strings, finite numbers and booleans (%s)", key, err), "")
		return 0
	}
	settings, msg := checkSetting(string(key), v)
	switch {
	case msg != "":
		r.fail(L, msg, "")
	case settings == nil:
		r.warn(r.where(L), fmt.Sprintf("rex.set: this version of Rex does not know the setting %q, so this line has no effect", key))
	}
	for _, s := range settings {
		s.source = r.where(L)
		r.settings = append(r.settings, s)
	}
	return 0
}

// checkSetting is the settings key and v make, or the mistake in them;
// neither for a key Rex does not know. resume.trust is a table of rules
// by name, each kept as its own setting, all of them or none.
func checkSetting(key string, v any) ([]setting, string) {
	rest, rule := strings.CutPrefix(key, "resume.trust.")
	switch {
	case key == "resume.defaults":
		if _, ok := v.(bool); !ok {
			return nil, fmt.Sprintf("rex.set: %q must be a boolean, got %s", key, kind(v))
		}
	case key == "resume.trust":
		rules, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Sprintf("rex.set: %q must be a table with one named item per entry, got %s", key, kind(v))
		}
		var out []setting
		for _, name := range slices.Sorted(maps.Keys(rules)) {
			if name == "" || strings.Contains(name, ".") {
				return nil, fmt.Sprintf("rex.set: %q: item name %q must not be empty or contain a dot", key, name)
			}
			s, msg := checkSetting(key+"."+name, rules[name])
			if msg != "" {
				return nil, msg
			}
			out = append(out, s...)
		}
		return out, ""
	case !rule:
		return nil, ""
	case slices.Contains(strings.Split(rest, "."), ""):
		return nil, fmt.Sprintf("rex.set: setting %q has an empty part", key)
	case !strings.Contains(rest, "."):
		if _, ok := v.(map[string]any); !ok && v != false {
			return nil, fmt.Sprintf("rex.set: %q must be a table, or false to remove it, got %s", key, kind(v))
		}
	}
	return []setting{{key: key, value: v}}, ""
}

// kind is the kind of a setting's value, as Rex's messages name it.
func kind(v any) string {
	switch v.(type) {
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		return "number"
	case []any:
		return "list"
	}
	return "table"
}

// matchTable is rex.match: the words a rule's command can match.
func matchTable(L *lua.LState) *lua.LTable {
	t := L.NewTable()
	for _, m := range []string{"uuid", "id", "any"} {
		w := L.NewTable()
		L.SetField(w, "match", lua.LString(m))
		L.SetField(t, m, w)
	}
	return t
}

// ruleEntry is a rule as the file's settings leave it.
type ruleEntry struct {
	rule    map[string]any
	source  string
	builtIn bool
	changes []Change
	// started is set for a rule a member started, and afterRemoval for
	// one started after the rule Rex ships was removed.
	started, afterRemoval bool
	// gone is why it is not in force, and goneAt the setting that said so.
	gone, goneAt string
}

// resolveSettings works out, from the file's settings, the settings it
// reports and the trust rules in force.
func (r *run) resolveSettings(c *Config) {
	entries := map[string]*ruleEntry{}
	// resume.defaults is reported once, as the file last set it.
	defaults, last := true, (*setting)(nil)
	for i, s := range r.settings {
		if s.key == "resume.defaults" {
			defaults, last = s.value.(bool), &r.settings[i]
		}
	}
	shipped := map[string]bool{}
	for _, b := range BuiltInResumeRules() {
		shipped[b.Name] = true
		if defaults {
			var m map[string]any
			json.Unmarshal(b.Rule, &m)
			entries[b.Name] = &ruleEntry{rule: m, source: "default", builtIn: true}
		}
	}
	// notes are warnings by rule, given in the order of the rules' names.
	type note struct{ name, source, msg string }
	var notes []note
	touched := map[string]bool{}
	for _, s := range r.settings {
		rest, ok := strings.CutPrefix(s.key, "resume.trust.")
		if !ok {
			continue
		}
		name, member, _ := strings.Cut(rest, ".")
		touched[name] = true
		if member == "" {
			switch v := s.value.(type) {
			case bool:
				switch {
				case entries[name] == nil:
					// Removing a rule that is not there removes nothing.
				case shipped[name]:
					entries[name] = &ruleEntry{gone: "removed", goneAt: s.source}
				default:
					delete(entries, name)
				}
			case map[string]any:
				entries[name] = &ruleEntry{rule: v, source: s.source}
			}
			continue
		}
		e := entries[name]
		if e == nil || e.rule == nil {
			if !defaults && shipped[name] {
				notes = append(notes, note{name, s.source, fmt.Sprintf("setting: %s changes a rule built into Rex, but resume.defaults is false, so the rule is not in force. Set the whole rule to keep it", s.key)})
				continue
			}
			// A member with no rule to change starts one.
			e = &ruleEntry{rule: map[string]any{}, started: true, afterRemoval: e != nil}
			entries[name] = e
		}
		setPath(e.rule, strings.SplitN(member, ".", 2), s.value)
		// A member set again counts once, where it was last set.
		e.changes = append(slices.DeleteFunc(e.changes, func(c Change) bool { return c.Key == s.key }), Change{Key: s.key, Source: s.source})
	}
	for _, name := range sortedNames(entries) {
		e := entries[name]
		if e.gone != "" {
			continue
		}
		if e.started {
			e.source = e.changes[0].Source
		}
		if at, msg := ruleMistake("resume.trust."+name, e); msg != "" {
			notes = append(notes, note{name, at, msg})
			e.gone, e.goneAt = "mistake", e.source
			if len(e.changes) > 0 {
				e.goneAt = e.changes[0].Source
			}
		}
	}
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].name < notes[j].name })
	for _, n := range notes {
		r.warn(n.source, n.msg)
	}
	if last != nil {
		c.Settings = append(c.Settings, Setting{Key: last.key, Value: last.value, Source: last.source})
	}
	for name := range touched {
		if e := entries[name]; e != nil && e.rule != nil {
			c.Settings = append(c.Settings, Setting{Key: "resume.trust." + name, Value: e.rule, Source: e.source, Members: e.changes})
		}
	}
	sort.SliceStable(c.Settings, func(i, j int) bool { return c.Settings[i].Key < c.Settings[j].Key })
	c.ResumeRules, c.ResumeOmitted = []ResumeRule{}, []OmittedRule{}
	for _, name := range sortedNames(entries) {
		e := entries[name]
		if e.gone == "removed" {
			c.RemovedSettings = append(c.RemovedSettings, Change{Key: "resume.trust." + name, Source: e.goneAt})
		}
		if e.gone != "" {
			c.ResumeOmitted = append(c.ResumeOmitted, OmittedRule{Name: name, Reason: e.gone, Source: e.goneAt})
			continue
		}
		rule := e.rule
		if dirs, ok := rule["dir"].([]any); ok && len(dirs) == 1 {
			// One directory is shown as itself.
			rule = maps.Clone(rule)
			rule["dir"] = dirs[0]
		}
		if rule["dir"] == false {
			// Any directory, as no dir is.
			rule = maps.Clone(rule)
			delete(rule, "dir")
		}
		raw, _ := json.Marshal(rule)
		out := ResumeRule{Name: name, BuiltIn: e.builtIn, Source: e.source, Rule: raw, Changes: e.changes}
		if env, ok := e.rule["env"].(map[string]any); ok {
			for k, v := range env {
				if v == "keep" {
					out.KeptEnv = append(out.KeptEnv, k)
				}
			}
			sort.Strings(out.KeptEnv)
		}
		c.ResumeRules = append(c.ResumeRules, out)
	}
}

// dirMistake is what is wrong with a rule's dir, as Rex words it: it is
// left out, false for any directory, one path or a list of them, each
// absolute (by this system's rule, as Rex's) or starting with ~ and a
// separator for the account's own home.
func dirMistake(dir any) string {
	var dirs []string
	switch d := dir.(type) {
	case nil:
		return ""
	case bool:
		if !d {
			return ""
		}
	case string:
		dirs = []string{d}
	case []any:
		for _, e := range d {
			s, ok := e.(string)
			if !ok {
				return "must be a path, a list of paths, or false for any directory"
			}
			dirs = append(dirs, s)
		}
	}
	if len(dirs) == 0 {
		return "must be a path, a list of paths, or false for any directory"
	}
	if slices.Contains(dirs, "") {
		return "a path is empty"
	}
	for _, d := range dirs {
		switch {
		case d == "~" || len(d) > 1 && d[0] == '~' && os.IsPathSeparator(d[1]):
		case strings.HasPrefix(d, "~"):
			return fmt.Sprintf("%q: only ~ for your own home is supported", d)
		case !filepath.IsAbs(d):
			return fmt.Sprintf("%q must be absolute or start with ~", d)
		}
	}
	return ""
}

// ruleMistake is the mistake in a rule that leaves it out of force, as
// Rex warns of it, and the setting it is told at; none for a sound rule.
func ruleMistake(key string, e *ruleEntry) (string, string) {
	// at is where member was last set: by a member setting, or the rule.
	at := func(member string) string {
		for _, c := range slices.Backward(e.changes) {
			if m, _, _ := strings.Cut(strings.TrimPrefix(c.Key, key+"."), "."); m == member {
				return c.Source
			}
		}
		return e.source
	}
	v := e.rule
	for _, k := range slices.Sorted(maps.Keys(v)) {
		if !slices.Contains(ruleMembers, k) {
			return at(k), fmt.Sprintf("setting: %s: unknown member %q (the rule may be written for a newer Rex), so this rule is ignored", key, k)
		}
	}
	if f, ok := v["flags"]; ok {
		if _, ok := f.(map[string]any); !ok {
			return at("flags"), fmt.Sprintf("setting: %s: flags: must be a table keyed by flag name, so this rule is ignored", key)
		}
	}
	words, _ := v["command"].([]any)
	for i, w := range words {
		if m, _ := w.(map[string]any); m["match"] == "any" && v["detect"] != true {
			return at("command"), fmt.Sprintf("setting: %s: command element %d: rex.match.any needs detect = true, because a program that reports could put anything in its place, so this rule is ignored", key, i+1)
		}
	}
	if _, ok := v["command"]; ok {
		if msg := dirMistake(v["dir"]); msg != "" {
			return at("dir"), fmt.Sprintf("setting: %s: dir: %s, so this rule is ignored", key, msg)
		}
		return "", ""
	}
	msg := fmt.Sprintf("setting: %s: command is missing, so this rule is ignored", key)
	if !e.started {
		return e.source, msg
	}
	var members []string
	for _, c := range e.changes {
		m, _, _ := strings.Cut(strings.TrimPrefix(c.Key, key+"."), ".")
		if !slices.Contains(members, m) {
			members = append(members, m)
		}
	}
	has := members[len(members)-1]
	if n := len(members); n > 1 {
		has = strings.Join(members[:n-1], ", ") + " and " + has
	}
	if e.afterRemoval {
		return e.source, fmt.Sprintf("%s. An earlier line removed the rule Rex ships, with false, so this line starts a new rule with nothing but %s. To change the rule Rex ships, take out the line that sets %s to false", msg, has, key)
	}
	return e.source, fmt.Sprintf("%s. No line sets the whole rule, so it has nothing but %s. Set the whole rule first, as in rex.set(%q, { command = { ... } })", msg, has, key)
}

// setPath sets the member at path of m to v, a member or a member of
// one, as flags.--model, making the table on the way.
func setPath(m map[string]any, path []string, v any) {
	if len(path) == 1 {
		m[path[0]] = v
		return
	}
	next, ok := m[path[0]].(map[string]any)
	if !ok {
		next = map[string]any{}
		m[path[0]] = next
	}
	next[path[1]] = v
}

func sortedNames(m map[string]*ruleEntry) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
