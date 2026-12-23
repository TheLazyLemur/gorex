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
	"strconv"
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
var ruleMembers = []string{"command", "flags", "except", "env", "dir", "detect", "run"}

// matchers are the words of rex.match, flagActions what a rule may do
// with a flag, and flagValues the values a flag may take.
var (
	matchers    = []string{"uuid", "id", "name", "any", "under"}
	flagActions = []string{"keep", "drop", "refuse"}
	flagValues  = []string{"none", "optional", "many"}
)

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

// matchTable is rex.match, as Rex's: any word is a matcher, a table of
// its name, made afresh each time and called with a table of options,
// and under(dir) makes the one that matches inside dir. Mistakes in
// the options are told once the rule is checked, as the rule is left out.
func (r *run) matchTable(L *lua.LState) *lua.LTable {
	t := L.NewTable()
	mt := L.NewTable()
	L.SetField(mt, "__index", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(2)
		if name == "under" {
			L.Push(L.NewFunction(r.under))
		} else {
			L.Push(matcher(L, name))
		}
		return 1
	}))
	L.SetMetatable(t, mt)
	return t
}

// matcher is the table of the matcher name, which a call with a table of
// options, for a matcher Rex knows, copies the options into, and any
// other call keeps its arguments in, for the rule check to find wrong.
func matcher(L *lua.LState, name string) *lua.LTable {
	m := L.NewTable()
	L.SetField(m, "match", lua.LString(name))
	mt := L.NewTable()
	L.SetField(mt, "__call", L.NewFunction(func(L *lua.LState) int {
		out := L.NewTable()
		opts, _ := L.Get(2).(*lua.LTable)
		switch {
		case L.GetTop() == 1:
		case L.GetTop() == 2 && opts != nil && slices.Contains(matchers[:4], name):
			opts.ForEach(out.RawSet)
		default:
			args := L.NewTable()
			for i := 2; i <= L.GetTop(); i++ {
				args.RawSetInt(i-1, L.Get(i))
			}
			L.SetField(out, "args", args)
		}
		L.SetField(out, "match", lua.LString(name))
		L.Push(out)
		return 1
	}))
	L.SetMetatable(m, mt)
	return m
}

// under is rex.match.under(dir).
func (r *run) under(L *lua.LState) int {
	m := L.NewTable()
	L.SetField(m, "match", lua.LString("under"))
	switch dir := L.Get(1).(type) {
	case lua.LString:
		L.SetField(m, "dir", dir)
	default:
		r.fail(L, "rex.match.under: expected a directory as a string, got "+dir.Type().String(), "")
	}
	L.Push(m)
	return 1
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
		var m map[string]any
		json.Unmarshal(b.Rule, &m)
		e := &ruleEntry{rule: m, source: "default", builtIn: true}
		if !defaults {
			// Out of force, though a member setting still changes it.
			e.gone, e.goneAt = "defaults_off", last.source
		}
		entries[b.Name] = e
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
				if shipped[name] {
					entries[name] = &ruleEntry{gone: "removed", goneAt: s.source}
				} else {
					// A rule of the file's own goes as if never set.
					delete(entries, name)
				}
			case map[string]any:
				entries[name] = &ruleEntry{rule: v, source: s.source}
			}
			continue
		}
		e := entries[name]
		if e != nil && e.gone == "defaults_off" {
			notes = append(notes, note{name, s.source, fmt.Sprintf("setting: %s changes a rule built into Rex, but resume.defaults is false, so the rule is not in force. Set the whole rule to keep it", s.key)})
		}
		if e == nil || e.rule == nil {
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
			e.gone, e.goneAt = "mistake", at
		}
	}
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].name < notes[j].name })
	for _, n := range notes {
		r.warn(n.source, n.msg)
	}
	// Then what is odd in a rule in force, by rule.
	for _, name := range sortedNames(entries) {
		if e := entries[name]; e.gone == "" {
			for _, d := range ruleWarnings("resume.trust."+name, e) {
				r.warn(d.Source, d.Message)
			}
		}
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
		rule := reportedRule(e.rule)
		raw, _ := json.Marshal(rule)
		out := ResumeRule{Name: name, BuiltIn: e.builtIn, Source: e.source, Rule: raw, Changes: e.changes}
		if env, ok := rule["env"].(map[string]any); ok {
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
				return notAPath
			}
			dirs = append(dirs, s)
		}
	}
	if len(dirs) == 0 {
		return notAPath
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

// notAPath is what is wrong with a dir that is no path at all.
const notAPath = "must be a path, a list of paths, or false for any directory"

// ruleMistake is the mistake in a rule that leaves it out of force, as
// Rex warns of it, and the setting it is told at; none for a sound rule.
func ruleMistake(key string, e *ruleEntry) (string, string) {
	ignored := func(member, msg string) (string, string) {
		return e.at(key, member), fmt.Sprintf("setting: %s: %s, so this rule is ignored", key, msg)
	}
	v := e.rule
	// Rex checks each member in no set order, so of a rule with mistakes
	// in two it tells either; these are checked in the order of names.
	for _, k := range slices.Sorted(maps.Keys(v)) {
		msg := memberMistake(k, v[k])
		if msg == "" {
			msg = valueMistake(k, v[k])
		}
		if msg != "" {
			return ignored(k, msg)
		}
	}
	if _, ok := v["command"]; !ok {
		return missingCommand(key, e)
	}
	words, _ := asList(v["command"])
	if _, matcher := words[0].(map[string]any); matcher || words[0] == "" {
		return ignored("command", "command must start with the program's name or path, or a list of them")
	}
	for i, w := range words {
		m, _ := w.(map[string]any)
		switch {
		case m["match"] == "any" && v["detect"] != true:
			return ignored("command", fmt.Sprintf("command element %d: rex.match.any needs detect = true, because a program that reports could put anything in its place", i+1))
		case m["match"] == "under":
			if msg := dirMistake(m["dir"]); msg != "" {
				return ignored("command", fmt.Sprintf("command element %d: rex.match.under: %s", i+1, msg))
			}
		}
	}
	flags, _ := v["flags"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(flags)) {
		if !strings.HasPrefix(name, "-") {
			return ignored("flags", fmt.Sprintf(`flags: %q: a flag must start with "-"`, name))
		}
	}
	if env, _ := v["env"].(map[string]any); env != nil {
		if _, ok := env[""]; ok {
			return ignored("env", `env: "": a variable name is empty`)
		}
	}
	if msg := dirMistake(v["dir"]); msg != "" {
		return ignored("dir", "dir: "+msg)
	}
	if _, ok := v["flags"]; !ok && v["except"] != nil && v["except"] != false {
		return ignored("except", "except needs flags, because Rex finds the first plain argument by skipping the flags that the rule lists and their values. Give the rule flags, or leave except out")
	}
	if _, ok := v["run"]; ok && v["detect"] != true {
		return ignored("run", "run needs detect = true, because Rex starts run only in place of a program it detected. Set detect = true, or remove run")
	}
	return "", ""
}

// at is where member of the rule at key was last set: by a member
// setting, or the rule.
func (e *ruleEntry) at(key, member string) string {
	for _, c := range slices.Backward(e.changes) {
		if m, _, _ := strings.Cut(strings.TrimPrefix(c.Key, key+"."), "."); m == member {
			return c.Source
		}
	}
	return e.source
}

// missingCommand is the warning for a rule with no command, and where it
// is told: a rule a member started says what it has instead.
func missingCommand(key string, e *ruleEntry) (string, string) {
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
	has := listed(members)
	if e.afterRemoval {
		return e.source, fmt.Sprintf("%s. An earlier line removed the rule Rex ships, with false, so this line starts a new rule with nothing but %s. To change the rule Rex ships, take out the line that sets %s to false", msg, has, key)
	}
	return e.source, fmt.Sprintf("%s. No line sets the whole rule, so it has nothing but %s. Set the whole rule first, as in rex.set(%q, { command = { ... } })", msg, has, key)
}

// memberMistake is what is wrong with the kind of a rule's member k.
func memberMistake(k string, v any) string {
	switch k {
	case "command":
		words, ok := asList(v)
		if !ok || len(words) == 0 {
			return "command: must be a list with at least one element"
		}
		for i, w := range words {
			if msg := wordMistake(w); msg != "" {
				return fmt.Sprintf("command: element %d: %s", i+1, msg)
			}
		}
	case "detect":
		if _, ok := v.(bool); !ok {
			return "detect: must be true or false"
		}
	case "env":
		if _, ok := v.(map[string]any); !ok && v != false {
			return "env: must be a table keyed by variable name, or false for none"
		}
	case "except":
		if _, ok := v.(string); ok || v == false {
			return ""
		}
		words, ok := asList(v)
		if !ok || slices.ContainsFunc(words, func(w any) bool { _, ok := w.(string); return !ok }) {
			return "except: must be a list of words, or false for none"
		}
		if len(words) == 0 {
			return "except: the list of words is empty. Leave except out, or set it to false, for none"
		}
	case "flags":
		if _, ok := v.(map[string]any); !ok {
			return "flags: must be a table keyed by flag name"
		}
	case "run":
		if _, ok := asList(v); !ok {
			return `run: must be a list of words, the program first, such as { "npm", "run", "dev" }. Write each word as its own string`
		}
	case "dir":
	default:
		return fmt.Sprintf("unknown member %q (the rule may be written for a newer Rex)", k)
	}
	return ""
}

// wordMistake is what is wrong with a word of a rule's command: a
// string, a list of strings any of which it may be, or a matcher.
func wordMistake(w any) string {
	switch w := w.(type) {
	case string:
		return ""
	case []any:
		for _, a := range w {
			if _, ok := a.(string); !ok {
				return "a list of alternatives may hold only strings"
			}
		}
		return ""
	case map[string]any:
		m, ok := w["match"].(string)
		if !ok {
			return "a table here must be a rex.match matcher"
		}
		if !slices.Contains(matchers, m) {
			return fmt.Sprintf("unknown matcher %q (the rule may be written for a newer Rex)", m)
		}
		return matcherMistake(m, w)
	}
	return "must be a string, a list of strings or a rex.match matcher"
}

// matcherMistake is what is wrong with the options of the matcher m, a
// table w: a member it does not have, a call that was not one table of
// options, a prefix that is not text, or an under with no directory.
func matcherMistake(m string, w map[string]any) string {
	// own is the one option the matcher has.
	own := map[string]string{"uuid": "prefix", "id": "prefix", "name": "prefix", "under": "dir"}[m]
	for _, k := range slices.Sorted(maps.Keys(w)) {
		if k != "match" && k != "args" && k != own {
			return fmt.Sprintf("rex.match.%s has unknown member %q (the rule may be written for a newer Rex)", m, k)
		}
	}
	if _, ok := w["args"]; ok {
		return fmt.Sprintf("rex.match.%s takes one table of options, such as { prefix = \"T-\" }", m)
	}
	v, set := w[own]
	switch s, _ := v.(string); {
	case m == "under" && s == "":
		return "rex.match.under needs a directory"
	case set && s == "":
		return fmt.Sprintf("rex.match.%s: prefix must be a non-empty string", m)
	}
	return ""
}

// valueMistake is what is wrong with the value of a rule's member k, once
// its kind is right.
func valueMistake(k string, v any) string {
	switch k {
	case "dir":
		if dirMistake(v) == notAPath {
			return "dir: " + notAPath
		}
	case "flags":
		flags := v.(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(flags)) {
			if msg := flagMistake(flags[name]); msg != "" {
				return fmt.Sprintf("flags: %q: %s", name, msg)
			}
		}
	case "env":
		env, _ := v.(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(env)) {
			how, ok := env[name].(string)
			if !ok {
				return fmt.Sprintf(`env: %q: must be "keep" or "drop" (the rule may be written for a newer Rex)`, name)
			}
			if msg := actionMistake(how, `"keep" or "drop"`, flagActions[:2]); msg != "" {
				return fmt.Sprintf("env: %q: %s", name, msg)
			}
		}
	case "run":
		words, _ := asList(v)
		if len(words) == 0 {
			return "run: the list of words is empty"
		}
		for i, w := range words {
			if _, ok := w.(string); !ok {
				return fmt.Sprintf("run: element %d: must be a string", i+1)
			}
		}
	}
	return ""
}

// flagMistake is what is wrong with what a rule does with a flag: an
// action, or a table of one and the values the flag takes.
func flagMistake(f any) string {
	const holdOne = `a table must hold one "keep", "drop" or "refuse"`
	want := `"keep", "drop" or "refuse"`
	switch f := f.(type) {
	case string:
		return actionMistake(f, want, flagActions)
	case []any:
		if how, ok := f[0].(string); ok && len(f) == 1 {
			return actionMistake(how, want, flagActions)
		}
		return holdOne
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(f)) {
			if !slices.Contains([]string{"1", "action", "values"}, k) {
				return fmt.Sprintf("unknown member %q (the rule may be written for a newer Rex)", k)
			}
		}
		first, hasFirst := f["1"]
		action, hasAction := f["action"]
		switch how, ok := first.(string); {
		case hasFirst && !ok:
			return holdOne
		case hasFirst:
			if msg := actionMistake(how, want, flagActions); msg != "" {
				return msg
			}
			if hasAction && action != how {
				return fmt.Sprintf("the table starts with %q but its action is %q", how, action)
			}
		case hasAction:
			how, ok := action.(string)
			if !ok {
				return "action must be " + want
			}
			if msg := actionMistake(how, want, flagActions); msg != "" {
				return msg
			}
		default:
			return `a table must start with "keep", "drop" or "refuse", or give one as action`
		}
		if values, ok := f["values"]; ok {
			return valuesMistake(values)
		}
		return ""
	}
	return `must be "keep", "drop", "refuse" or a table`
}

// actionMistake is what is wrong with how, one of actions, which want
// names: an action it may be a misspelling of, else those it may be.
func actionMistake(how, want string, actions []string) string {
	if slices.Contains(actions, how) {
		return ""
	}
	if n := nearest(strings.ToLower(how), actions); n != "" {
		return fmt.Sprintf("unknown action %q (did you mean %q?)", how, n)
	}
	return fmt.Sprintf("unknown action %q, want %s (the rule may be written for a newer Rex)", how, want)
}

// valuesMistake is what is wrong with the values a flag takes.
func valuesMistake(v any) string {
	const want = `want "none", 1, "optional" or "many"`
	switch v := v.(type) {
	case string:
		if slices.Contains(flagValues, v) {
			return ""
		}
		if v == "1" {
			return `unknown values "1" (did you mean the number 1, without quotes?)`
		}
		if n := nearest(strings.ToLower(v), flagValues); n != "" {
			return fmt.Sprintf("unknown values %q (did you mean %q?)", v, n)
		}
		return fmt.Sprintf("unknown values %q, %s (the rule may be written for a newer Rex)", v, want)
	case float64:
		switch v {
		case 1:
			return ""
		case 0:
			return `unknown values 0 (did you mean "none"?)`
		}
		return fmt.Sprintf("unknown values %v, %s (the rule may be written for a newer Rex)", v, want)
	}
	return fmt.Sprintf("unknown values %v, %s", v, want)
}

// ruleWarnings are what Rex warns of in a rule in force with run, each
// told where its member was set: a matcher whose word run cannot carry,
// and flags it says to keep.
func ruleWarnings(key string, e *ruleEntry) []Diagnostic {
	rule := e.rule
	run, ok := rule["run"].([]any)
	if !ok {
		return nil
	}
	var quoted []string
	for _, w := range run {
		quoted = append(quoted, strconv.Quote(w.(string)))
	}
	var out []Diagnostic
	words, _ := rule["command"].([]any)
	for i, w := range words {
		if m, ok := w.(map[string]any); ok {
			out = append(out, Diagnostic{Source: e.at(key, "run"), Message: fmt.Sprintf("setting: %s: command element %d is %s, but run is fixed, so every command line that it matches starts the same command: %s", key, i+1, matcherCall(m), strings.Join(quoted, ", "))})
		}
	}
	flags, _ := rule["flags"].(map[string]any)
	var kept []string
	for _, name := range slices.Sorted(maps.Keys(flags)) {
		if flagAction(flags[name]) == "keep" {
			kept = append(kept, name)
		}
	}
	if len(kept) > 0 {
		out = append(out, Diagnostic{Source: e.at(key, "flags"), Message: fmt.Sprintf(`setting: %s: flags: %s set to "keep", but a rule with run keeps no flags. Rex starts run as written. To allow a flag in the command line without keeping it, set it to "drop"`, key, listed(kept))})
	}
	return out
}

// matcherCall is a sound matcher m as it is written in a rule.
func matcherCall(m map[string]any) string {
	switch name := m["match"].(string); {
	case name == "under":
		return fmt.Sprintf("rex.match.under(%s)", strconv.Quote(m["dir"].(string)))
	case m["prefix"] != nil:
		return fmt.Sprintf("rex.match.%s { prefix = %s }", name, strconv.Quote(m["prefix"].(string)))
	default:
		return "rex.match." + name
	}
}

// reportedRule is a sound rule as Rex reports it: with no member set to
// false or detect false, as if left out, one directory as itself, a word
// of except as a list of it, and each flag as its action alone, or a
// table of it and the values it takes; a refused flag is left out, as
// one the rule does not list is refused.
func reportedRule(rule map[string]any) map[string]any {
	out := maps.Clone(rule)
	for _, k := range []string{"detect", "dir", "env", "except"} {
		if out[k] == false {
			delete(out, k)
		}
	}
	if dirs, ok := out["dir"].([]any); ok && len(dirs) == 1 {
		out["dir"] = dirs[0]
	}
	if word, ok := out["except"].(string); ok {
		out["except"] = []any{word}
	}
	if flags, ok := out["flags"].(map[string]any); ok {
		shown := map[string]any{}
		for name, f := range flags {
			how := flagAction(f)
			m, _ := f.(map[string]any)
			switch values := m["values"]; {
			case how == "refuse":
			case values == nil || values == "none":
				shown[name] = how
			default:
				shown[name] = map[string]any{"1": how, "values": values}
			}
		}
		out["flags"] = shown
	}
	return out
}

// flagAction is what a sound rule does with a flag.
func flagAction(f any) string {
	switch f := f.(type) {
	case string:
		return f
	case []any:
		return f[0].(string)
	case map[string]any:
		if how, ok := f["1"].(string); ok {
			return how
		}
		return f["action"].(string)
	}
	panic(fmt.Sprintf("flagAction: %v", f))
}

// asList is v as a list, as an empty table is one.
func asList(v any) ([]any, bool) {
	if m, ok := v.(map[string]any); ok && len(m) == 0 {
		return nil, true
	}
	l, ok := v.([]any)
	return l, ok
}

// listed is words as Rex lists them: "a, b and c".
func listed(words []string) string {
	n := len(words)
	if n == 1 {
		return words[0]
	}
	return strings.Join(words[:n-1], ", ") + " and " + words[n-1]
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
