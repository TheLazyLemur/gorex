package rexlua

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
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

// set is rex.set: it keeps a setting for the file's report and the
// server, which reads the resume ones.
// shortcut: settings other than resume.* are kept as they are, unchecked, until GoRex has Rex's app settings (phase 7).
func (r *run) set(L *lua.LState) int {
	key := L.CheckString(1)
	v, err := goValue(L.Get(2))
	if err != nil {
		L.ArgError(2, err.Error())
	}
	r.settings = append(r.settings, setting{key: key, value: v, source: r.where(L)})
	return 0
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
	// gone is why it is not in force, and goneAt the setting that said so.
	gone, goneAt string
}

// resolveSettings works out, from the file's settings, the settings it
// reports and the trust rules in force.
func (r *run) resolveSettings(c *Config) {
	entries := map[string]*ruleEntry{}
	defaults := true
	for _, s := range r.settings {
		if s.key == "resume.defaults" {
			if b, ok := s.value.(bool); ok {
				defaults = b
			}
		}
	}
	if defaults {
		for _, b := range BuiltInResumeRules() {
			var m map[string]any
			json.Unmarshal(b.Rule, &m)
			entries[b.Name] = &ruleEntry{rule: m, source: "default", builtIn: true}
		}
	}
	touched := map[string]bool{}
	for _, s := range r.settings {
		rest, ok := strings.CutPrefix(s.key, "resume.trust.")
		if !ok {
			if s.key != "resume.defaults" || s.value != nil {
				c.Settings = append(c.Settings, Setting{Key: s.key, Value: s.value, Source: s.source})
			}
			continue
		}
		name, member, _ := strings.Cut(rest, ".")
		touched[name] = true
		if member == "" {
			switch v := s.value.(type) {
			case bool:
				if !v {
					entries[name] = &ruleEntry{gone: "removed", goneAt: s.source}
					c.RemovedSettings = append(c.RemovedSettings, Change{Key: s.key, Source: s.source})
				}
			case map[string]any:
				e := &ruleEntry{rule: v, source: s.source}
				for k := range v {
					if !slices.Contains(ruleMembers, k) {
						r.warn(s.source, fmt.Sprintf("setting: %s: unknown member %q (the rule may be written for a newer Rex), so this rule is ignored", s.key, k))
						e.gone, e.goneAt = "mistake", s.source
						break
					}
				}
				words, _ := v["command"].([]any)
				for i, w := range words {
					if m, _ := w.(map[string]any); e.gone == "" && m["match"] == "any" && v["detect"] != true {
						r.warn(s.source, fmt.Sprintf("setting: %s: command element %d: rex.match.any needs detect = true, because a program that reports could put anything in its place, so this rule is ignored", s.key, i+1))
						e.gone, e.goneAt = "mistake", s.source
					}
				}
				entries[name] = e
			}
			continue
		}
		e := entries[name]
		if e == nil || e.rule == nil {
			if !defaults && slices.ContainsFunc(BuiltInResumeRules(), func(b ResumeRule) bool { return b.Name == name }) {
				r.warn(s.source, fmt.Sprintf("setting: %s changes a rule built into Rex, but resume.defaults is false, so the rule is not in force. Set the whole rule to keep it", s.key))
			}
			continue
		}
		setPath(e.rule, strings.SplitN(member, ".", 2), s.value)
		e.changes = append(e.changes, Change{Key: s.key, Source: s.source})
	}
	for _, s := range r.settings {
		if s.key == "resume.defaults" {
			c.Settings = append(c.Settings, Setting{Key: s.key, Value: s.value, Source: s.source})
		}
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
