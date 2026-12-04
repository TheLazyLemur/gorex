package programresume

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The reasons a record is not trusted, as Rex gives them.
const (
	Wrapped          = "wrapped"
	NoRule           = "no_rule"
	ProgramDiffers   = "program_differs"
	FlagNotListed    = "flag_not_listed"
	FlagValue        = "flag_value"
	WordExcepted     = "word_excepted"
	FlagsDiffer      = "flags_differ"
	DirNotAllowed    = "dir_not_allowed"
	LaunchUnreadable = "launch_unreadable"
	ConfigIncomplete = "config_incomplete"
)

// Rule is a trust rule, as resume.trust.<name> sets it: the start of a
// command the server may run again by itself, the flags of the launch
// line it keeps or drops, the subcommands that mean no interactive
// session, the variables it keeps and the directories it may start in.
type Rule struct {
	Name    string
	Command []Word
	Flags   map[string]Flag
	Except  []string
	Env     map[string]string
	Dir     []string
	Detect  bool
}

// Word is a word of a rule's command: the word itself, or a match.
type Word struct {
	Lit, Match string
}

// Flag is what a rule does with a flag of the launch line: keep or drop
// it, and how many values follow it: none, "1", "optional" or "many".
type Flag struct {
	Keep   bool
	Values string
}

// ParseRule reads a rule from its JSON, as rex config check prints it.
// shortcut: detect, run and refuse are taken but change nothing: no record is made for a program that never reports; until a user's rule needs them.
func ParseRule(name string, raw json.RawMessage) (Rule, error) {
	var in struct {
		Command []json.RawMessage          `json:"command"`
		Flags   map[string]json.RawMessage `json:"flags"`
		Except  []string                   `json:"except"`
		Env     map[string]string          `json:"env"`
		Dir     json.RawMessage            `json:"dir"`
		Detect  bool                       `json:"detect"`
	}
	r := Rule{Name: name, Flags: map[string]Flag{}}
	if err := json.Unmarshal(raw, &in); err != nil {
		return r, err
	}
	for _, w := range in.Command {
		var lit string
		var m struct{ Match string }
		if json.Unmarshal(w, &lit) == nil {
			r.Command = append(r.Command, Word{Lit: lit})
		} else if err := json.Unmarshal(w, &m); err == nil && matches[m.Match] != nil {
			r.Command = append(r.Command, Word{Match: m.Match})
		} else {
			return r, fmt.Errorf("command: %s is no word", w)
		}
	}
	if len(r.Command) == 0 || r.Command[0].Lit == "" {
		return r, fmt.Errorf("command is missing")
	}
	for name, f := range in.Flags {
		var how string
		var spec struct {
			How    string          `json:"1"`
			Values json.RawMessage `json:"values"`
		}
		if json.Unmarshal(f, &how) != nil {
			if err := json.Unmarshal(f, &spec); err != nil {
				return r, err
			}
			how = spec.How
		}
		flag := Flag{Keep: how == "keep"}
		switch v := strings.Trim(string(spec.Values), `"`); v {
		case "", "1", "many", "optional":
			flag.Values = v
		default:
			return r, fmt.Errorf("flags: %q: values is invalid", name)
		}
		r.Flags[name] = flag
	}
	r.Except, r.Env, r.Detect = in.Except, in.Env, in.Detect
	var dir string
	if json.Unmarshal(in.Dir, &dir) == nil {
		r.Dir = []string{dir}
	} else {
		json.Unmarshal(in.Dir, &r.Dir)
	}
	return r, nil
}

// KeptEnv are the variables the rule brings back, sorted.
func (r Rule) KeptEnv() []string {
	var out []string
	for k, v := range r.Env {
		if v == "keep" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

var matches = map[string]*regexp.Regexp{
	"uuid": regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`),
	// shortcut: Rex's id and any patterns are unpublished; an id is a word of letters, digits, '.', '_' and '-', any a word that is not empty.
	"id":  regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`),
	"any": regexp.MustCompile(`^.+$`),
}

// Launch is what the server read of a record's process: the command
// line it was started with and its environment, the names it goes by,
// and whether it runs under a program other than a shell.
type Launch struct {
	Args, Env []string
	Names     []string
	Wrapped   bool
}

// Verdict is whether a record is trusted, by which rule, why not, and
// the command and variables a restart runs.
type Verdict struct {
	Trusted bool
	Rule    string
	Reason  string
	Command []string
	Env     []string
}

// Judge decides whether rules trust the reported command argv of a
// process launched as l, to run in cwd, home being the account's home;
// incomplete when the configuration stopped before its end.
func Judge(rules []Rule, argv []string, l Launch, cwd, home string, incomplete bool) Verdict {
	if incomplete {
		return Verdict{Reason: ConfigIncomplete}
	}
	var rule *Rule
	for i := range rules {
		if rules[i].names(argv) {
			rule = &rules[i]
			break
		}
	}
	switch {
	case rule == nil:
		return Verdict{Reason: NoRule}
	case l.Wrapped:
		return Verdict{Reason: Wrapped}
	case len(l.Args) == 0:
		return Verdict{Reason: LaunchUnreadable}
	case !slices.Contains(l.Names, rule.Command[0].Lit):
		return Verdict{Reason: ProgramDiffers}
	}
	cmd := slices.Clone(argv[:len(rule.Command)])
	if len(rule.Flags) == 0 {
		if len(argv) > len(rule.Command) {
			return Verdict{Reason: FlagsDiffer}
		}
	} else {
		kept, reason := rule.walk(l.Args[1:])
		if reason != "" {
			return Verdict{Reason: reason}
		}
		cmd = append(cmd, kept...)
	}
	if len(rule.Dir) > 0 && !slices.ContainsFunc(rule.Dir, func(d string) bool { return within(cwd, expand(d, home)) }) {
		return Verdict{Reason: DirNotAllowed}
	}
	v := Verdict{Trusted: true, Rule: rule.Name, Command: cmd}
	for _, name := range rule.KeptEnv() {
		for _, kv := range l.Env {
			if strings.HasPrefix(kv, name+"=") {
				v.Env = append(v.Env, kv)
				break
			}
		}
	}
	return v
}

// names reports whether the rule's command is the start of argv.
func (r Rule) names(argv []string) bool {
	if len(argv) < len(r.Command) {
		return false
	}
	for i, w := range r.Command {
		if w.Lit != "" && argv[i] != w.Lit || w.Match != "" && !matches[w.Match].MatchString(argv[i]) {
			return false
		}
	}
	return true
}

// Kept are the flags of a launch line's arguments args the rule keeps,
// with their values, or why it trusts no command of the line.
func (r Rule) Kept(args []string) ([]string, string) { return r.walk(args) }

// walk goes through the arguments of a launch line, as the rule's flags
// read them, and gives the flags it keeps, with their values, or why
// the line is not trusted. Words that are not flags are the program's
// own, but a subcommand the rule excepts; -- ends the flags.
func (r Rule) walk(args []string) (kept []string, reason string) {
	first := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if first && slices.Contains(r.Except, a) {
				return nil, WordExcepted
			}
			first = false
			continue
		}
		name, value, inline := strings.Cut(a, "=")
		f, ok := r.Flags[name]
		if !ok {
			return nil, FlagNotListed
		}
		words := []string{a}
		next := func(i int) bool { return i < len(args) && !strings.HasPrefix(args[i], "-") }
		switch f.Values {
		case "":
			if inline {
				return nil, FlagValue
			}
		case "1":
			if !inline {
				if i+1 >= len(args) {
					return nil, FlagValue
				}
				i++
				words = append(words, args[i])
			}
		case "optional":
			if !inline && next(i+1) {
				i++
				words = append(words, args[i])
			}
		case "many":
			if inline && value == "" {
				return nil, FlagValue
			}
			n := 0
			for !inline && next(i+1) {
				i++
				n++
				words = append(words, args[i])
			}
			if !inline && n == 0 {
				return nil, FlagValue
			}
		}
		if f.Keep {
			kept = append(kept, words...)
		}
	}
	return kept, ""
}

func expand(dir, home string) string {
	if dir == "~" {
		return home
	}
	if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		return filepath.Join(home, rest)
	}
	return dir
}

// within reports whether path is dir or lies in it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}
