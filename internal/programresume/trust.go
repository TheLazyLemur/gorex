package programresume

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"gorex/internal/environ"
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
	ExtraArgument    = "extra_argument"
	DirNotAllowed    = "dir_not_allowed"
	LaunchUnreadable = "launch_unreadable"
	ConfigIncomplete = "config_incomplete"
	ProgramNotFound  = "program_not_found"
	ProgramInDir     = "program_in_dir"
)

// Rule is a trust rule, as resume.trust.<name> sets it: the start of a
// command the server may run again by itself, the flags of the launch
// line it keeps, drops or refuses, the subcommands that mean no
// interactive session, the variables it keeps and the directories it
// may start in; whether it names programs that never report as they run
// in the foreground, and the command a restart runs in place of one.
// Flags is nil for a rule with no flags, which looks only at the command
// line the program reports, and empty for one that lets none be given.
type Rule struct {
	Name    string
	Command []Word
	Flags   map[string]Flag
	Except  []string
	Env     map[string]string
	Dir     []string
	Detect  bool
	Run     []string
}

// Word is a word of a rule's command: the word itself, or a match. A
// match may need Prefix before it, or, for under, lie inside Dir.
type Word struct {
	Lit, Match, Prefix, Dir string
}

// Flag is what a rule does with a flag of the launch line: keep or drop
// it, or trust no line that has it, and how many values follow it: none,
// "1", "optional" or "many".
type Flag struct {
	Keep, Refuse bool
	Values       string
}

// ParseRule reads a rule from its JSON, as rex config check prints it.
func ParseRule(name string, raw json.RawMessage) (Rule, error) {
	var in struct {
		Command []json.RawMessage          `json:"command"`
		Flags   map[string]json.RawMessage `json:"flags"`
		Except  []string                   `json:"except"`
		Env     map[string]string          `json:"env"`
		Dir     json.RawMessage            `json:"dir"`
		Detect  bool                       `json:"detect"`
		Run     []string                   `json:"run"`
	}
	r := Rule{Name: name}
	if err := json.Unmarshal(raw, &in); err != nil {
		return r, err
	}
	if in.Flags != nil {
		r.Flags = map[string]Flag{}
	}
	for _, w := range in.Command {
		var lit string
		var m struct{ Match, Prefix, Dir string }
		if json.Unmarshal(w, &lit) == nil {
			r.Command = append(r.Command, Word{Lit: lit})
		} else if err := json.Unmarshal(w, &m); err == nil && (matches[m.Match] != nil || m.Match == "under" && m.Dir != "") {
			r.Command = append(r.Command, Word{Match: m.Match, Prefix: m.Prefix, Dir: m.Dir})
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
		flag := Flag{Keep: how == "keep", Refuse: how == "refuse"}
		switch v := strings.Trim(string(spec.Values), `"`); v {
		case "", "1", "many", "optional":
			flag.Values = v
		default:
			return r, fmt.Errorf("flags: %q: values is invalid", name)
		}
		r.Flags[name] = flag
	}
	r.Except, r.Env, r.Detect, r.Run = in.Except, in.Env, in.Detect, in.Run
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

// matches are the patterns of the matchers that match text; a name also
// never holds "/.". under is not one: it looks at where a path is.
var matches = map[string]*regexp.Regexp{
	"uuid": regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`),
	"id":   regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`),
	"name": regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:/-]{0,254}$`),
	"any":  regexp.MustCompile(`^.+$`),
}

// matchWord reports whether the argument a is what the match word w
// matches, home being the account's. under takes a path relative to
// cwd, the working directory of a program detected; none for one
// reported, which may give only an absolute path in plain form.
func (w Word) matchWord(a, cwd, home string) bool {
	if w.Match == "under" {
		dir := filepath.Clean(expand(w.Dir, home))
		if !filepath.IsAbs(a) {
			if !filepath.IsAbs(cwd) {
				return false
			}
			a = filepath.Join(cwd, a)
		}
		return a != dir && within(a, dir) && !slices.ContainsFunc(strings.Split(filepath.ToSlash(a)[1:], "/"), func(seg string) bool { return seg == "" || seg == "." || seg == ".." })
	}
	rest, ok := strings.CutPrefix(a, w.Prefix)
	return ok && matches[w.Match].MatchString(rest) && !(w.Match == "name" && strings.Contains(rest, "/."))
}

// Launch is what the server read of a record's process: the command
// line it was started with and its environment, the names it goes by,
// the path it was started by, links and all, the files it runs, its
// executable first and then, for an interpreter, its script, and whether
// it runs under a program other than a shell.
type Launch struct {
	Args, Env []string
	Names     []string
	Invoked   string
	Files     []string
	Wrapped   bool
}

// Verdict is whether a record is trusted, by which rule, why not, and
// the command and variables a restart runs, and for a command that
// starts with a bare name, the file a restart runs for it.
type Verdict struct {
	Trusted     bool
	Rule        string
	Reason      string
	Command     []string
	Env         []string
	ProgramPath string
}

// Judge decides whether rules trust the reported command argv of a
// process launched as l, to run in cwd, home being the account's home;
// incomplete when the configuration stopped before its end.
func Judge(rules []Rule, argv []string, l Launch, cwd, home string, incomplete bool) Verdict {
	if incomplete {
		return Verdict{Reason: ConfigIncomplete}
	}
	rule := naming(rules, argv, home)
	// A report that starts with a path no rule names is the program its
	// name is, if the path leads to the running program.
	reported := ""
	if path := argv[0]; rule == nil && filepath.IsAbs(path) && filepath.Clean(path) == path {
		for i, r := range rules {
			named := append([]string{r.Command[0].Lit}, argv[1:]...)
			if sameName(filepath.Base(path), named[0]) && naming(rules[i:i+1], named, home) != nil {
				rule, argv, reported = &rules[i], named, path
				break
			}
		}
	}
	switch {
	case rule == nil:
		return Verdict{Reason: NoRule}
	case l.Wrapped:
		return Verdict{Reason: Wrapped}
	case len(l.Args) == 0:
		return Verdict{Reason: LaunchUnreadable}
	case !l.named(rule.Command[0].Lit):
		return Verdict{Reason: ProgramDiffers}
	}
	cmd := slices.Clone(argv[:len(rule.Command)])
	if rule.Flags == nil {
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
	switch {
	case reported != "":
		if _, err := os.Stat(reported); err != nil {
			return Verdict{Reason: ProgramNotFound}
		}
		if !l.runs(reported) {
			return Verdict{Reason: ProgramDiffers}
		}
		v.ProgramPath = pinned(reported, cwd)
	case filepath.Base(cmd[0]) == cmd[0]:
		if v.ProgramPath, v.Reason = l.lookPath(cmd[0], cwd); v.Reason != "" {
			return Verdict{Reason: v.Reason}
		}
	}
	for _, name := range rule.KeptEnv() {
		for _, kv := range l.Env {
			// Windows names a variable in any case; the rule's name is kept.
			if k, val, _ := strings.Cut(kv, "="); k == name || runtime.GOOS == "windows" && strings.EqualFold(k, name) {
				v.Env = append(v.Env, name+"="+val)
				break
			}
		}
	}
	return v
}

// naming is the first rule that names the reported command argv; a rule
// with an any word names detected programs alone, as a report could put
// anything in its place.
func naming(rules []Rule, argv []string, home string) *Rule {
	for i := range rules {
		if !rules[i].anyWord() && rules[i].names(argv, home) {
			return &rules[i]
		}
	}
	return nil
}

// lookPath is the file a restart runs for the program name, as the PATH
// the process was started with finds it, from cwd: the first that is the
// running program, or that lies outside cwd, by its path and its real
// path, or why there is none. A PATH entry that is not absolute counts
// for nothing. With no PATH to read, the program is the file the process
// was started by, or its script, when that has the program's name.
func (l Launch) lookPath(name, cwd string) (string, string) {
	path, ok := l.getenv("PATH")
	if !ok {
		for _, f := range append([]string{l.Invoked}, l.Files[min(1, len(l.Files)):]...) {
			if f != "" && sameName(filepath.Base(f), name) {
				return pinned(f, cwd), ""
			}
		}
		return "", ProgramNotFound
	}
	pathext, _ := l.getenv("PATHEXT")
	found := false
	for f := range environ.Find(name, path, pathext) {
		found = true
		if real, err := filepath.EvalSymlinks(f); l.runs(f) || err == nil && !inside(f, cwd) && !inside(real, cwd) {
			return pinned(f, cwd), ""
		}
	}
	if found {
		return "", ProgramInDir
	}
	return "", ProgramNotFound
}

// inside reports whether path lies in cwd, by cwd's path or its real path.
func inside(path, cwd string) bool {
	real, _ := filepath.EvalSymlinks(cwd)
	return cwd != "" && (within(path, cwd) || real != "" && within(path, real))
}

// pinned is file, a program that runs, or when it lies in cwd the file its
// links lead to: a link there may lead elsewhere by the next start.
func pinned(file, cwd string) string {
	if real, err := filepath.EvalSymlinks(file); err == nil && inside(file, cwd) {
		return real
	}
	return file
}

// named reports whether the process goes by the name of program, a name
// or a path, whose directory may be another.
func (l Launch) named(program string) bool {
	return slices.ContainsFunc(l.Names, func(n string) bool { return sameName(n, filepath.Base(program)) })
}

// sameName reports whether a and b name one program: on Windows in any
// case, and with .exe or not.
func sameName(a, b string) bool {
	if runtime.GOOS != "windows" {
		return a == b
	}
	return strings.TrimSuffix(strings.ToLower(a), ".exe") == strings.TrimSuffix(strings.ToLower(b), ".exe")
}

// runs reports whether file is one the process runs.
func (l Launch) runs(file string) bool {
	st, err := os.Stat(file)
	return err == nil && slices.ContainsFunc(l.Files, func(f string) bool {
		ft, err := os.Stat(f)
		return f != "" && err == nil && os.SameFile(st, ft)
	})
}

// getenv is the launch environment's variable name, in any case on
// Windows.
func (l Launch) getenv(name string) (string, bool) {
	for _, kv := range l.Env {
		if k, v, _ := strings.Cut(kv, "="); k == name || runtime.GOOS == "windows" && strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// anyWord reports whether a word of the rule's command is rex.match.any.
func (r Rule) anyWord() bool {
	return slices.ContainsFunc(r.Command, func(w Word) bool { return w.Match == "any" })
}

// names reports whether the rule's command is the start of argv.
func (r Rule) names(argv []string, home string) bool {
	if len(argv) < len(r.Command) {
		return false
	}
	for i, w := range r.Command {
		if w.Lit != "" && argv[i] != w.Lit || w.Match != "" && !w.matchWord(argv[i], "", home) {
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
		if !ok || f.Refuse {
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

// Detect decides whether a detect rule names the process launched as l,
// running in the terminal's foreground in cwd, home being the account's
// home: named is false when none does. A rule names it when the launch
// line, its first word one of the names the rule's program goes by, has
// the rule's other words in order, the words between them skipped. Then
// the flags the rule lists are kept or dropped with their values, as
// Judge's are, and the command is the line with the dropped ones left
// out, or run, when the rule gives it; another flag, or a word left over,
// leaves the record untrusted.
func Detect(rules []Rule, l Launch, cwd, home string, incomplete bool) (v Verdict, named bool) {
	if incomplete || len(l.Args) == 0 {
		return Verdict{}, false
	}
	for _, r := range rules {
		if r.Detect && l.named(r.Command[0].Lit) {
			if v, named := r.detect(l, cwd, home); named {
				return v, true
			}
		}
	}
	return Verdict{}, false
}

// detect is Detect for one rule.
func (r Rule) detect(l Launch, cwd, home string) (Verdict, bool) {
	args := l.Args[1:]
	cmd, reason := []string{r.Command[0].Lit}, ""
	next, leftover := 1, false
	// dash is a word that reads as a flag; -- does not, as Rex has it.
	dash := func(a string) bool { return strings.HasPrefix(a, "-") && a != "-" && a != "--" }
	fail := func(why string) {
		if reason == "" {
			reason = why
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if next < len(r.Command) {
			w := r.Command[next]
			if w.Lit == a || w.Match != "" && !dash(a) && w.matchWord(a, cwd, home) {
				cmd = append(cmd, a)
				next++
				continue
			}
		}
		if !dash(a) {
			if !leftover && slices.Contains(r.Except, a) {
				fail(WordExcepted)
			}
			leftover = true
			fail(ExtraArgument)
			continue
		}
		// Only a long flag carries its value after =.
		name, _, inline := a, "", false
		if strings.HasPrefix(a, "--") {
			name, _, inline = strings.Cut(a, "=")
		}
		f, ok := r.Flags[name]
		if !ok || f.Refuse {
			fail(FlagNotListed)
			continue
		}
		words := []string{a}
		plain := func(i int) bool { return i < len(args) && !dash(args[i]) }
		switch f.Values {
		case "":
			if inline {
				fail(FlagValue)
			}
		case "1":
			if !inline {
				if !plain(i + 1) {
					fail(FlagValue)
					continue
				}
				i++
				words = append(words, args[i])
			}
		case "optional":
			if !inline && plain(i+1) {
				i++
				words = append(words, args[i])
			}
		case "many":
			n := 0
			for !inline && plain(i+1) {
				i++
				n++
				words = append(words, args[i])
			}
			if !inline && n == 0 {
				fail(FlagValue)
			}
		}
		if f.Keep {
			cmd = append(cmd, words...)
		}
	}
	if next < len(r.Command) {
		return Verdict{}, false
	}
	if reason == "" && len(r.Dir) > 0 && !slices.ContainsFunc(r.Dir, func(d string) bool { return within(cwd, expand(d, home)) }) {
		reason = DirNotAllowed
	}
	if reason != "" {
		return Verdict{Reason: reason, Command: cmd[:1]}, true
	}
	if len(r.Run) > 0 {
		cmd = slices.Clone(r.Run)
	}
	v := Verdict{Trusted: true, Rule: r.Name, Command: cmd}
	if filepath.Base(cmd[0]) == cmd[0] {
		if v.ProgramPath, v.Reason = l.lookPath(cmd[0], cwd); v.Reason != "" {
			return Verdict{Reason: v.Reason, Command: cmd[:1]}, true
		}
	}
	return v, true
}

func expand(dir, home string) string {
	if dir == "~" {
		return home
	}
	if len(dir) > 1 && dir[0] == '~' && os.IsPathSeparator(dir[1]) {
		return filepath.Join(home, dir[2:])
	}
	return dir
}

// within reports whether path is dir or lies in it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
