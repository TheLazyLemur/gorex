package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"gorex/internal/rexlua"

	"github.com/spf13/cobra"
)

// checkReport is what rex config check finds in a configuration file.
type checkReport struct {
	Path               string               `json:"path"`
	Exists             bool                 `json:"exists"`
	Bindings           int                  `json:"bindings"`
	Removals           int                  `json:"removals"`
	Modes              int                  `json:"modes"`
	Actions            []rexlua.Action      `json:"actions"`
	Settings           []rexlua.Setting     `json:"settings"`
	RemovedSettings    []rexlua.Change      `json:"removed_settings"`
	SettingsIncomplete bool                 `json:"settings_incomplete"`
	ResumeRules        []rexlua.ResumeRule  `json:"resume_rules"`
	ResumeRulesOmitted []rexlua.OmittedRule `json:"resume_rules_omitted"`
	Diagnostics        []diagnostic         `json:"diagnostics"`
}

// configCheckCmd loads a configuration file in the CLI itself, as Rex's
// does, so that it needs no server.
func configCheckCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "check [PATH]",
		Short: "Load the configuration file, the account's or PATH, without applying it, and report what it holds and what is wrong in it",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := rexlua.ConfigPath()
			if len(args) == 1 {
				path = args[0]
			}
			c := rexlua.LoadConfig(path)
			defer c.Close()
			r := checkReport{
				Path: c.Path, Exists: c.Exists, SettingsIncomplete: c.Failed, ResumeRules: c.ResumeRules,
				Bindings: len(c.Bindings), Removals: len(c.Removals), Modes: c.ModeCount,
				Actions: []rexlua.Action{}, Settings: append([]rexlua.Setting{}, c.Settings...),
				RemovedSettings:    append([]rexlua.Change{}, c.RemovedSettings...),
				ResumeRulesOmitted: c.ResumeOmitted, Diagnostics: []diagnostic{},
			}
			r.Actions = append(r.Actions, c.Actions...)
			for _, d := range c.Diagnostics {
				r.Diagnostics = append(r.Diagnostics, diagnostic(d))
			}
			w := cmd.OutOrStdout()
			if asJSON {
				if err := printJSON(w, r); err != nil {
					return err
				}
			} else if err := printReport(w, r); err != nil {
				return err
			}
			return failOnError(r.Diagnostics)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return cmd
}

// printReport writes a check's report for people to read.
func printReport(w io.Writer, r checkReport) error {
	// Rules are shown with the rules, the other settings here.
	var others []rexlua.Setting
	for _, st := range r.Settings {
		if !strings.HasPrefix(st.Key, "resume.trust.") {
			others = append(others, st)
		}
	}
	fmt.Fprintf(w, "path: %s\nexists: %s\nbindings: %d\nremovals: %d\nmodes: %d\nactions: %d\nsettings: %d\n",
		r.Path, yesNo(r.Exists), r.Bindings, r.Removals, r.Modes, len(r.Actions), len(others))
	for _, st := range others {
		fmt.Fprintf(w, "  %s = %v (%s)\n", st.Key, st.Value, st.Source)
	}
	if r.SettingsIncomplete {
		fmt.Fprintln(w, "  The file stopped with an error, so the settings above are only those it made before it did.")
	}
	fmt.Fprintf(w, "resume rules: %d\n", len(r.ResumeRules))
	if r.SettingsIncomplete {
		fmt.Fprintln(w, "  The file stopped with an error, so none of these rules trusts anything until it loads to its end.")
	}
	for _, rule := range r.ResumeRules {
		var body struct {
			Command []json.RawMessage          `json:"command"`
			Except  []string                   `json:"except"`
			Flags   map[string]json.RawMessage `json:"flags"`
			Dir     json.RawMessage            `json:"dir"`
			Detect  bool                       `json:"detect"`
		}
		if err := json.Unmarshal(rule.Rule, &body); err != nil {
			return err
		}
		from := "built in"
		if !rule.BuiltIn {
			from = rule.Source
		}
		// A member set whole is told on its own line, as "(file:line)".
		at := map[string]string{}
		for _, ch := range rule.Changes {
			if what := strings.TrimPrefix(ch.Key, "resume.trust."+rule.Name+"."); !strings.Contains(what, ".") {
				at[what] = " (" + ch.Source + ")"
			}
		}
		// told is where member was set, once its line is shown.
		told := func(member string) string {
			s := at[member]
			delete(at, member)
			return s
		}
		fmt.Fprintf(w, "  %s (%s)\n    command: %s%s\n", rule.Name, from, commandWords(body.Command), told("command"))
		if len(body.Except) > 0 {
			fmt.Fprintf(w, "    except: %s%s\n", strings.Join(body.Except, ", "), told("except"))
		}
		if len(body.Flags) > 0 {
			kept := 0
			for _, f := range body.Flags {
				if flagKept(f) {
					kept++
				}
			}
			var parts []string
			if kept > 0 {
				parts = append(parts, fmt.Sprintf("%d kept", kept))
			}
			if dropped := len(body.Flags) - kept; dropped > 0 {
				parts = append(parts, fmt.Sprintf("%d dropped", dropped))
			}
			fmt.Fprintf(w, "    flags: %s%s\n", strings.Join(parts, ", "), told("flags"))
		}
		if len(body.Dir) > 0 {
			var dirs []string
			var one string
			if json.Unmarshal(body.Dir, &one) == nil {
				dirs = []string{one}
			} else {
				json.Unmarshal(body.Dir, &dirs)
			}
			for i, d := range dirs {
				dirs[i] = ruleWord(d)
			}
			fmt.Fprintf(w, "    dir: %s%s\n", strings.Join(dirs, ", "), told("dir"))
		}
		if body.Detect {
			fmt.Fprintf(w, "    detect: resumes without a report%s\n", told("detect"))
		}
		if len(rule.KeptEnv) > 0 {
			fmt.Fprintf(w, "    env: keeps %s%s\n", strings.Join(rule.KeptEnv, ", "), told("env"))
		}
		// shortcut: a change to part of a member is told in Rex's words for a flag alone; others are named by their key.
		for _, ch := range rule.Changes {
			what := strings.TrimPrefix(ch.Key, "resume.trust."+rule.Name+".")
			if !strings.Contains(what, ".") && at[what] == "" {
				continue
			}
			if flag, ok := strings.CutPrefix(what, "flags."); ok {
				what = flag + " " + map[bool]string{true: "kept", false: "dropped"}[flagKept(body.Flags[flag])]
			}
			fmt.Fprintf(w, "      %s (%s)\n", what, ch.Source)
		}
	}
	if len(r.ResumeRulesOmitted) > 0 {
		fmt.Fprintln(w, "  not in force:")
		for _, o := range r.ResumeRulesOmitted {
			if o.Reason == "removed" {
				fmt.Fprintf(w, "    %s removed at %s\n", o.Name, o.Source)
			} else {
				fmt.Fprintf(w, "    %s left out for a mistake, see the warning for %s\n", o.Name, o.Source)
			}
		}
	}
	printDiagnostics(w, r.Diagnostics)
	return nil
}

// commandWords is a rule's command as words, a matcher as <its name>.
func commandWords(command []json.RawMessage) string {
	var words []string
	for _, raw := range command {
		var word string
		var matcher struct {
			Match string `json:"match"`
		}
		if json.Unmarshal(raw, &word) != nil {
			json.Unmarshal(raw, &matcher)
			word = "<" + matcher.Match + ">"
			if matcher.Match == "any" {
				word = "<any argument>"
			}
			words = append(words, word)
			continue
		}
		words = append(words, ruleWord(word))
	}
	return strings.Join(words, " ")
}

// ruleWord is a word or directory of a rule as Rex shows it: as it is
// when it holds only letters, digits and _-.~^:=+@%/, else quoted.
func ruleWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.~^:=+@%/") == "" {
		return s
	}
	return strconv.Quote(s)
}

// flagKept reports whether a rule keeps a flag: "keep", or an object
// whose first value is kept.
func flagKept(raw json.RawMessage) bool {
	var how string
	if json.Unmarshal(raw, &how) != nil {
		var values map[string]any
		json.Unmarshal(raw, &values)
		how, _ = values["1"].(string)
	}
	return how == "keep"
}

func yesNo(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }
