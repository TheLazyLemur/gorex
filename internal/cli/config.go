package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"gorex/internal/rexlua"

	"github.com/spf13/cobra"
)

// checkReport is what rex config check finds in a configuration file.
type checkReport struct {
	Path               string              `json:"path"`
	Exists             bool                `json:"exists"`
	Bindings           int                 `json:"bindings"`
	Removals           int                 `json:"removals"`
	Modes              int                 `json:"modes"`
	Actions            []rexlua.Action     `json:"actions"`
	Settings           []json.RawMessage   `json:"settings"`
	RemovedSettings    []json.RawMessage   `json:"removed_settings"`
	SettingsIncomplete bool                `json:"settings_incomplete"`
	ResumeRules        []rexlua.ResumeRule `json:"resume_rules"`
	ResumeRulesOmitted []json.RawMessage   `json:"resume_rules_omitted"`
	Diagnostics        []diagnostic        `json:"diagnostics"`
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
				Path: c.Path, Exists: c.Exists, SettingsIncomplete: c.Failed, ResumeRules: rexlua.BuiltInResumeRules(),
				Bindings: len(c.Bindings), Removals: len(c.Removals), Modes: c.ModeCount,
				Actions: []rexlua.Action{}, Settings: []json.RawMessage{}, RemovedSettings: []json.RawMessage{},
				ResumeRulesOmitted: []json.RawMessage{}, Diagnostics: []diagnostic{},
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
	fmt.Fprintf(w, "path: %s\nexists: %s\nbindings: %d\nremovals: %d\nmodes: %d\nactions: %d\nsettings: %d\n",
		r.Path, yesNo(r.Exists), r.Bindings, r.Removals, r.Modes, len(r.Actions), len(r.Settings))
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
		}
		if err := json.Unmarshal(rule.Rule, &body); err != nil {
			return err
		}
		// shortcut: only built-in rules are shown, as the configuration cannot change them until phase 5 brings rex.set; show a configured rule's source and lines then.
		fmt.Fprintf(w, "  %s (built in)\n    command: %s\n", rule.Name, commandWords(body.Command))
		if len(body.Except) > 0 {
			fmt.Fprintf(w, "    except: %s\n", strings.Join(body.Except, ", "))
		}
		if len(body.Flags) > 0 {
			kept := 0
			for _, f := range body.Flags {
				if flagKept(f) {
					kept++
				}
			}
			fmt.Fprintf(w, "    flags: %d kept, %d dropped\n", kept, len(body.Flags)-kept)
		}
		if len(rule.KeptEnv) > 0 {
			fmt.Fprintf(w, "    env: keeps %s\n", strings.Join(rule.KeptEnv, ", "))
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
		}
		words = append(words, word)
	}
	return strings.Join(words, " ")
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
