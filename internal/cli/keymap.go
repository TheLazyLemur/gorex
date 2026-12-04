package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

func actionsCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "actions",
		Short: "List the actions keys can be bound to: the server's, or with -C or REX_CLIENT a client's",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var out struct {
				Actions []json.RawMessage `json:"actions"`
			}
			query := g.client
			if query == "" {
				query = os.Getenv("REX_CLIENT")
			}
			if query != "" {
				t, err := s.resolve([]string{"client"}, nil, query)
				if err != nil {
					return err
				}
				err = s.call("client.inspect", map[string]any{"client_id": t[0].ClientID}, &out)
			} else {
				// A keymap asked for with no bindings and no actions of
				// the command's own lists the server's actions alone.
				err = s.call("client.keymap", map[string]any{}, &out)
			}
			if err != nil {
				return err
			}
			if out.Actions == nil {
				out.Actions = []json.RawMessage{}
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, out)
			}
			rows := [][]string{{"NAME", "TITLE", "ARGS"}}
			for _, raw := range out.Actions {
				var a action
				if err := json.Unmarshal(raw, &a); err != nil {
					return fail(exitFailed, "an action %s: %v", raw, err)
				}
				rows = append(rows, []string{a.Name, a.Title, a.argNames()})
			}
			return table(w, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the actions as JSON")
	return cmd
}

func configCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Look after the configuration file",
	}
	var asJSON bool
	reload := &cobra.Command{
		Use:   "reload",
		Short: "Have the server load its configuration file again",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var out struct {
				Generation  uint64       `json:"generation"`
				Diagnostics []diagnostic `json:"diagnostics"`
			}
			if err := s.call("server.config_reload", map[string]any{}, &out); err != nil {
				return err
			}
			if out.Diagnostics == nil {
				out.Diagnostics = []diagnostic{}
			}
			w := cmd.OutOrStdout()
			if asJSON {
				if err := printJSON(w, out); err != nil {
					return err
				}
			} else {
				fmt.Fprintf(w, "generation: %d\n", out.Generation)
				printDiagnostics(w, out.Diagnostics)
			}
			return failOnError(out.Diagnostics)
		},
	}
	reload.Flags().BoolVar(&asJSON, "json", false, "print the server's answer as JSON")
	cmd.AddCommand(reload)
	return cmd
}

// diagnostic is something wrong a configuration or keymap has.
type diagnostic struct {
	Severity string `json:"severity"`
	Source   string `json:"source,omitempty"`
	Message  string `json:"message"`
	Action   string `json:"action,omitempty"`
	Key      string `json:"key,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// printDiagnostics writes each diagnostic on a line.
func printDiagnostics(w io.Writer, ds []diagnostic) {
	// shortcut: neither Rex's server nor GoRex's reports a diagnostic without a configuration file, so how Rex's CLI shows one is unchecked; check it once phase 3 loads init.lua.
	for _, d := range ds {
		where := ""
		if d.Source != "" {
			where = d.Source + ": "
		}
		fmt.Fprintf(w, "%s: %s%s\n", d.Severity, where, d.Message)
	}
}

// failOnError ends the command with status 1 when a diagnostic is an
// error.
func failOnError(ds []diagnostic) error {
	for _, d := range ds {
		if d.Severity == "error" {
			return fail(exitFailed, "the configuration has errors")
		}
	}
	return nil
}

func keymapCmd(g *globals) *cobra.Command {
	var asJSON bool
	var request string
	cmd := &cobra.Command{
		Use:   "keymap",
		Short: "Show what each key does, as the server resolves the configuration file and a client's request",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The request's own fields alone, as client.keymap takes them.
			var in struct {
				Actions       json.RawMessage `json:"actions,omitempty"`
				ServerActions json.RawMessage `json:"server_actions,omitempty"`
				Defaults      json.RawMessage `json:"defaults,omitempty"`
				Overrides     json.RawMessage `json:"overrides,omitempty"`
			}
			if request != "" {
				var b []byte
				var err error
				if request == "-" {
					b, err = io.ReadAll(cmd.InOrStdin())
				} else {
					b, err = os.ReadFile(request)
				}
				if err != nil {
					return fail(exitFailed, "reading the request: %v", err)
				}
				if !json.Valid(b) {
					return fail(exitFailed, "decoding the request: %s is not valid JSON", request)
				}
				if err := json.Unmarshal(b, &in); err != nil {
					return fail(exitFailed, "decoding the request: %v", err)
				}
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var raw json.RawMessage
			if err := s.call("client.keymap", in, &raw); err != nil {
				return err
			}
			var out struct {
				Bindings []struct {
					Keys   []string        `json:"keys"`
					Action string          `json:"action"`
					Args   json.RawMessage `json:"args"`
					Source string          `json:"source"`
					Mode   string          `json:"mode"`
				} `json:"bindings"`
				Diagnostics []diagnostic `json:"diagnostics"`
				Modes       []struct {
					Name      string     `json:"name"`
					Exclusive bool       `json:"exclusive"`
					Blocked   [][]string `json:"blocked"`
				} `json:"modes"`
				Config struct {
					Path       string `json:"path"`
					Exists     bool   `json:"exists"`
					Generation uint64 `json:"generation"`
					InstanceID string `json:"instance_id"`
					Hash       string `json:"hash"`
				} `json:"config"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				return fail(exitFailed, "client.keymap's result: %v", err)
			}
			w := cmd.OutOrStdout()
			if asJSON {
				if err := printJSON(w, raw); err != nil {
					return err
				}
				return failOnError(out.Diagnostics)
			}
			rows := [][]string{{"KEY", "ACTION", "ARGS", "SOURCE"}}
			for _, b := range out.Bindings {
				key := strings.Join(b.Keys, " ")
				if b.Mode != "" {
					key = b.Mode + "/" + key
				}
				args := "-"
				if len(b.Args) > 0 && string(b.Args) != "null" {
					var c bytes.Buffer
					json.Compact(&c, b.Args)
					args = c.String()
				}
				rows = append(rows, []string{key, b.Action, args, b.Source})
			}
			if err := table(w, rows); err != nil {
				return err
			}
			if len(out.Modes) > 0 {
				rows = [][]string{{"MODE", "EXCLUSIVE", "BLOCKED"}}
				for _, m := range out.Modes {
					// shortcut: a mode's blocked keys are shown as Rex's keys are, unchecked against Rex's CLI, as none can be set without a configuration file; check them once phase 3 loads init.lua.
					var blocked []string
					for _, keys := range m.Blocked {
						blocked = append(blocked, strings.Join(keys, " "))
					}
					rows = append(rows, []string{m.Name, map[bool]string{true: "yes", false: "no"}[m.Exclusive], orDash(strings.Join(blocked, ", "))})
				}
				fmt.Fprintln(w)
				if err := table(w, rows); err != nil {
					return err
				}
			}
			c := out.Config
			fmt.Fprintf(w, "\nconfig: %s (exists: %s, generation: %d)\ninstance: %s\nhash: %s\n", c.Path, map[bool]string{true: "yes", false: "no"}[c.Exists], c.Generation, c.InstanceID, orDash(c.Hash))
			printDiagnostics(w, out.Diagnostics)
			return failOnError(out.Diagnostics)
		},
	}
	cmd.Flags().StringVar(&request, "request", "", "send the client.keymap request in `FILE` (\"-\" reads stdin)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the server's answer as JSON")
	return cmd
}
