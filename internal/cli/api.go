package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/spf13/cobra"
)

// help is the server's API help document: each method, and each
// creator's block methods.
type help struct {
	Methods    []methodHelp `json:"methods"`
	BlockTypes []struct {
		Creator string       `json:"creator"`
		Methods []methodHelp `json:"methods"`
	} `json:"block_types"`
}

// methodHelp is a method's entry in the help document, as Rex's CLI
// reads it: its schemas as jsonschema's, which keep no order of their
// properties.
type methodHelp struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Invoke      struct {
		Method string `json:"method"`
	} `json:"invoke"`
	// Local is set for a method only a client on the server's own
	// machine may call.
	Local           bool               `json:"local,omitempty"`
	InputSchema     *jsonschema.Schema `json:"input_schema,omitempty"`
	ArgsSchema      *jsonschema.Schema `json:"args_schema,omitempty"`
	OutputSchema    *jsonschema.Schema `json:"output_schema,omitempty"`
	RequestExample  string             `json:"request_example,omitempty"`
	ResponseExample string             `json:"response_example,omitempty"`
	ValidationNotes []string           `json:"validation_notes,omitempty"`
}

func apiCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "api",
		Short: "List, describe and call the methods of the server's API",
	}
	cmd.AddCommand(apiCallCmd(g), apiListCmd(g), apiDescribeCmd(g))
	return cmd
}

// help fetches the server's help document, returning it whole too.
func (s *conn) help() (help, json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout)
	defer cancel()
	raw, err := s.Help(ctx)
	if err != nil {
		return help{}, nil, fail(exitFailed, "the server's API help: %v", err)
	}
	var h help
	if err := json.Unmarshal(raw, &h); err != nil {
		return help{}, nil, fail(exitFailed, "the server's API help: %v", err)
	}
	return h, raw, nil
}

// printResult writes a JSON result as the server sent it: indented on a
// terminal, on one line otherwise.
func printResult(w io.Writer, raw json.RawMessage) error {
	var b bytes.Buffer
	var err error
	if isTerminal(os.Stdout) {
		err = json.Indent(&b, raw, "", "  ")
	} else {
		err = json.Compact(&b, raw)
	}
	if err != nil {
		return fail(exitFailed, "the server's result: %v", err)
	}
	b.WriteByte('\n')
	_, err = b.WriteTo(w)
	return err
}

func apiListCmd(g *globals) *cobra.Command {
	var asJSON, quiet bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List the server's methods, then its blocks' methods",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			h, raw, err := s.help()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printResult(w, raw)
			}
			methods := [][]string{{"METHOD", "DESCRIPTION"}}
			for _, m := range h.Methods {
				methods = append(methods, []string{m.Name, m.Description})
			}
			blocks := [][]string{{"CREATOR", "METHOD", "DESCRIPTION"}}
			for _, t := range h.BlockTypes {
				for _, m := range t.Methods {
					blocks = append(blocks, []string{t.Creator, m.Invoke.Method, m.Description})
				}
			}
			if quiet {
				for _, rows := range [][][]string{methods, blocks} {
					for _, r := range rows[1:] {
						fmt.Fprintln(w, r[len(r)-2])
					}
				}
				return nil
			}
			if err := table(w, methods); err != nil {
				return err
			}
			if len(blocks) == 1 {
				return nil
			}
			fmt.Fprint(w, "\nBlock methods:\n")
			return table(w, blocks)
		},
	}
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "print only the methods' names, a line each")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the server's whole help.all as JSON")
	cmd.MarkFlagsMutuallyExclusive("json", "quiet")
	return cmd
}

func apiDescribeCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "describe METHOD",
		Short: "Show what a method takes, gives and checks, as the server describes it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			h, _, err := s.help()
			if err != nil {
				return err
			}
			methods := h.Methods
			for _, t := range h.BlockTypes {
				methods = append(methods, t.Methods...)
			}
			for _, m := range methods {
				if m.Invoke.Method != args[0] {
					continue
				}
				if asJSON {
					b, err := json.Marshal(m)
					if err != nil {
						return fail(exitFailed, "%s's help: %v", args[0], err)
					}
					return printResult(cmd.OutOrStdout(), b)
				}
				return m.describe(cmd.OutOrStdout())
			}
			return fail(exitTarget, "API method %q not found. Run rex api list", args[0])
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the method's entry in help.all as JSON")
	return cmd
}

// describe writes the method's description, then each part of its entry
// it has, a blank line between.
func (m methodHelp) describe(w io.Writer) error {
	parts := []string{m.Description, "Method: " + m.Invoke.Method}
	if m.Local {
		parts[1] += "\nLocal: true"
	}
	for _, sc := range []struct {
		title  string
		schema *jsonschema.Schema
	}{{"Input schema", m.InputSchema}, {"Input schema", m.ArgsSchema}, {"Output schema", m.OutputSchema}} {
		if sc.schema != nil {
			b, err := json.MarshalIndent(sc.schema, "", "  ")
			if err != nil {
				return fail(exitFailed, "%s's %s: %v", m.Invoke.Method, strings.ToLower(sc.title), err)
			}
			parts = append(parts, sc.title+":\n"+string(b))
		}
	}
	for _, ex := range [][2]string{{"Request example", m.RequestExample}, {"Response example", m.ResponseExample}} {
		if ex[1] != "" {
			parts = append(parts, ex[0]+":\n"+ex[1])
		}
	}
	if len(m.ValidationNotes) > 0 {
		parts = append(parts, "Validation notes:\n- "+strings.Join(m.ValidationNotes, "\n- "))
	}
	_, err := fmt.Fprintln(w, strings.Join(parts, "\n\n"))
	return err
}

func apiCallCmd(g *globals) *cobra.Command {
	var session string
	cmd := &cobra.Command{
		Use:   "call METHOD [ARGS]",
		Short: "Call a method of the server's API, its result printed as JSON, indented on a terminal",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var in map[string]json.RawMessage
			var sessionID string
			if len(args) == 2 {
				a, err := callArgs(args[1], cmd.InOrStdin())
				if err != nil {
					return err
				}
				if err := json.Unmarshal(a, &in); err != nil {
					return err
				}
				if raw, ok := in["session_id"]; ok {
					if err := json.Unmarshal(raw, &sessionID); err != nil {
						return fmt.Errorf("session_id must be a string: %v", err)
					}
					if !strings.HasPrefix(sessionID, "session:") {
						return fmt.Errorf("invalid session_id: session ID must start with \"session:\": %q", sessionID)
					}
				}
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			if cmd.Flags().Changed("session") {
				t, err := s.session(where{session: session})
				if err != nil {
					return err
				}
				switch {
				case in == nil:
					in = map[string]json.RawMessage{}
					fallthrough
				case sessionID == "":
					in["session_id"], _ = json.Marshal(t.SessionID)
				}
			} else if sessionID != "" {
				if err := s.attach(sessionID); err != nil {
					return err
				}
			}
			var raw json.RawMessage
			var payload any
			if in != nil {
				payload = in
			}
			if err := s.call(args[0], payload, &raw); err != nil {
				return err
			}
			return printResult(cmd.OutOrStdout(), raw)
		},
	}
	cmd.Flags().StringVarP(&session, "session", "s", "", "attach to `SESSION` first, and give its ID as session_id when ARGS leaves it out")
	return cmd
}
