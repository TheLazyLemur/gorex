package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

func clientCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "List and inspect the programs connected to the server",
	}
	cmd.AddCommand(clientLsCmd(g), clientInspectCmd(g))
	return cmd
}

// clientInfo is a client as client.list and client.inspect describe it.
type clientInfo struct {
	ClientID string `json:"client_id"`
	Info     struct {
		Kind     string `json:"kind"`
		Platform string `json:"platform"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		Label    string `json:"label"`
	} `json:"info"`
	Principal struct {
		Display   string `json:"display"`
		Transport string `json:"transport"`
		PID       *int   `json:"pid"`
	} `json:"principal"`
	ConnectedAt     string   `json:"connected_at"`
	ConnectionState string   `json:"connection_state"`
	SessionIDs      []string `json:"session_ids"`
}

// principal is who the client is and how it reached the server.
func (c clientInfo) principal() string {
	return c.Principal.Display + " over " + c.Principal.Transport
}

// program is the client's name and version.
func (c clientInfo) program() string {
	return strings.TrimSpace(c.Info.Name + " " + c.Info.Version)
}

// mine tells whether the client is this command's own connection.
func (c clientInfo) mine() bool {
	return c.Principal.PID != nil && *c.Principal.PID == os.Getpid()
}

func clientLsCmd(g *globals) *cobra.Command {
	var session string
	var all, asJSON, quiet, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "Show the clients connected to the server, but command lines such as this one",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			in := map[string]any{}
			if session != "" {
				// Without attaching: this command is no client of the session.
				t, err := s.resolve([]string{"session"}, nil, session)
				if err != nil {
					return err
				}
				in["session_id"] = t[0].SessionID
			}
			var raw json.RawMessage
			if err := s.call("client.list", in, &raw); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, raw)
			}
			var out struct {
				Clients []clientInfo `json:"clients"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				return fail(exitFailed, "client.list's result: %v", err)
			}
			rows := [][]string{}
			if !quiet {
				rows = append(rows, []string{"LABEL", "CLIENT", "KIND", "PRINCIPAL", "AGE", "ID"})
			}
			for _, c := range out.Clients {
				switch {
				case c.Info.Kind == "cli" && !all:
				case quiet:
					rows = append(rows, []string{c.ClientID})
				default:
					id, who := c.ClientID, c.principal()
					if short {
						id = shortID(id)
					}
					if c.mine() {
						who += " (you)"
					}
					rows = append(rows, []string{c.Info.Label, c.program(), c.Info.Kind, who, age(c.ConnectedAt), id})
				}
			}
			return table(w, rows)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&session, "session", "s", "", "show only the clients attached to `SESSION`")
	f.BoolVar(&all, "all", false, "show command line clients too")
	f.BoolVar(&asJSON, "json", false, "print the server's whole answer as JSON, command line clients and all")
	f.BoolVarP(&quiet, "quiet", "q", false, "print only the clients' full IDs, a line each")
	f.BoolVar(&short, "short", true, "show the end of each ID; --short=false shows the whole ID")
	return cmd
}

// action is an action a client offers, as client.inspect describes it.
type action struct {
	Name  string          `json:"name"`
	Title string          `json:"title"`
	Args  json.RawMessage `json:"args"`
}

// argNames are the names of an action's arguments, the required ones
// first, the others marked with ?, or object when its arguments name
// none.
func (a action) argNames() string {
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	switch {
	case a.Args == nil:
		return ""
	case json.Unmarshal(a.Args, &schema) != nil || len(schema.Properties) == 0:
		// A schema that is not an object, as true, names none either.
		return "object"
	}
	required := slices.Sorted(slices.Values(schema.Required))
	names := slices.Clone(required)
	for _, p := range slices.Sorted(maps.Keys(schema.Properties)) {
		if !slices.Contains(required, p) {
			names = append(names, p+"?")
		}
	}
	return strings.Join(names, ", ")
}

func clientInspectCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "inspect [CLIENT]",
		Short: "Show a client and the actions it offers; the one app connected when CLIENT, -C and REX_CLIENT are left out",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			query := first(args)
			if query == "" {
				query = g.client
			}
			if query == "" {
				query = os.Getenv("REX_CLIENT")
			}
			t, err := s.resolve([]string{"client"}, nil, query)
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if err := s.call("client.inspect", map[string]any{"client_id": t[0].ClientID}, &raw); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, raw)
			}
			var out struct {
				Client  clientInfo `json:"client"`
				Actions []action   `json:"actions"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				return fail(exitFailed, "client.inspect's result: %v", err)
			}
			c := out.Client
			sessions := []string{}
			for _, id := range c.SessionIDs {
				sessions = append(sessions, "…"+shortID(id))
			}
			rows := [][]string{
				{"label:", orDash(c.Info.Label)}, {"client:", orDash(c.program())}, {"kind:", orDash(c.Info.Kind)},
				{"platform:", orDash(c.Info.Platform)}, {"principal:", c.principal()}, {"connected:", age(c.ConnectedAt)},
				{"state:", c.ConnectionState}, {"sessions:", orDash(strings.Join(sessions, ", "))}, {"id:", c.ClientID},
			}
			if err := table(w, rows); err != nil {
				return err
			}
			if len(out.Actions) == 0 {
				return nil
			}
			rows = [][]string{{"NAME", "TITLE", "ARGS"}}
			for _, a := range out.Actions {
				rows = append(rows, []string{a.Name, a.Title, a.argNames()})
			}
			fmt.Fprintln(w)
			return table(w, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the client and its actions as JSON")
	return cmd
}
