package cli

import (
	"encoding/json"
	"os"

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
