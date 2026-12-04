package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/rex"
)

func sessionCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "session",
		Short: "Make, list, inspect, rename, reorder and end sessions",
	}
	cmd.AddCommand(newCmd(g), lsCmd(g), sessionInspectCmd(g), sessionRenameCmd(g), sessionMoveCmd(g), killCmd(g))
	return cmd
}

// view is a session's view, as session.view gives it.
func (s *conn) view(session string) (rex.SessionView, json.RawMessage, error) {
	var raw json.RawMessage
	if err := s.call("session.view", map[string]any{"session_id": session}, &raw); err != nil {
		return rex.SessionView{}, nil, err
	}
	var v rex.SessionView
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, nil, fail(exitFailed, "session.view's result: %v", err)
	}
	return v, raw, nil
}

// blockCount is how many blocks a window holds, in all its layers.
func blockCount(w rex.WindowView) int {
	n := 0
	for _, l := range w.Layers {
		n += len(l.Blocks)
	}
	return n
}

func sessionInspectCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "inspect [SESSION]",
		Short: "Show a session, its windows and the clients attached to it",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.session(where{session: first(args)})
			if err != nil {
				return err
			}
			v, raw, err := s.view(t.SessionID)
			if err != nil {
				return err
			}
			var clients struct {
				Clients json.RawMessage `json:"clients"`
			}
			if err := s.call("session.list_clients", map[string]any{"session_id": t.SessionID}, &clients); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, joined(raw, field("clients", clients.Clients)))
			}
			var listed []clientInfo
			if err := json.Unmarshal(clients.Clients, &listed); err != nil {
				return fail(exitFailed, "session.list_clients's result: %v", err)
			}
			fmt.Fprintf(w, "session: %s\nlabel: %s\nactive-window: %s\nwindows: %d\nclients:\n", v.SessionID, v.Label, orDash(string(v.ActiveWindowID)), len(v.Windows))
			var rows [][]string
			for _, c := range listed {
				rows = append(rows, []string{"  " + c.principal(), age(c.ConnectedAt), c.ClientID})
			}
			if err := table(w, rows); err != nil {
				return err
			}
			rows = [][]string{{"WINDOW", "LABEL", "ACTIVE", "FOCUSED BLOCK", "BLOCKS"}}
			for _, win := range v.Windows {
				rows = append(rows, []string{string(win.WindowID), win.Label, strconv.FormatBool(win.WindowID == v.ActiveWindowID), orDash(string(win.FocusedBlockID)), strconv.Itoa(blockCount(win))})
			}
			fmt.Fprintln(w)
			return table(w, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the session's view and its clients as JSON")
	return cmd
}

func sessionRenameCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "rename [SESSION] LABEL",
		Short: "Label a session LABEL; an empty one has the server make one up",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.session(where{session: first(args[:len(args)-1])})
			if err != nil {
				return err
			}
			return s.call("session.set_label", map[string]any{"session_id": t.SessionID, "label": args[len(args)-1]}, nil)
		},
	}
}

// order is where a move puts a session or a window among its kind:
// before one, after one, or at a position from one.
type order struct {
	before, after string
	index         int
}

// flags gives a move --before, --after and --index, no two together, as
// what of a kind, named by letter, it moves near. The move marks which
// it needs one of.
func (o *order) flags(cmd *cobra.Command, f *pflag.FlagSet, letter, kind string) {
	f.StringVar(&o.before, "before", "", fmt.Sprintf("put it just before %s `%s`", kind, letter))
	f.StringVar(&o.after, "after", "", fmt.Sprintf("put it just after %s `%s`", kind, letter))
	f.IntVar(&o.index, "index", 0, "put it at position `N`, counting from one; past the end is the end")
	cmd.MarkFlagsMutuallyExclusive("before", "after", "index")
}

// check refuses an --index below one.
func (o *order) check(cmd *cobra.Command) error {
	if cmd.Flags().Changed("index") && o.index < 1 {
		return errors.New("--index must be a positive integer")
	}
	return nil
}

// anchor is what --before or --after names, empty for --index.
func (o *order) anchor() string { return o.before + o.after }

// placeBefore is the ID of what to put id just before, in ids, the
// order it goes into, given anchor, the ID --before or --after named;
// empty for the end.
func (o *order) placeBefore(ids []string, id, anchor string) string {
	switch {
	case o.before != "":
		return anchor
	case o.after != "":
		at := slices.Index(ids, anchor)
		for _, next := range ids[at+1:] {
			if next != id {
				return next
			}
		}
		return ""
	}
	rest := slices.DeleteFunc(slices.Clone(ids), func(x string) bool { return x == id })
	// No --index, as with --to alone, is the end.
	if o.index > 0 && o.index <= len(rest) {
		return rest[o.index-1]
	}
	return ""
}

func sessionMoveCmd(g *globals) *cobra.Command {
	var o order
	cmd := &cobra.Command{
		Use:   "move [SESSION] (--before S | --after S | --index N)",
		Short: "Move a session to another place in the order sessions are listed in",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.check(cmd); err != nil {
				return err
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			queries := []string{first(args)}
			if o.anchor() != "" {
				queries = append(queries, o.anchor())
			}
			ts, err := s.resolve([]string{"session"}, nil, queries...)
			if err != nil {
				return err
			}
			var list struct {
				Sessions []struct {
					SessionID string `json:"session_id"`
				} `json:"sessions"`
			}
			if err := s.call("session.list", map[string]any{}, &list); err != nil {
				return err
			}
			var ids []string
			for _, l := range list.Sessions {
				ids = append(ids, l.SessionID)
			}
			anchor := ""
			if len(ts) == 2 {
				anchor = ts[1].SessionID
			}
			in := map[string]any{"session_id": ts[0].SessionID}
			if before := o.placeBefore(ids, ts[0].SessionID, anchor); before != "" {
				in["before_session_id"] = before
			}
			if err := s.attach(ts[0].SessionID); err != nil {
				return err
			}
			return s.call("session.move", in, nil)
		},
	}
	o.flags(cmd, cmd.Flags(), "S", "session")
	cmd.MarkFlagsOneRequired("before", "after", "index")
	return cmd
}

// first is args' first, or empty when there is none.
func first(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}
