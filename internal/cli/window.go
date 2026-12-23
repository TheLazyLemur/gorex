package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/rex"
)

func windowCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "window",
		Short: "Make, list, inspect, focus, reorder, rename and close windows",
	}
	cmd.AddCommand(windowNewCmd(g), windowLsCmd(g), windowInspectCmd(g), windowFocusCmd(g), windowMoveCmd(g), windowRenameCmd(g), windowCloseCmd(g))
	return cmd
}

// sessionFlag gives a command -s alone.
func (w *where) sessionFlag(f *pflag.FlagSet) {
	f.StringVarP(&w.session, "session", "s", "", "look in `SESSION`")
}

func windowNewCmd(g *globals) *cobra.Command {
	var w where
	var o terminal
	var focus, asJSON bool
	cmd := &cobra.Command{
		Use:   "new [-s SESSION] [LABEL] [-- COMMAND...]",
		Short: "Make a window holding one terminal, and print its ID",
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := o.args(cmd, args, 1, false)
			if err != nil {
				return err
			}
			layout, err := o.layout("")
			if err != nil {
				return err
			}
			in := map[string]any{"layout": layout, "focus": focus}
			if label := first(before); label != "" {
				in["window_label"] = label
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.session(w)
			if err != nil {
				return err
			}
			in["session_id"] = t.SessionID
			var out json.RawMessage
			if err := o.on.make(s, "session.new_window", in, layout, &out); err != nil {
				return err
			}
			if asJSON {
				return printJSON(cmd.OutOrStdout(), out)
			}
			var made struct {
				WindowID string `json:"window_id"`
			}
			if err := json.Unmarshal(out, &made); err != nil {
				return fail(exitFailed, "session.new_window's result: %v", err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), made.WindowID)
			return err
		},
	}
	w.sessionFlag(cmd.Flags())
	o.flags(cmd.Flags())
	cmd.Flags().BoolVar(&focus, "focus", true, "make the new window the active one; a session without one gets it anyway")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the new window as JSON")
	return cmd
}

func windowLsCmd(g *globals) *cobra.Command {
	var w where
	var all, asJSON, quiet, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "Show a session's windows, or every session's",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all && asJSON {
				return errJSONOneSession(cmd)
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			sessions, every, err := s.listed(w.session, all)
			if err != nil {
				return err
			}
			if every && asJSON {
				return errJSONOneSession(cmd)
			}
			rows := [][]string{}
			if !quiet {
				rows = append(rows, withSession(len(sessions) > 1, "SESSION", []string{"#", "LABEL", "ID", "BLOCKS", "ACTIVE"}))
			}
			for _, t := range sessions {
				if err := s.attach(t.SessionID); err != nil {
					return err
				}
				v, raw, err := s.view(t.SessionID)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSON(cmd.OutOrStdout(), raw)
				}
				for i, win := range v.Windows {
					id := string(win.WindowID)
					if quiet {
						rows = append(rows, []string{id})
						continue
					}
					if short {
						id = shortID(id)
					}
					active := ""
					if win.WindowID == v.ActiveWindowID {
						active = "*"
					}
					rows = append(rows, withSession(len(sessions) > 1, t.Label, []string{strconv.Itoa(i + 1), win.Label, id, strconv.Itoa(blockCount(win)), active}))
				}
			}
			return table(cmd.OutOrStdout(), rows)
		},
	}
	f := cmd.Flags()
	w.sessionFlag(f)
	f.BoolVarP(&all, "all", "A", false, "show every session's windows")
	f.BoolVar(&asJSON, "json", false, "print the session's view as JSON")
	f.BoolVarP(&quiet, "quiet", "q", false, "print only the windows' full IDs, a line each")
	f.BoolVar(&short, "short", true, "show the end of each ID; --short=false shows the whole ID")
	return cmd
}

// errJSONOneSession is the error of a listing asked for JSON of more
// than one session.
func errJSONOneSession(cmd *cobra.Command) error {
	return fmt.Errorf("%s --json requires one session. Pass -s SESSION", cmd.CommandPath())
}

// withSession is row with a first column of the session's, when a
// listing shows more than one session.
func withSession(many bool, session string, row []string) []string {
	if !many {
		return row
	}
	return append([]string{session}, row...)
}

func windowInspectCmd(g *globals) *cobra.Command {
	var w where
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "inspect [WINDOW]",
		Short: "Show a window and its blocks; REX_BLOCK's window, else the default session's active one, when WINDOW is left out",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.targets("window", w, first(args))
			if err != nil {
				return err
			}
			v, raw, err := s.view(t[0].SessionID)
			if err != nil {
				return err
			}
			at := slices.IndexFunc(v.Windows, func(win rex.WindowView) bool { return string(win.WindowID) == t[0].WindowID })
			if at < 0 {
				return fail(exitFailed, "window %s is not in session %s's view", t[0].WindowID, v.SessionID)
			}
			win, out := v.Windows[at], cmd.OutOrStdout()
			if asJSON {
				var views struct {
					Windows []json.RawMessage `json:"windows"`
				}
				if err := json.Unmarshal(raw, &views); err != nil || len(views.Windows) != len(v.Windows) {
					return fail(exitFailed, "session.view's result: %v", err)
				}
				return printJSON(out, joined(field("session_id", v.SessionID), views.Windows[at]))
			}
			zoomed := win.ZoomedBlockID
			if zoomed == "" {
				zoomed = win.TiledZoomedBlockID
			}
			fmt.Fprintf(out, "window: %s\nsession: %s\nlabel: %s\nactive: %t\nfocused-block: %s\nzoomed-block: %s\nblocks: %d\n\n",
				win.WindowID, v.SessionID, win.Label, win.WindowID == v.ActiveWindowID, orDash(string(win.FocusedBlockID)), orDash(string(zoomed)), blockCount(win))
			rows := [][]string{{"BLOCK", "LABEL", "FLAVOR", "FOCUSED"}}
			for _, l := range win.Layers {
				for _, b := range l.Blocks {
					rows = append(rows, []string{string(b.BlockID), b.Label, b.Flavor, strconv.FormatBool(b.BlockID == win.FocusedBlockID)})
				}
			}
			return table(out, rows)
		},
	}
	w.sessionFlag(cmd.Flags())
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the window's view as JSON")
	return cmd
}

func windowFocusCmd(g *globals) *cobra.Command {
	var w where
	var wrap bool
	cmd := &cobra.Command{
		Use:   "focus [WINDOW|next|prev]",
		Short: "Make a window, or the next or previous one, the active one",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			method := map[string]string{"next": "session.focus_next_window", "prev": "session.focus_previous_window"}[first(args)]
			if method != "" {
				t, err := s.session(w)
				if err != nil {
					return err
				}
				in := map[string]any{"session_id": t.SessionID}
				if wrap {
					in["wrap"] = true
				}
				return s.call(method, in, nil)
			}
			t, err := s.targets("window", w, first(args))
			if err != nil {
				return err
			}
			return s.call("session.focus_window", map[string]any{"session_id": t[0].SessionID, "window_id": t[0].WindowID}, nil)
		},
	}
	w.sessionFlag(cmd.Flags())
	cmd.Flags().BoolVar(&wrap, "wrap", false, "go round from the last window to the first with next, and back with prev")
	return cmd
}

func windowMoveCmd(g *globals) *cobra.Command {
	var w where
	var o order
	var to string
	var focus bool
	cmd := &cobra.Command{
		Use:   "move [WINDOW] (--before W | --after W | --index N | --to SESSION) [-s SESSION]",
		Short: "Move a window to another place in its session's order, or to another session",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.check(cmd); err != nil {
				return err
			}
			if focus && to == "" {
				return usageError{"--focus goes with --to"}
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			queries := []string{first(args)}
			if o.anchor() != "" && to == "" {
				queries = append(queries, o.anchor())
			}
			ts, err := s.targets("window", w, queries...)
			if err != nil {
				return err
			}
			// The order it goes into: its own session's, or with --to the
			// other session's, where --before and --after look.
			dest := ts[0].SessionID
			if to != "" {
				d, err := s.session(where{session: to})
				if err != nil {
					return err
				}
				if d.SessionID == ts[0].SessionID {
					return fail(exitFailed, "the window is in that session already: leave out --to to move it within it")
				}
				dest = d.SessionID
			}
			anchor := ""
			switch {
			case len(ts) == 2:
				anchor = ts[1].WindowID
			case to != "" && o.anchor() != "":
				a, err := s.resolve([]string{"window"}, map[string]string{"session": dest}, o.anchor())
				if err != nil {
					return err
				}
				anchor = a[0].WindowID
			}
			v, _, err := s.view(dest)
			if err != nil {
				return err
			}
			var ids []string
			for _, win := range v.Windows {
				ids = append(ids, string(win.WindowID))
			}
			in := map[string]any{"session_id": ts[0].SessionID, "window_id": ts[0].WindowID}
			if before := o.placeBefore(ids, ts[0].WindowID, anchor); before != "" {
				in["before_window_id"] = before
			}
			if to == "" {
				return s.call("session.move_window", in, nil)
			}
			in["to_session_id"], in["focus"] = dest, focus
			return s.call("session.transfer_window", in, nil)
		},
	}
	o.flags(cmd, cmd.Flags(), "W", "window")
	cmd.Flags().StringVar(&to, "to", "", "move it to `SESSION`, at the end unless --before, --after or --index place it there")
	cmd.Flags().BoolVar(&focus, "focus", false, "with --to, make it that session's active window")
	cmd.MarkFlagsOneRequired("before", "after", "index", "to")
	w.sessionFlag(cmd.Flags())
	return cmd
}

func windowRenameCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "rename [WINDOW] LABEL",
		Short: "Label a window LABEL; an empty one gives it one made from its ID",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.targets("window", w, first(args[:len(args)-1]))
			if err != nil {
				return err
			}
			return s.call("session.set_window_label", map[string]any{"session_id": t[0].SessionID, "window_id": t[0].WindowID, "label": args[len(args)-1]}, nil)
		},
	}
	w.sessionFlag(cmd.Flags())
	return cmd
}

func windowCloseCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "close WINDOW...",
		Short: "Close windows and every block in them, once each is found",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			ts, err := s.resolve([]string{"window"}, w.scope(), args...)
			if err != nil {
				return err
			}
			for _, t := range ts {
				if err := s.attach(t.SessionID); err != nil {
					return err
				}
				if err := s.call("session.close_window", map[string]any{"session_id": t.SessionID, "window_id": t.WindowID}, nil); err != nil {
					return err
				}
			}
			return nil
		},
	}
	w.sessionFlag(cmd.Flags())
	return cmd
}
