package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

// focusMoves are the moves focus makes by direction, and the method that
// makes each.
var focusMoves = map[string]string{
	"left": "session.focus_direction", "right": "session.focus_direction",
	"up": "session.focus_direction", "down": "session.focus_direction",
	"next": "session.focus_next_pane", "prev": "session.focus_previous_pane",
}

func focusCmd(g *globals) *cobra.Command {
	var w where
	var wrap bool
	cmd := &cobra.Command{
		Use:   "focus TARGET|DIRECTION",
		Short: "Focus a block or a window, or the block beside the focused one",
		Args: func(_ *cobra.Command, args []string) error {
			switch len(args) {
			case 0:
				return errors.New("give a block or window to focus, or a direction")
			case 1:
				return nil
			}
			return fmt.Errorf("focus takes one block, window or direction, not %d", len(args))
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			method, move := focusMoves[args[0]]
			if move && w.window != "" {
				return errors.New("--window goes with a block or window to focus, not a direction")
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			if move {
				t, err := s.session(w)
				if err != nil {
					return err
				}
				in := map[string]any{"session_id": t.SessionID}
				if method == "session.focus_direction" {
					in["direction"] = args[0]
				}
				if wrap {
					in["wrap"] = true
				}
				return s.call(method, in, nil)
			}
			kinds := []string{"block", "window"}
			if w.window != "" {
				kinds = kinds[:1]
			}
			ts, err := s.resolve(kinds, w.scope(), args[0])
			if err != nil {
				return err
			}
			t := ts[0]
			if err := s.attach(t.SessionID); err != nil {
				return err
			}
			if t.Kind == "window" {
				return s.call("session.focus_window", map[string]any{"session_id": t.SessionID, "window_id": t.WindowID}, nil)
			}
			return s.call("session.focus_block", map[string]any{"session_id": t.SessionID, "block_id": t.BlockID}, nil)
		},
	}
	w.flags(cmd.Flags(), false)
	cmd.Flags().BoolVar(&wrap, "wrap", false, "go round to the other side from the edge")
	return cmd
}

func zoomCmd(g *globals) *cobra.Command {
	var w where
	var on, off bool
	cmd := &cobra.Command{
		Use:   "zoom [BLOCK]",
		Short: "Zoom a block to fill its window, or undo the zoom",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if w.block != "" {
					return errors.New("name the block as BLOCK or with --block, not both")
				}
				w.block = args[0]
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.blocks(w, w.block)
			if err != nil {
				return err
			}
			in := map[string]any{"session_id": t[0].SessionID, "block_id": t[0].BlockID}
			// Neither flag toggles the zoom.
			switch {
			case on:
				in["zoom"] = true
			case off:
				in["zoom"] = false
			}
			return s.call("session.zoom_block", in, nil)
		},
	}
	w.flags(cmd.Flags(), true)
	cmd.Flags().BoolVar(&on, "on", false, "zoom the block")
	cmd.Flags().BoolVar(&off, "off", false, "undo the zoom")
	cmd.MarkFlagsMutuallyExclusive("on", "off")
	return cmd
}

func moveCmd(g *globals) *cobra.Command {
	var w where
	var pct int
	cmd := &cobra.Command{
		Use:   "move [BLOCK] DIRECTION ANCHOR",
		Short: "Move a block beside another, in a split of their own",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 && len(args) != 3 {
				return errors.New("give a DIRECTION and an ANCHOR, after the BLOCK to move if not the focused one")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := side(args[len(args)-2])
			if err != nil {
				return fmt.Errorf("the next to last argument must be a direction: %v", err)
			}
			r, err := ratio(pct, s[1])
			if err != nil {
				return err
			}
			queries := []string{"", args[len(args)-1]}
			if len(args) == 3 {
				queries[0] = args[0]
			}
			c, err := g.connect()
			if err != nil {
				return err
			}
			defer c.Close()
			ts, err := c.blocks(w, queries...)
			if err != nil {
				return err
			}
			if ts[0].BlockID == ts[1].BlockID {
				return errors.New("a block cannot move beside itself")
			}
			return c.call("session.move_block", map[string]any{
				"session_id": ts[0].SessionID, "block_id": ts[0].BlockID, "anchor_block_id": ts[1].BlockID,
				"direction": s[0], "side": s[1], "ratio": r,
			}, nil)
		},
	}
	cmd.Flags().IntVar(&pct, "ratio", 50, "give the moved block `PCT` per cent of the split")
	w.flags(cmd.Flags(), false)
	return cmd
}

func swapCmd(g *globals) *cobra.Command {
	var w where
	cmd := &cobra.Command{
		Use:   "swap BLOCK OTHER",
		Short: "Swap the places of two blocks of a session",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			ts, err := s.blocks(w, args...)
			if err != nil {
				return err
			}
			return s.call("session.swap_blocks", map[string]any{"session_id": ts[0].SessionID, "block_id": ts[0].BlockID, "other_block_id": ts[1].BlockID}, nil)
		},
	}
	w.flags(cmd.Flags(), false)
	return cmd
}

// notMade is a command Rex has not made yet either, which says so and
// fails, as Rex's does.
func notMade(use string) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: "Not made yet, as in Rex",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return fail(exitFailed, "command %q is not implemented", cmd.CommandPath())
		},
	}
}
