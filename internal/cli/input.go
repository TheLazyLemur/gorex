package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"gorex/internal/keys"
)

// terminal finds the block a command is for, which must have a terminal.
//
// shortcut: it goes by the block's methods, where Rex's goes by the ui member
// of API revision 47; use that once GoRex speaks 47, as a plugin may have
// methods of these names without a terminal.
func (s *conn) terminal(w where) (found, error) {
	t, err := s.blocks(w, w.block)
	if err != nil {
		return found{}, err
	}
	d, _, err := s.describe(t[0])
	if err != nil {
		return found{}, err
	}
	for _, m := range []string{"format", "write"} {
		if _, ok := d.API.Methods[m]; !ok {
			return found{}, fail(exitFailed, "block %s is %s, which has no terminal", shortID(t[0].BlockID), d.Block.Flavor)
		}
	}
	return t[0], nil
}

// blockMethod calls one of a block's own methods with args.
func (s *conn) blockMethod(t found, method string, args, out any) error {
	return s.call("block.method", map[string]any{"session_id": t.SessionID, "block_id": t.BlockID, "method": method, "args": args}, out)
}

func sendCmd(g *globals) *cobra.Command {
	var w where
	var submit bool
	cmd := &cobra.Command{
		Use:   "send [TEXT]",
		Short: "Type text into a terminal, as it is, or what is piped in when TEXT is left out",
		Long: `Type text into a terminal, as it is, with no newline added, or what is piped in
when TEXT is left out.

--submit runs a command or submits a prompt: it pastes TEXT, then presses Enter,
in one piece of input, so nothing else typed lands between them. It works in a
shell and in a program that takes long input as a paste, as a coding agent. One
newline that ends TEXT is dropped first, so a line piped in is submitted once.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var text string
			if len(args) == 1 {
				text = args[0]
			} else {
				b, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					return fail(exitFailed, "reading what is piped in: %v", err)
				}
				text = string(b)
			}
			if text == "" {
				return errors.New("there is nothing to send")
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.terminal(w)
			if err != nil {
				return err
			}
			if !submit {
				return s.blockMethod(t, "write", map[string]any{"data": text}, nil)
			}
			if line, ok := strings.CutSuffix(text, "\n"); ok {
				text = strings.TrimSuffix(line, "\r")
			}
			parts := []map[string]string{{"paste": text}, {"key": "enter"}}
			return s.blockMethod(t, "input", map[string]any{"parts": parts}, nil)
		},
	}
	w.blockFlag(cmd.Flags())
	cmd.Flags().BoolVar(&submit, "submit", false, "paste TEXT, then press Enter, in one piece of input")
	w.flags(cmd.Flags(), false)
	return cmd
}

func sendKeyCmd(g *globals) *cobra.Command {
	var w where
	var action string
	cmd := &cobra.Command{
		Use:   "send-key KEY...",
		Short: "Press keys in a terminal, each written as a key binding is, as ctrl+c",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			actions := []string{"press", "release"}
			if cmd.Flags().Changed("action") {
				if action != "press" && action != "release" && action != "repeat" {
					return fmt.Errorf("%q is not a key action: use press, release or repeat", action)
				}
				actions = []string{action}
			}
			pressed := make([]keys.Event, len(args))
			for i, a := range args {
				k, err := keys.ParseEvent(a)
				if err != nil {
					return fmt.Errorf("invalid key %q: %v", a, err)
				}
				pressed[i] = k
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.terminal(w)
			if err != nil {
				return err
			}
			for _, k := range pressed {
				for _, a := range actions {
					k.Action = a
					if a == "release" {
						// A key types nothing as it is let go.
						k.Text, k.ConsumedMods = "", ""
					}
					if err := s.call("client.key", map[string]any{"session_id": t.SessionID, "block_id": t.BlockID, "key": k}, nil); err != nil {
						return err
					}
				}
			}
			return nil
		},
	}
	w.flags(cmd.Flags(), true)
	cmd.Flags().StringVar(&action, "action", "", "send each key once, as this `ACTION`: press, release or repeat")
	return cmd
}

// maxChunk is the most bytes capture asks for in one reply, the most the
// server sends.
const maxChunk = 983040

func captureCmd(g *globals) *cobra.Command {
	var w where
	var format string
	var trim, unwrap bool
	cmd := &cobra.Command{
		Use:   "capture",
		Short: "Print a terminal's screen and scrollback",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "text" && format != "html" && format != "vt" {
				return fmt.Errorf("%q is not a format: use text, html or vt", format)
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.terminal(w)
			if err != nil {
				return err
			}
			args := map[string]any{"format": format, "max_bytes": maxChunk}
			if trim {
				args["trim"] = true
			}
			if unwrap {
				args["unwrap"] = true
			}
			var part struct {
				Content string `json:"content"`
				Data    string `json:"data"`
				ID      uint64 `json:"id"`
				EOF     bool   `json:"eof"`
			}
			if err := s.blockMethod(t, "format", args, &part); err != nil {
				return err
			}
			var out strings.Builder
			out.WriteString(part.Content)
			// A reply with an id has more to read, a part at a time.
			for part.ID != 0 && !part.EOF {
				part.Data = ""
				if err := s.blockMethod(t, "blob_read", map[string]any{"id": part.ID, "offset": out.Len(), "max_bytes": maxChunk}, &part); err != nil {
					return err
				}
				if part.Data == "" && !part.EOF {
					return fail(exitFailed, "blob_read of result %d gave nothing more after %d bytes", part.ID, out.Len())
				}
				out.WriteString(part.Data)
			}
			if !strings.HasSuffix(out.String(), "\n") {
				out.WriteString("\n")
			}
			_, err = io.WriteString(cmd.OutOrStdout(), out.String())
			return err
		},
	}
	w.flags(cmd.Flags(), true)
	cmd.Flags().StringVar(&format, "format", "text", "print the screen as `FORMAT`: text, html with its styles, or vt with its escape sequences")
	cmd.Flags().BoolVar(&trim, "trim", false, "leave out the blanks at the ends of lines and of the screen")
	cmd.Flags().BoolVar(&unwrap, "unwrap", false, "join lines the terminal wrapped")
	return cmd
}
