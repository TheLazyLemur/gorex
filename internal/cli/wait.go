package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

// ending is an event that ends a wait: its type, what it names and its
// payload as the server sent it.
type ending struct {
	kind, id string
	payload  json.RawMessage
}

// watchEndings sends each event that could end a wait in session: a
// terminal's child_exited, a block_closed, a window_closed and a
// session_destroyed, never holding up the connection.
func (s *conn) watchEndings() <-chan ending {
	ch := make(chan ending, 64)
	send := func(e ending) {
		select {
		case ch <- e:
		default:
		}
	}
	s.OnEvent(func(e rex.Event) {
		var p struct {
			SessionID string `json:"session_id"`
			Event     struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
		}
		var inner struct {
			BlockID  string          `json:"block_id"`
			WindowID string          `json:"window_id"`
			Name     string          `json:"name"`
			Payload  json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(e.Payload, &p) != nil || e.Type == "session_event" && json.Unmarshal(p.Event.Payload, &inner) != nil {
			return
		}
		var raw []byte
		switch {
		case e.Type == "session_destroyed":
			send(ending{"session", p.SessionID, e.Payload})
		case e.Type != "session_event":
		case p.Event.Type == "block_event" && inner.Name == "child_exited":
			send(ending{"child", inner.BlockID, inner.Payload})
		case p.Event.Type == "block_closed":
			// As Rex's, the whole event: the block's creator, flavor and label, and why it closed.
			send(ending{"block", inner.BlockID, p.Event.Payload})
		case p.Event.Type == "window_closed":
			raw, _ = json.Marshal(map[string]string{"window_id": inner.WindowID})
			send(ending{"window", inner.WindowID, raw})
		}
	})
	return ch
}

func waitCmd(g *globals) *cobra.Command {
	var w where
	var limit time.Duration
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "wait TARGET",
		Short: "Wait for a terminal's program to exit, with its status, or for a block or window to close or a session to end",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			kinds := []string{"block", "window", "session"}
			switch {
			case w.window != "":
				kinds = []string{"block"}
			case w.session != "":
				kinds = []string{"block", "window"}
			}
			ts, err := s.resolve(kinds, w.scope(), args[0])
			if err != nil {
				return err
			}
			t := ts[0]
			endings := s.watchEndings()
			if err := s.attach(t.SessionID); err != nil {
				return err
			}
			var deadline <-chan time.Time
			if limit > 0 {
				deadline = time.After(limit)
			}
			out := cmd.OutOrStdout()
			terminal := false
			if t.Kind == "block" {
				d, _, err := s.describe(t)
				if err != nil {
					// Gone as the wait started: what it was is unknown.
					return fail(exitFailed, "block %s closed as the wait started", "…"+shortID(t.BlockID))
				}
				terminal = d.Block.CreatorName == rex.TerminalCreator
			}
			if terminal {
				// A program that exited before the wait has its status kept.
				var p struct {
					LastExit json.RawMessage `json:"last_exit"`
				}
				in := map[string]any{"session_id": t.SessionID, "block_id": t.BlockID, "method": "process", "args": map[string]any{}}
				if err := s.call("block.method", in, &p); err == nil && len(p.LastExit) > 0 && string(p.LastExit) != "null" {
					return exitedWith(out, p.LastExit, asJSON)
				}
			}
			for {
				select {
				case e := <-endings:
					switch {
					case e.kind == "session" && e.id == t.SessionID,
						e.kind == "window" && t.Kind == "window" && e.id == t.WindowID,
						e.kind == "block" && t.Kind == "block" && !terminal && e.id == t.BlockID:
						return printEnding(out, e.payload, asJSON)
					case e.kind == "child" && terminal && e.id == t.BlockID:
						return exitedWith(out, e.payload, asJSON)
					case e.kind == "block" && terminal && e.id == t.BlockID:
						// Closed before it said how its program exited.
						if err := printEnding(out, e.payload, asJSON); err != nil {
							return err
						}
						return fail(exitFailed, "block %s closed", "…"+shortID(t.BlockID))
					}
				case <-deadline:
					return fail(exitFailed, "wait timed out after %s: context deadline exceeded", limit)
				case <-s.Closed():
					return fail(exitUnreachable, "the connection to the server was lost before %s ended", args[0])
				}
			}
		},
	}
	w.flags(cmd.Flags(), false)
	cmd.Flags().DurationVar(&limit, "for", 0, "give up, with status 1, after `DURATION`")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print what ended the wait as JSON, on one line")
	return cmd
}

// printEnding writes what ended a wait on one line, for --json.
func printEnding(w io.Writer, payload json.RawMessage, asJSON bool) error {
	if !asJSON {
		return nil
	}
	var b bytes.Buffer
	if err := json.Compact(&b, payload); err != nil {
		return fail(exitFailed, "what ended the wait: %v", err)
	}
	b.WriteByte('\n')
	_, err := b.WriteTo(w)
	return err
}

// exitedWith ends a wait on a terminal's program with the program's
// status, as a shell reduces it, or 1 when a signal ended it.
func exitedWith(w io.Writer, payload json.RawMessage, asJSON bool) error {
	if err := printEnding(w, payload, asJSON); err != nil {
		return err
	}
	var e exited
	if err := json.Unmarshal(payload, &e); err != nil {
		return fail(exitFailed, "how the program exited: %v", err)
	}
	if e.ExitCode == 0 {
		return nil
	}
	if e.Error == "" {
		e.Error = fmt.Sprintf("exit status %d", e.ExitCode)
	}
	code := e.ExitCode % 256
	if e.ExitCode < 0 {
		code = exitFailed
	}
	return fail(code, "%s", e.Error)
}
