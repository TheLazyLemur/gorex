package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

func eventsCmd(g *globals) *cobra.Command {
	var session string
	var all, asJSON bool
	cmd := &cobra.Command{
		Use:   "events",
		Short: "Print the server's events as they come, a line each, until interrupted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			w := cmd.OutOrStdout()
			// Printed as they come, in the order they come, as the
			// connection reads them.
			s.OnEvent(func(e rex.Event) {
				if asJSON {
					var b bytes.Buffer
					raw, _ := json.Marshal(e)
					json.Compact(&b, raw)
					b.WriteByte('\n')
					b.WriteTo(w)
					return
				}
				l := eventLine(e)
				fmt.Fprintln(w, strings.TrimRight(fmt.Sprintf("%s  %-28s  %-24s  %s", time.Now().Format("15:04:05"), l[0], l[1], l[2]), " "))
			})
			if cmd.Flags().Changed("session") {
				if _, err := s.session(where{session: session}); err != nil {
					var e *exitError
					if errors.As(err, &e) {
						e.msg = "subscribing to events: " + e.msg
					}
					return err
				}
			} else {
				scope := "session"
				if all {
					scope = "all"
				}
				if err := s.call("session.attach_all", map[string]any{"event_scope": scope}, nil); err != nil {
					return err
				}
			}
			<-s.Closed()
			return fail(exitUnreachable, "the connection to the server was lost")
		},
	}
	cmd.Flags().StringVarP(&session, "session", "s", "", "follow `SESSION` alone, its blocks' events too")
	cmd.Flags().BoolVar(&all, "all", false, "follow every event, the clients' and the blocks' too")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print each event as the server sends it, as JSON on a line")
	cmd.MarkFlagsMutuallyExclusive("all", "session")
	return cmd
}

// eventLine is an event as a line shows it: its type, what it is about,
// and what it says of it.
func eventLine(e rex.Event) [3]string {
	short := func(id string) string {
		if id == "" {
			return "none"
		}
		return "…" + shortID(id)
	}
	var p struct {
		SessionID       string          `json:"session_id"`
		BeforeSessionID string          `json:"before_session_id"`
		Session         found           `json:"session"`
		ClientID        string          `json:"client_id"`
		Client          clientInfo      `json:"client"`
		Generation      uint64          `json:"generation"`
		Hash            string          `json:"hash"`
		Event           json.RawMessage `json:"event"`
	}
	json.Unmarshal(e.Payload, &p)
	switch e.Type {
	case "session_created":
		return [3]string{e.Type, short(p.Session.SessionID) + " (" + p.Session.Label + ")", ""}
	case "session_destroyed":
		return [3]string{e.Type, short(p.SessionID), ""}
	case "session_moved":
		// shortcut: a session moved to the end, with no before_session_id, is shown as Rex's are not yet checked to be; check it when a case moves one there.
		return [3]string{e.Type, short(p.SessionID), "before " + short(p.BeforeSessionID)}
	case "keymap_changed":
		return [3]string{e.Type, "server", fmt.Sprintf("generation %d hash %s", p.Generation, orDash(p.Hash))}
	case "client_joined", "client_changed":
		return [3]string{e.Type, short(p.Client.ClientID), strings.TrimSpace(p.Client.Info.Label + " " + p.Client.program())}
	case "client_left":
		return [3]string{e.Type, short(p.ClientID), ""}
	case "session_event":
		var inner rex.Event
		json.Unmarshal(p.Event, &inner)
		return sessionEventLine(p.SessionID, inner, short)
	}
	return unknownEvent(e.Type)
}

// sessionEventLine is a session's event as a line shows it.
func sessionEventLine(session string, e rex.Event, short func(string) string) [3]string {
	var p struct {
		BlockID     string          `json:"block_id"`
		WindowID    string          `json:"window_id"`
		ClientID    string          `json:"client_id"`
		Label       string          `json:"label"`
		Revision    uint64          `json:"revision"`
		Owner       string          `json:"owner"`
		Previous    string          `json:"previous"`
		Reason      string          `json:"reason"`
		CreatorName string          `json:"creator_name"`
		Name        string          `json:"name"`
		Payload     json.RawMessage `json:"payload"`
		State       string          `json:"connection_state"`
		Principal   struct {
			Display string `json:"display"`
		} `json:"principal"`
	}
	json.Unmarshal(e.Payload, &p)
	in := "session " + short(session)
	switch e.Type {
	case "client_connected", "client_disconnected":
		return [3]string{e.Type, short(session), p.Principal.Display + " client " + short(p.ClientID)}
	case "client_connection_changed":
		return [3]string{e.Type, short(session), p.Principal.Display + " client " + short(p.ClientID) + " " + p.State}
	case "session_label_changed":
		return [3]string{e.Type, short(session) + " (" + p.Label + ")", "label " + p.Label}
	case "session_view_changed":
		return [3]string{e.Type, short(session), fmt.Sprintf("revision %d", p.Revision)}
	case "active_window_changed":
		return [3]string{e.Type, short(session), "window " + short(p.WindowID)}
	case "block_created":
		return [3]string{e.Type, short(p.BlockID), in}
	case "block_closed":
		return [3]string{e.Type, short(p.BlockID), in + " reason " + p.Reason}
	case "window_created":
		return [3]string{e.Type, short(p.WindowID), "label " + p.Label + " " + in}
	case "window_closed":
		return [3]string{e.Type, short(p.WindowID), in}
	case "window_label_changed":
		return [3]string{e.Type, short(p.WindowID), "label " + p.Label}
	case "block_owner_changed":
		return [3]string{e.Type, short(p.BlockID), fmt.Sprintf("owner %s previous %s reason %s", short(p.Owner), short(p.Previous), p.Reason)}
	case "block_event":
		var b bytes.Buffer
		json.Compact(&b, p.Payload)
		return [3]string{e.Type, short(p.BlockID), p.CreatorName + "." + p.Name + " " + b.String()}
	}
	return unknownEvent(e.Type)
}

// unknownEvent is an event Rex's CLI shows by no more than the name of
// its type in Rex's own code, as it shows client_performed.
func unknownEvent(typ string) [3]string {
	// shortcut: of the events Rex's CLI has no line of its own for, only client_performed is checked; the others GoRex sends, as event_dropped, are guessed to be shown so too. Check them when a case can make them.
	var name strings.Builder
	for _, part := range strings.Split(typ, "_") {
		if part != "" {
			name.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return [3]string{"unknown", "-", "apitypes." + name.String()}
}
