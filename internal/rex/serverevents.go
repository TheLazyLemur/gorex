//go:build darwin || freebsd || linux || windows

package rex

import "encoding/json"

// The server's own events, about sessions and clients rather than what
// happens in one session, reach the connections that watch the server
// with session.attach_all or session.bootstrap: those of sessions every
// such connection, those of clients only the ones whose event_scope is
// all.

type sessionCreated struct {
	Session listedSession `json:"session"`
}

type sessionMoved struct {
	SessionID       string `json:"session_id"`
	BeforeSessionID string `json:"before_session_id,omitempty"`
}

type clientJoined struct {
	Client listedClient `json:"client"`
}

type clientLeft struct {
	ClientID string `json:"client_id"`
}

// serverEvent sends an event of the server's to the connections whose
// scope is one of scopes, under the server's lock.
func (s *Server) serverEvent(typ string, payload any, scopes ...string) {
	p, _ := json.Marshal(payload)
	for c := range s.ctrls {
		for _, scope := range scopes {
			if c.conn != nil && c.scope == scope {
				c.conn.event(Event{Type: typ, Payload: p}, dropped{EventType: typ})
			}
		}
	}
}

// sessionEvent sends an event of the server's about sessions.
func (s *Server) sessionEvent(typ string, payload any) { s.serverEvent(typ, payload, "session", "all") }

// clientChanged tells the watchers how a client is now.
func (s *Server) clientChanged(c *ctrl) {
	s.serverEvent("client_changed", clientJoined{Client: c.listed()}, "all")
}
