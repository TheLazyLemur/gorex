//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"slices"
	"time"

	"gorex/internal/rexlua"
)

// attachFree are the methods a connection may call with a session_id of
// a session it has not attached to: those that attach or detach, and
// those whose session_id does not name a session to act on.
var attachFree = map[string]bool{
	"session.attach": true, "session.detach": true, "client.list": true, "client.perform": true,
}

// checkAttached refuses a request that names a session the connection
// has not attached to: with session_not_found when the session does not
// exist, conflict when it does. A session_id that is not a string is
// left for the method to refuse.
func (s *Server) checkAttached(c *ctrl, name string, params json.RawMessage) error {
	var p struct {
		SessionID string `json:"session_id"`
		Server    string `json:"server"`
	}
	// A client.action for another server's session names none of this
	// one's; a malformed session_id fails as the request is decoded.
	if attachFree[name] || json.Unmarshal(params, &p) != nil || rexlua.IDError("session", p.SessionID) != "" || name == "client.action" && p.Server != "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.rsession(p.SessionID); err != nil {
		return err
	}
	if !c.attached(p.SessionID) {
		return apiErr(CodeConflict, "attach to session %s first, with session.attach", p.SessionID)
	}
	return nil
}

type attachOut struct {
	ClientID string      `json:"client_id" jsonschema:"The connection's client."`
	View     SessionView `json:"view" jsonschema:"The session's view as it was once the connection started hearing its events."`
}

type attachAllIn struct {
	EventScope string `json:"event_scope" jsonschema:"session to hear every session's events but block events, all to hear block and client events too." rex:"apitypes.SessionAttachAllEventScope"`
}

type attachAllOut struct {
	Sessions []listedSession `json:"sessions" jsonschema:"The sessions, as they were once the connection started hearing events."`
}

type bootstrapIn struct {
	EventScope         string        `json:"event_scope" jsonschema:"The events to hear, as session.attach_all takes it." rex:"apitypes.SessionAttachAllEventScope"`
	PreferredSessionID string        `json:"preferred_session_id,omitempty" jsonschema:"The session to attach to when it exists; otherwise the first one. Ignored with attach_session_ids."`
	AttachSessionIDs   []string      `json:"attach_session_ids,omitempty" jsonschema:"The sessions to attach to, in order, skipping those that do not exist and repeats; empty attaches none." rex:"[]apitypes.SessionID"`
	DataTickets        []ticketAsked `json:"data_tickets,omitempty" jsonschema:"The kinds of block to issue data tickets for, at most 8." rex:"[]apitypes.SessionBootstrapDataTicketKind"`
}

type ticketAsked struct {
	CreatorName string `json:"creator_name" jsonschema:"The creator of the blocks, as com.superlogical.terminal."`
	DataRefID   string `json:"data_ref_id" jsonschema:"The blocks' data source, as terminal."`
	Subprotocol string `json:"subprotocol,omitempty" jsonschema:"The subprotocol the data connections will ask for."`
}

type bootstrapOut struct {
	ClientID         string            `json:"client_id" jsonschema:"The connection's client, attached to a session or not."`
	ServerStatus     statusOut         `json:"server_status" jsonschema:"The server's status, as server.status gives it."`
	AttachAll        attachAllOut      `json:"attach_all" jsonschema:"What session.attach_all gives."`
	SelectedSession  *attachedSession  `json:"selected_session" jsonschema:"The session the server picked and attached; null with attach_session_ids, or with no session."`
	AttachedSessions []attachedSession `json:"attached_sessions,omitzero" jsonschema:"The sessions of attach_session_ids attached, in order."`
	DataTickets      []issuedTicket    `json:"data_tickets,omitempty" jsonschema:"A ticket for each block in a window of an attached session that an entry of data_tickets matches."`
}

type attachedSession struct {
	Session listedSession `json:"session" jsonschema:"The session, as attach_all lists it."`
	View    SessionView   `json:"view" jsonschema:"The session's view as it was once the connection started hearing its events."`
}

type issuedTicket struct {
	SessionID   string `json:"session_id" jsonschema:"The block's session."`
	BlockID     string `json:"block_id" jsonschema:"The block."`
	DataRefID   string `json:"data_ref_id" jsonschema:"The data source."`
	Subprotocol string `json:"subprotocol,omitempty" jsonschema:"The subprotocol the ticket works with, left out when any."`
	Ticket      string `json:"ticket" jsonschema:"The ticket for the data connection's HELLO, good once, for the same user only."`
	ExpiresInMS uint32 `json:"expires_in_ms" jsonschema:"How long the ticket is good for, in milliseconds."`
}

type listClientsOut struct {
	Clients []sessionClient `json:"clients" jsonschema:"Every client attached to the session, earliest attachment first."`
}

type sessionClient struct {
	ClientID         ID         `json:"client_id" jsonschema:"The client."`
	Principal        principal  `json:"principal" jsonschema:"Who the client is, as the server found when it connected."`
	Info             clientInfo `json:"info,omitzero" jsonschema:"What the client says of itself, left out when it said nothing."`
	ConnectedAt      time.Time  `json:"connected_at" jsonschema:"When the client attached to the session."`
	ConnectionState  string     `json:"connection_state,omitempty" jsonschema:"connected, or lost while a dropped client may still reconnect."`
	ConnectionLostAt *time.Time `json:"connection_lost_at,omitempty" jsonschema:"When the connection dropped, while connection_state is lost."`
}

// clientEvent is the payload of client_connected, client_disconnected
// and client_connection_changed.
type clientEvent struct {
	ClientID         string     `json:"client_id"`
	Principal        principal  `json:"principal"`
	ConnectedAt      *time.Time `json:"connected_at,omitempty"`
	ConnectionState  string     `json:"connection_state,omitempty"`
	ConnectionLostAt *time.Time `json:"connection_lost_at,omitempty"`
}

func attachMethods() []*method {
	return []*method{
		def("session.attach", "Attach the connection to a session, to hear its events, and return its view.", (*Server).sessionAttach).readsOnly().optional("session_id").
			example(inSession{SessionID: exSession}, attachOut{ClientID: "client:<uuid>", View: SessionView{SessionID: exSession, Label: "work"}}).
			note("The connection hears every event of the session from then on, and the view is read after that: apply it, then the events whose seq is above the response's.",
				"Most methods that name a session need the connection attached to it, with this method, session.bootstrap or session.attach_all, and fail with conflict otherwise.",
				"The client joins the session: client_connected goes out and session.list_clients lists it. Only this attachment, or session.bootstrap's, lets it call data.connect, session.own_block and session.disown_block.",
				"Calling it again is safe: it names the same client and returns a fresh view.",
				"If the session does not exist, the call fails with session_not_found."),
		def("session.attach_all", "Hear the events of the whole server, and list the sessions.", (*Server).sessionAttachAll).readsOnly().optional("event_scope").
			example(attachAllIn{EventScope: "session"}, attachAllOut{Sessions: []listedSession{{SessionID: exSession, Label: "work"}}}).
			note("event_scope session hears every session's events but block_event; all hears block_event and the client events too. Any other value fails with bad_request.",
				"The connection may then call methods on every session, but joins none: session.list_clients leaves it out, and data.connect and session.own_block refuse it.",
				"Calling it again replaces the scope. The sessions are read after the events start: apply the events whose seq is above the response's on top."),
		def("session.bootstrap", "Set a new connection up in one call: hear events, list the sessions, and attach.", (*Server).sessionBootstrap).readsOnly().optional("event_scope").
			example(bootstrapIn{EventScope: "session", PreferredSessionID: exSession}, bootstrapOut{ClientID: "client:<uuid>", AttachAll: attachAllOut{Sessions: []listedSession{{SessionID: exSession, Label: "work"}}},
				SelectedSession: &attachedSession{Session: listedSession{SessionID: exSession, Label: "work"}, View: SessionView{SessionID: exSession, Label: "work"}}}).
			note("Send it first on a new connection. event_scope works as session.attach_all's; a value other than session or all fails with bad_request.",
				"Without attach_session_ids, the server attaches preferred_session_id when it exists, or else the first session, and returns it in selected_session, null when there is none.",
				"With attach_session_ids, even empty, the server attaches those that exist and returns them in attached_sessions, selected_session null.",
				"More than 8 data_tickets fail with bad_request. If the call fails, part of it may have taken effect: open a new connection to try again."),
		def("session.detach", "Detach the connection from a session; the session runs on.", (*Server).sessionDetach).optional("session_id").
			example(inSession{SessionID: exSession}, struct{}{}).
			note("The client leaves the session: client_disconnected goes out, and each block it owned passes to the next client in line for it.",
				"Detaching from a session the connection is not attached to, or that does not exist, succeeds and changes nothing.",
				"Attaching again later keeps the same client_id."),
		def("session.list_clients", "List the clients attached to a session.", (*Server).sessionListClients).readsOnly().
			example(inSession{SessionID: exSession}, listClientsOut{Clients: []sessionClient{{ClientID: "client:<uuid>", Principal: examplePrincipal(), ConnectionState: "connected"}}}).
			note("Only the clients attached with session.attach or session.bootstrap are listed; client.list lists every client."),
	}
}

func (s *Server) sessionAttach(c *ctrl, in inSession) (attachOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return attachOut{}, err
	}
	s.attach(c, rs)
	return attachOut{ClientID: c.id, View: s.viewOf(rs)}, nil
}

// attach makes a client one of a session's, the first time telling the
// session's clients.
func (s *Server) attach(c *ctrl, rs *rsession) {
	if _, ok := c.sessions[rs.model.ID]; ok {
		return
	}
	s.attaches++
	at := time.Now()
	c.sessions[rs.model.ID] = attachment{at, s.attaches}
	s.emit(rs, "client_connected", clientEvent{ClientID: c.id, Principal: c.principal, ConnectedAt: &at})
}

// detach takes a client out of a session, its blocks passing on, and
// lets go of the closes it could undo there, returning their blocks to
// end.
func (s *Server) detach(c *ctrl, rs *rsession) []*block {
	if _, ok := c.sessions[rs.model.ID]; !ok {
		return nil
	}
	changed := s.releaseAll(c, rs)
	delete(c.sessions, rs.model.ID)
	// As Rex: the view changes, then the held blocks close, before the
	// client is gone.
	if changed {
		s.bump(rs)
	}
	closed := s.free(c, "request", func(h *closeHold) bool { return h.rs == rs && !h.destroyed })
	s.emit(rs, "client_disconnected", clientEvent{ClientID: c.id, Principal: c.principal})
	return closed
}

// releaseAll gives up the client's claims on the session's blocks and
// the sizes it asked of them, reporting whether a block in a window
// changed owner.
func (s *Server) releaseAll(c *ctrl, rs *rsession) bool {
	changed := false
	for _, id := range slices.Sorted(slices.Values(rs.model.blockIDs())) { // the order Rex tells of them in
		if b := s.blocks[id]; b != nil {
			delete(b.desired, c)
			changed = s.release(rs, b, c, "disconnect") && rs.placedIn(id) != nil || changed
		}
	}
	return changed
}

// connectionLost tells a client's sessions its connection dropped, its
// blocks passing on until it comes back.
func (s *Server) connectionLost(c *ctrl) {
	for _, rs := range s.rsessions {
		if _, ok := c.sessions[rs.model.ID]; !ok {
			continue
		}
		lost := c.lostAt
		s.emit(rs, "client_connection_changed", clientEvent{ClientID: c.id, Principal: c.principal, ConnectionState: "lost", ConnectionLostAt: &lost})
		changed := false
		for _, id := range rs.model.blockIDs() {
			if b := s.blocks[id]; b != nil && b.owner == c {
				next := s.nextInLine(b, c)
				s.setOwner(rs, b, next, "lost")
				b.lostBy, b.lostTo = c, next
				changed = changed || rs.placedIn(id) != nil
			}
		}
		if changed {
			s.bump(rs)
		}
	}
}

// connectionBack tells a client's sessions its connection came back,
// giving it back the blocks no other owner took since.
func (s *Server) connectionBack(c *ctrl) {
	for _, rs := range s.rsessions {
		if _, ok := c.sessions[rs.model.ID]; !ok {
			continue
		}
		s.emit(rs, "client_connection_changed", clientEvent{ClientID: c.id, Principal: c.principal, ConnectionState: "connected"})
		changed := false
		for _, id := range rs.model.blockIDs() {
			if b := s.blocks[id]; b != nil && b.lostBy == c && b.owner == b.lostTo {
				changed = s.setOwner(rs, b, c, "restore") && rs.placedIn(id) != nil || changed
			}
		}
		if changed {
			s.bump(rs)
		}
	}
}

// checkScope refuses an event_scope Rex does not know, missing too, as
// session.attach_all's handler, which session.bootstrap's calls.
func checkScope(scope string) error {
	if scope != "session" && scope != "all" {
		return apiErr(CodeBadRequest, "session.attach_all request: event_scope must be \"all\" or \"session\"")
	}
	return nil
}

func (s *Server) sessionAttachAll(c *ctrl, in attachAllIn) (attachAllOut, error) {
	if err := checkScope(in.EventScope); err != nil {
		return attachAllOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c.scope = in.EventScope
	return s.sessionsList(), nil
}

func (s *Server) sessionsList() attachAllOut {
	out := attachAllOut{Sessions: []listedSession{}}
	for _, rs := range s.rsessions {
		out.Sessions = append(out.Sessions, listedSession{rs.model.ID, rs.model.Label})
	}
	return out
}

func (s *Server) sessionBootstrap(c *ctrl, in bootstrapIn) (bootstrapOut, error) {
	if err := checkScope(in.EventScope); err != nil {
		return bootstrapOut{}, err
	}
	if len(in.DataTickets) > 8 {
		return bootstrapOut{}, apiErr(CodeBadRequest, "data_tickets has at most 8 entries")
	}
	for _, t := range in.DataTickets {
		if t.CreatorName == "" || t.DataRefID == "" {
			return bootstrapOut{}, apiErr(CodeBadRequest, "each of data_tickets needs a creator_name and a data_ref_id")
		}
	}
	status, _ := s.serverStatus(c, struct{}{})
	s.mu.Lock()
	defer s.mu.Unlock()
	c.scope = in.EventScope
	out := bootstrapOut{ClientID: c.id, ServerStatus: status, AttachAll: s.sessionsList()}
	var attached []*rsession
	if in.AttachSessionIDs != nil {
		for _, id := range in.AttachSessionIDs {
			if rs, err := s.rsession(id); err == nil && !slices.Contains(attached, rs) {
				attached = append(attached, rs)
			}
		}
	} else if len(s.rsessions) > 0 {
		rs, err := s.rsession(in.PreferredSessionID)
		if err != nil {
			rs = s.rsessions[0]
		}
		attached = append(attached, rs)
	}
	for _, rs := range attached {
		s.attach(c, rs)
		a := attachedSession{Session: listedSession{rs.model.ID, rs.model.Label}, View: s.viewOf(rs)}
		if in.AttachSessionIDs != nil {
			out.AttachedSessions = append(out.AttachedSessions, a)
		} else {
			out.SelectedSession = &a
		}
		for _, id := range rs.model.blockIDs() {
			if rs.placedIn(id) == nil {
				continue
			}
			creator, _ := s.kindOf(id)
			for _, t := range in.DataTickets {
				if t.CreatorName == creator {
					tk := s.issueTicket(c, rs.model.ID, id, t.DataRefID, t.Subprotocol, 0)
					out.DataTickets = append(out.DataTickets, issuedTicket{SessionID: rs.model.ID, BlockID: id, DataRefID: t.DataRefID,
						Subprotocol: t.Subprotocol, Ticket: tk.Ticket, ExpiresInMS: tk.ExpiresInMS})
				}
			}
		}
	}
	return out, nil
}

func (s *Server) sessionDetach(c *ctrl, in inSession) (struct{}, error) {
	if in.SessionID == "" {
		return struct{}{}, apiErr(CodeBadRequest, "decoding session.detach input: session_id is required")
	}
	s.mu.Lock()
	var closed []*block
	if rs, err := s.rsession(in.SessionID); err == nil {
		closed = s.detach(c, rs)
	}
	s.mu.Unlock()
	kill(closed)
	return struct{}{}, nil
}

func (s *Server) sessionListClients(_ *ctrl, in inSession) (listClientsOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.rsession(in.SessionID); err != nil {
		return listClientsOut{}, err
	}
	var all []*ctrl
	for c := range s.ctrls {
		if _, ok := c.sessions[in.SessionID]; ok {
			all = append(all, c)
		}
	}
	slices.SortFunc(all, func(a, b *ctrl) int { return a.sessions[in.SessionID].n - b.sessions[in.SessionID].n })
	out := listClientsOut{Clients: []sessionClient{}}
	for _, c := range all {
		info := c.info
		info.Label = c.label
		sc := sessionClient{ClientID: ID(c.id), Principal: c.principal, Info: info, ConnectedAt: c.sessions[in.SessionID].at, ConnectionState: "connected"}
		if c.conn == nil {
			lost := c.lostAt
			sc.ConnectionState, sc.ConnectionLostAt = "lost", &lost
		}
		out.Clients = append(out.Clients, sc)
	}
	return out, nil
}

// joined returns the session of a client's request, refusing one it did
// not attach to with session.attach or session.bootstrap, as the
// methods that claim blocks do.
func (s *Server) joined(c *ctrl, id string) (*rsession, error) {
	rs, err := s.rsession(id)
	if err != nil {
		return nil, err
	}
	if _, ok := c.sessions[id]; !ok {
		return nil, apiErr(CodeBadRequest, "attach to session %s with session.attach or session.bootstrap first", id)
	}
	return rs, nil
}
