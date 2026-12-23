//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"gorex/internal/rexlua"
)

// Another server that has this one run blocks for it makes their calls for its
// own clients, naming each in the request's forwarded_for, as Rex's API
// revision 46 has it. The client owns the blocks and has a size of its own
// here, but no rights: those, and the principal, are the connection's.

// readsForwarded reports whether a method reads forwarded_for: those of a
// session and of blocks, as Rex's. The rest ignore even a malformed one.
func (s *Server) readsForwarded(name string) bool {
	return scopedSession(name) || s.forwards(name)
}

// forwards reports whether a method acts for the client forwarded_for names.
func (s *Server) forwards(name string) bool {
	switch name {
	case "block.method", "data.connect", "session.own_block", "session.disown_block":
		return true
	}
	if methods()[name] != nil {
		return false
	}
	cr, _ := s.creatorCalled(name)
	return cr != nil
}

// actingAs is the client a request acts as: c, whose connection it came on, or
// the one it is forwarded for.
func (s *Server) actingAs(c *ctrl, req request) (*ctrl, error) {
	if req.ForwardedFor == "" || !s.readsForwarded(req.Method) {
		return c, nil
	}
	if msg := rexlua.IDError("client", req.ForwardedFor); msg != "" {
		return c, apiErr(CodeBadRequest, "forwarded_for: %s", msg)
	}
	id := rexlua.CanonicalID("client", req.ForwardedFor)
	if id == c.id || !s.forwards(req.Method) {
		return c, nil
	}
	s.mu.Lock() // a reconnection writes the principal
	defer s.mu.Unlock()
	return &ctrl{id: id, via: c, principal: c.principal, sessions: c.sessions}, nil
}

// maxStandIns is how many clients of other servers a block remembers the size
// and colours of.
const maxStandIns = 256

// actor is who a call to the block acts as, c or, when c is forwarded for,
// this server's client of that ID if it has one. What the block knows of
// another server's client passes to c, the latest to stand for it; s.mu is
// held.
func (b *block) actor(s *Server, c *ctrl) *ctrl {
	if c.via == nil {
		return c
	}
	for o := range s.ctrls {
		if o.id == c.id {
			return o
		}
	}
	same := func(o *ctrl) bool { return o != nil && o != c && o.via != nil && o.id == c.id }
	if same(b.owner) {
		b.owner = c
	}
	var oldest *ctrl
	n := 0
	for o, size := range b.desired {
		if same(o) {
			delete(b.desired, o)
			b.desired[c] = size
			continue
		}
		if o.via != nil && o != b.owner && o != c {
			if n++; oldest == nil || size.at.Before(b.desired[oldest].at) {
				oldest = o
			}
		}
	}
	for o, theme := range b.themes {
		if same(o) {
			delete(b.themes, o)
			b.themes[c] = theme
			continue
		}
		if _, counted := b.desired[o]; !counted && o.via != nil && o != b.owner && o != c {
			n, oldest = n+1, o
		}
	}
	if n >= maxStandIns {
		delete(b.desired, oldest)
		delete(b.themes, oldest)
	}
	return c
}

// issuedWith is the issued_tickets of an answer to a forwarded request: the
// ticket in it, if it has one, as the server that forwarded it needs it.
func (s *Server) issuedWith(payload json.RawMessage) json.RawMessage {
	var out struct {
		Ticket string `json:"ticket"`
	}
	if !bytes.Contains(payload, []byte(`"ticket"`)) || json.Unmarshal(payload, &out) != nil {
		return nil
	}
	key, err := base64.RawURLEncoding.DecodeString(out.Ticket)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tickets[string(key)]
	if t == nil {
		return nil
	}
	list, _ := json.Marshal([]hostTicket{{Ticket: out.Ticket, DataRefID: t.ref, Subprotocol: t.subprotocol,
		ExpiresInMS: uint32(ticketLife / time.Millisecond), ChannelNonce: strconv.FormatUint(t.nonce, 10)}})
	return list
}

// waitsForHost reports whether a request, of a method run in order, makes a
// block on a host: the requests after it do not wait for the host with it.
func waitsForHost(req request) bool {
	return strings.HasPrefix(req.Method, "session.new_") && bytes.Contains(req.Payload, []byte(`"host"`)) && bytes.Contains(req.Payload, []byte(`"host:`))
}
