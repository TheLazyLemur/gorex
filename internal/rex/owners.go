//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"time"
)

// claim is a client in line for a block: take ahead of request.
type claim struct {
	c    *ctrl
	take bool
}

// termSize is a size a client asked a terminal for, at when it asked;
// cellW and cellH are 0 when it kept the cells' size.
type termSize struct {
	cols, rows, cellW, cellH int
	at                       time.Time
}

type ownIn struct {
	inSession
	BlockIDs []ID   `json:"block_ids,omitempty" jsonschema:"The blocks to claim. Left out or empty, every block of the session." rex:"[]apitypes.BlockID"`
	Mode     string `json:"mode,omitempty" jsonschema:"take to own them at once, request to own those no client owns and wait in line for the rest; take when left out." rex:"apitypes.BlockOwnMode"`
}

type disownIn struct {
	inSession
	BlockIDs []ID `json:"block_ids,omitempty" jsonschema:"The blocks to give up. Left out or empty, every block of the session." rex:"[]apitypes.BlockID"`
}

type ownersOut struct {
	Blocks []blockOwner `json:"blocks" jsonschema:"Each block and its owner after the call."`
}

type blockOwner struct {
	BlockID ID `json:"block_id" jsonschema:"The block."`
	Owner   ID `json:"owner,omitempty" jsonschema:"The client that owns it, left out when none does."`
}

// ownerChanged is the payload of block_owner_changed.
type ownerChanged struct {
	BlockID  string `json:"block_id"`
	Owner    string `json:"owner,omitempty"`
	Previous string `json:"previous,omitempty"`
	Reason   string `json:"reason"`
}

func ownerMethods() []*method {
	return []*method{
		def("session.own_block", "Claim blocks for the connection's client, returning each one's owner.", (*Server).sessionOwnBlock).
			example(ownIn{inSession: inSession{exSession}, BlockIDs: []ID{exBlock}, Mode: "request"}, ownersOut{Blocks: []blockOwner{{BlockID: exBlock, Owner: "client:<uuid>"}}}).
			note("A block follows its owner where the attached clients want different things of it, such as a terminal's size; owning it gives no other right.",
				"The client must have attached with session.attach or session.bootstrap; with session.attach_all alone the call fails with bad_request.",
				"Either mode puts the client in line for the block. When its owner gives it up, detaches or loses its connection, the block passes to the connected client in line that claimed it last, any take ahead of every request.",
				"An owner whose connection drops gets its blocks back as it reconnects, each unless its owner changed again meanwhile.",
				"blocks follows the order of block_ids, a repeated ID once; when every block is claimed, they are sorted by block_id.",
				"Each change of owner sends block_owner_changed, and a change of a block in a window one session_view_changed.",
				"A mode other than take or request, or a block not in the session, fails with bad_request and changes nothing."),
		def("session.disown_block", "Give up the connection's client's claim on blocks, returning each one's owner.", (*Server).sessionDisownBlock).
			example(disownIn{inSession: inSession{exSession}, BlockIDs: []ID{exBlock}}, ownersOut{Blocks: []blockOwner{{BlockID: exBlock}}}).
			note("The client must have attached with session.attach or session.bootstrap; with session.attach_all alone the call fails with bad_request.",
				"A block the client owned passes to the next connected client in line, or to none; of the others, the client only leaves the line.",
				"blocks follows the order of block_ids, a repeated ID once; when every block is given up, they are sorted by block_id.",
				"Each change of owner sends block_owner_changed, and a change of a block in a window one session_view_changed.",
				"A block not in the session fails with bad_request and changes nothing."),
	}
}

// ownerOf returns the ID of a block's owner, empty when it has none.
func (s *Server) ownerOf(id string) ID {
	if b := s.blocks[id]; b != nil && b.owner != nil {
		return ID(b.owner.id)
	}
	return ""
}

// setOwner makes a client, or none, a block's owner, which then takes
// the size the client asked for; it reports whether the owner changed.
func (s *Server) setOwner(rs *rsession, b *block, c *ctrl, reason string) bool {
	if b.owner == c {
		return false
	}
	ev := ownerChanged{BlockID: b.id, Reason: reason}
	if b.owner != nil {
		ev.Previous = b.owner.id
	}
	b.owner, b.lostBy, b.lostTo = c, nil, nil
	if c != nil {
		ev.Owner, b.lastOwner = c.id, c.id
		if sz, ok := b.desired[c]; ok {
			b.applySize(sz, c.id, c.id, nil)
		} else if reason == "create" {
			// A block made without a size has its maker's, as Rex names it.
			b.mu.Lock()
			b.sizeOwner = c.id
			b.mu.Unlock()
		}
		if t, ok := b.themes[c]; ok {
			b.setTheme(t)
		}
	}
	s.emit(rs, "block_owner_changed", ev)
	if b.far != nil {
		b.far.follow(ev.Owner, ev.Previous)
	}
	if b.creator == audio {
		b.send("status_changed", s.audioStatus(b))
	}
	return true
}

// inLine puts a client in line for a block, as its latest claim.
func (b *block) inLine(c *ctrl, take bool) {
	b.outOfLine(c)
	b.line = append(b.line, claim{c, take})
}

func (b *block) outOfLine(c *ctrl) {
	b.line = slices.DeleteFunc(b.line, func(o claim) bool { return o.c == c })
}

// nextInLine returns the connected client in line for a block that
// claimed it last, a take ahead of every request, but for one client.
func (s *Server) nextInLine(b *block, but *ctrl) *ctrl {
	for _, take := range []bool{true, false} {
		for i := len(b.line) - 1; i >= 0; i-- {
			if o := b.line[i]; o.take == take && o.c != but && o.c.conn != nil {
				return o.c
			}
		}
	}
	return nil
}

// release takes a client out of a block's line, the block passing on
// when the client owned it; it reports whether the owner changed.
func (s *Server) release(rs *rsession, b *block, c *ctrl, reason string) bool {
	b.outOfLine(c)
	if b.lostBy == c {
		b.lostBy, b.lostTo = nil, nil
	}
	if b.owner != c {
		return false
	}
	return s.setOwner(rs, b, s.nextInLine(b, c), reason)
}

// claimed lists the blocks a request names, each once, or every block
// of the session, sorted, when it names none; a block not in the
// session fails the request.
func claimed(rs *rsession, ids []ID) ([]string, error) {
	if len(ids) == 0 {
		all := rs.model.blockIDs()
		slices.Sort(all)
		return all, nil
	}
	var out []string
	for _, id := range ids {
		if !rs.hasBlock(string(id)) {
			return nil, apiErr(CodeBadRequest, "block %s is not in the session", id)
		}
		if !slices.Contains(out, string(id)) {
			out = append(out, string(id))
		}
	}
	return out, nil
}

// owners answers own_block and disown_block, bumping the revision once
// when a block in a window changed owner.
func (s *Server) owners(rs *rsession, ids []string, change func(*block) bool) ownersOut {
	out := ownersOut{Blocks: []blockOwner{}}
	changed := false
	for _, id := range ids {
		b := s.blocks[id]
		if b == nil {
			continue // its program exited meanwhile
		}
		changed = change(b) && rs.placedIn(id) != nil || changed
		out.Blocks = append(out.Blocks, blockOwner{BlockID: ID(id), Owner: s.ownerOf(id)})
	}
	if changed {
		s.bump(rs)
	}
	return out
}

func (s *Server) sessionOwnBlock(c *ctrl, in ownIn) (ownersOut, error) {
	mode := in.Mode
	if mode == "" {
		mode = "take"
	}
	if mode != "take" && mode != "request" {
		return ownersOut{}, apiErr(CodeBadRequest, "unknown mode %q: expected \"take\" or \"request\"", in.Mode)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.joined(c, in.SessionID)
	if err != nil {
		return ownersOut{}, err
	}
	ids, err := claimed(rs, in.BlockIDs)
	if err != nil {
		return ownersOut{}, err
	}
	return s.owners(rs, ids, func(b *block) bool {
		c := b.actor(s, c)
		if c.via == nil { // another server's client is never next
			b.inLine(c, mode == "take")
		}
		if mode == "take" || b.owner == nil {
			return s.setOwner(rs, b, c, mode)
		}
		return false
	}), nil
}

func (s *Server) sessionDisownBlock(c *ctrl, in disownIn) (ownersOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.joined(c, in.SessionID)
	if err != nil {
		return ownersOut{}, err
	}
	ids, err := claimed(rs, in.BlockIDs)
	if err != nil {
		return ownersOut{}, err
	}
	return s.owners(rs, ids, func(b *block) bool { return s.release(rs, b, b.actor(s, c), "disown") }), nil
}
