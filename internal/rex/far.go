//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gorex/internal/rexlua"

	"github.com/coder/websocket"
)

// farBlock is what a block has whose program runs on a host of the list:
// where it is there. Its other fields never change.
type farBlock struct {
	link    *hostLink
	host    string // in the host list
	here    string // the session here it was made for
	options json.RawMessage

	session *farSession
	id      string // the block's ID on the host; link.mu
	left    bool   // closed on the host, or to be closed there; link.mu

	// Under the server's lock.
	hostID  string    // the host's own host_id
	api     *blockAPI // the host's creator's
	focused bool      // as its host was told

	once sync.Once // closes the block's done
}

// savedFarBlock is a block on a host as the server's state file keeps it: the
// program runs on there while the server is away.
type savedFarBlock struct {
	Host    string          `json:"host"`
	HostID  string          `json:"host_id,omitempty"`
	Here    string          `json:"made_for"`
	Session string          `json:"session"`
	Block   string          `json:"block"`
	Creator string          `json:"creator"`
	UI      []string        `json:"ui,omitempty"`
	Options json.RawMessage `json:"options,omitempty"`
}

// hostRef is the host member of a request that makes a block, empty for this
// server.
type hostRef string

func (h *hostRef) UnmarshalJSON(b []byte) error {
	var id *string
	if err := json.Unmarshal(b, &id); err != nil {
		return errors.New(err.Error()) // Rex's words, which name no field
	}
	if id == nil {
		*h = ""
		return nil
	}
	if msg := rexlua.IDError("host", *id); msg != "" {
		return errors.New(msg)
	}
	*h = hostRef(rexlua.CanonicalID("host", *id))
	return nil
}

// newFar is a block of a host's, not yet known there, of a flavor its creator
// cr makes.
func newFar(id, flavor string, cr *blockCreator, far *farBlock) *block {
	now := time.Now()
	return &block{id: id, created: now, creator: cr, flavor: flavor, far: far, streams: map[*stream]struct{}{},
		done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// startFar makes a block of a flavor on a host, for a session here.
func (s *Server) startFar(id, session, label, host, flavor string, options json.RawMessage) (*block, error) {
	creating := func(code string, err any) error { return apiErr(code, "creating %q: %v", flavor, err) }
	s.mu.Lock()
	h, err := s.listedHost(host)
	known := s.links[host] != nil
	switch {
	case s.quitting || s.stopping:
		err = apiErr(CodeConflict, "the server is stopping")
	case err == nil && h == nil && known:
		err = creating(CodeNotFound, "no such host")
	case err == nil && h == nil:
		err = apiErr(CodeConflict, "the host has not been reached") // as Rex, for a host it never knew
	}
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	l, done := s.link(host)
	s.mu.Unlock()
	defer done()
	c, err := l.reach()
	if err != nil {
		return nil, creating(CodeConflict, "the host could not be reached: "+hostText(err.Error()))
	}
	l.mu.Lock()
	cr, hostID := l.creators[flavor], l.hostID
	fs := l.sessions[session]
	if cr != nil && fs == nil {
		fs = &farSession{label: label, blocks: map[string]*block{}}
		l.sessions[session] = fs
	}
	if cr != nil {
		fs.uses++
		l.making++
	}
	l.mu.Unlock()
	if cr == nil {
		return nil, apiErr(CodeNotFound, "finding %q on %s: block flavor not found", flavor, host)
	}
	far := &farBlock{link: l, host: host, here: session, options: options, session: fs, hostID: hostID, api: cr.farAPI(flavor)}
	b := newFar(id, flavor, cr, far)
	there, err := l.make(c, fs, session, flavor, options)
	l.mu.Lock()
	fs.uses--
	l.making--
	ended := false
	if err == nil && fs.blocks[there] != nil {
		err = apiErr(CodeInternal, "the host gave a block ID twice")
	}
	if err == nil {
		far.id = there
		fs.blocks[there] = b
		if l.client != c {
			b.availability = &hostUnreachable // the link broke since: a later one finds the block
		}
		ended = l.heardEarly(b)
	} else if errors.Is(err, errHostSlow) || errors.Is(err, errAnswerLost) {
		fs.lost = append(fs.lost, flavor)
	}
	if l.making == 0 {
		l.early = nil
	}
	if left, empty := l.empty(session, fs); empty {
		l.leave(left)
	}
	l.mu.Unlock()
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			return nil, &APIError{Code: ae.Code, Msg: fmt.Sprintf("creating %q: %s", flavor, ae.Msg), Status: ae.Status}
		}
		if errors.Is(err, errHostSlow) || errors.Is(err, errAnswerLost) || errors.Is(err, errConnectionLost) {
			return nil, creating(CodeConflict, "the host could not be reached: "+err.Error())
		}
		return nil, creating(CodeInternal, "the host's answer cannot be read: "+hostText(err.Error()))
	}
	if ended {
		far.gone(b)
	}
	s.mu.Lock()
	stopping := s.quitting || s.stopping
	s.mu.Unlock()
	if stopping { // it may be too late to save it, and nothing would close it there
		far.close(b)
		return nil, apiErr(CodeConflict, "the server is stopping")
	}
	return b, nil
}

// make makes a block in the host's session for one here, which it makes first
// when there is none.
func (l *hostLink) make(c *Client, fs *farSession, here, flavor string, options json.RawMessage) (string, error) {
	fs.making.Lock()
	l.mu.Lock()
	id := fs.id
	l.mu.Unlock()
	if id == "" {
		var err error
		if id, err = l.newSession(c, here, fs); err != nil {
			fs.making.Unlock()
			return "", err
		}
		l.mu.Lock()
		fs.id = id
		l.mu.Unlock()
	}
	fs.making.Unlock()
	return l.newBlock(c, id, flavor, options)
}

// empty takes the host's session for one here off the link when its last block
// has gone, returning what to end there; l.mu is held.
func (l *hostLink) empty(here string, fs *farSession) (hostLeft, bool) {
	if len(fs.blocks) > 0 || fs.uses > 0 || l.sessions[here] != fs {
		return hostLeft{}, false
	}
	delete(l.sessions, here)
	return hostLeft{Session: fs.id, Destroy: true}, fs.id != ""
}

// savedFar is a block that ran on a host as the server stopped, away until
// the host is reached; s.mu is held.
func (s *Server) savedFar(id, kind string, saved savedFarBlock) (*block, error) {
	if !isID("host", saved.Host) || !isID("session", saved.Session) || !isID("block", saved.Block) || saved.Creator == "" {
		return nil, errors.New("its place on its host is not known")
	}
	l, done := s.link(saved.Host)
	// Not now: the caller holds the server's lock, which it takes.
	defer func() { go done() }()
	cr := &blockCreator{name: saved.Creator, flavors: []flavor{{Flavor: kind, UI: saved.UI}}}
	l.mu.Lock()
	defer l.mu.Unlock()
	fs := l.sessions[saved.Here]
	if fs == nil {
		fs = &farSession{id: saved.Session, blocks: map[string]*block{}}
		l.sessions[saved.Here] = fs
	}
	if fs.id != saved.Session || fs.blocks[saved.Block] != nil {
		return nil, errors.New("another block has its place on its host")
	}
	b := newFar(id, kind, cr, &farBlock{link: l, host: saved.Host, here: saved.Here, options: saved.Options, session: fs, id: saved.Block, hostID: saved.HostID, api: &blockAPI{}})
	fs.blocks[saved.Block] = b
	b.availability = &hostAwaited
	return b, nil
}

// saved is the block as the state file keeps it; s.mu is held.
func (f *farBlock) saved(b *block) savedFarBlock {
	f.link.mu.Lock()
	defer f.link.mu.Unlock()
	return savedFarBlock{Host: f.host, HostID: f.hostID, Here: f.here, Session: f.session.id, Block: f.id, Creator: b.creator.name, UI: b.ui(), Options: f.options}
}

// where is the connection to the block's host, nil while it is away, and the
// block's session and ID there.
func (f *farBlock) where() (c *Client, session, id string) {
	f.link.mu.Lock()
	defer f.link.mu.Unlock()
	return f.link.client, f.session.id, f.id
}

// follow tells the host who owns the block now, owner, or when no one does
// that previous gave it up. A host that is away hears as it is back.
func (f *farBlock) follow(owner, previous string) {
	c, session, id := f.where()
	if c == nil || owner == "" && previous == "" {
		return
	}
	if owner == "" {
		p, _ := json.Marshal(disownIn{inSession: inSession{session}, BlockIDs: []ID{ID(id)}})
		c.post(request{Method: "session.disown_block", Payload: p, ForwardedFor: previous})
		return
	}
	p, _ := json.Marshal(ownIn{inSession: inSession{session}, BlockIDs: []ID{ID(id)}, Mode: "take"})
	c.post(request{Method: "session.own_block", Payload: p, ForwardedFor: owner})
}

// hear takes an event of the block's from its host.
func (f *farBlock) hear(b *block, e hostEvent) {
	if e.typ == "block_closed" {
		f.gone(b)
		return
	}
	f.tell(b, e)
}

// tell queues a block event of the host's, one its creator declares, for the
// clients. Those past maxEarlyEvents waiting are dropped.
func (f *farBlock) tell(b *block, e hostEvent) {
	if !eventName(e.name) {
		return
	}
	b.evMu.Lock()
	defer b.evMu.Unlock()
	if len(b.events) < maxEarlyEvents {
		var payload any // none stays none
		if len(e.payload) > 0 {
			payload = e.payload
		}
		b.queue(blockEvt{e.name, payload})
	}
}

// eventName reports whether the name of a host's event or method is fit to pass
// on. A block type names them as it likes.
func eventName(name string) bool {
	return name != "" && len(name) <= 64 && strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// gone ends the block here as its host has ended it there.
func (f *farBlock) gone(b *block) {
	l := f.link
	l.mu.Lock()
	f.left = true
	delete(f.session.blocks, f.id)
	if left, empty := l.empty(f.here, f.session); empty {
		l.leave(left)
	}
	l.mu.Unlock()
	f.finish(b)
	go l.release()
}

// finish has the server's watch close the block.
func (f *farBlock) finish(b *block) { f.once.Do(func() { close(b.done) }) }

// close ends the block, and has its host end it, waiting a moment for it to:
// a host that is away does as it is back. A server that stops leaves the
// blocks of the sessions it saves running there.
func (f *farBlock) close(b *block) {
	l, s := f.link, f.link.s
	s.mu.Lock()
	leave := s.quitting && s.opts.Restore && s.sessionHolding(b.id) != ""
	if leave && b.owner != nil {
		f.follow("", b.owner.id) // the client is gone when the server is back
	}
	s.mu.Unlock()
	f.finish(b)
	b.end()
	if leave {
		return
	}
	l.mu.Lock()
	if f.left {
		l.mu.Unlock()
		return
	}
	f.left = true
	delete(f.session.blocks, f.id)
	left, last := l.empty(f.here, f.session)
	left.Session, left.Block, left.Destroy = f.session.id, f.id, last
	closed := l.leave(left)
	l.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
	}
	l.release()
}

// callFar calls a method of a block on a host, as its creator there has it.
func (s *Server) callFar(c *ctrl, session string, b *block, name string, args json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	_, has := b.far.api.Methods[name]
	s.mu.Unlock()
	if !has {
		return nil, apiErr(CodeMethodNotFound, "method not found: %q", name)
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	hc, there, id := b.far.where()
	if hc == nil {
		return nil, hostUnreachable.refusal(b.id)
	}
	r, err := b.far.link.forward(hc, "block.method", blockMethodIn{SessionID: there, BlockID: id, Method: name, Args: args}, c.id)
	if errors.Is(err, errHostSlow) {
		return nil, apiErr(CodeInternal, "%v", err)
	}
	if ae := (*APIError)(nil); err != nil && !errors.As(err, &ae) {
		return nil, hostUnreachable.refusal(b.id) // the link broke
	}
	if err != nil {
		return nil, err
	}
	s.passTickets(c, session, b, r.IssuedTickets)
	if r.Payload == nil {
		return json.RawMessage("null"), nil
	}
	return r.Payload, nil
}

// hostTicket is a ticket among an answer's issued_tickets, by which a server
// that made a call for a client of its own knows it.
type hostTicket struct {
	Ticket       string `json:"ticket"`
	DataRefID    string `json:"data_ref_id"`
	Subprotocol  string `json:"subprotocol,omitempty"`
	ExpiresInMS  uint32 `json:"expires_in_ms"`
	ChannelNonce string `json:"channel_nonce"`
}

// maxHostTickets is how many tickets one answer of a host's may issue.
const maxHostTickets = 64

// passTickets has the tickets a host issued with an answer for the client c
// work here too: their data connections lead to the host's. What is malformed,
// or has a ticket of this server's own, is left out.
func (s *Server) passTickets(c *ctrl, session string, b *block, raw json.RawMessage) {
	var list []hostTicket
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil || len(list) > maxHostTickets {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropTickets()
	for _, t := range list {
		key, err := base64.RawURLEncoding.DecodeString(t.Ticket)
		nonce, nerr := strconv.ParseUint(t.ChannelNonce, 10, 64)
		if err != nil || nerr != nil || nonce == 0 || len(key) != 16 || t.DataRefID == "" || len(t.DataRefID) > maxHostMessage || !slices.Contains(dataProtocols, t.Subprotocol) || s.tickets[string(key)] != nil {
			continue
		}
		life := min(time.Duration(t.ExpiresInMS)*time.Millisecond, ticketLife)
		s.tickets[string(key)] = &ticket{client: c, via: c.via, who: c.principal.key(), session: session, block: b.id, ref: t.DataRefID,
			subprotocol: t.Subprotocol, nonce: nonce, expires: time.Now().Add(life), host: true}
	}
}

// focusFar tells the hosts which blocks got and lost a session's focus as its
// view changed; s.mu is held.
func (s *Server) focusFar(rs *rsession) {
	if len(s.links) == 0 {
		return
	}
	tell := func(b *block, focused bool) {
		in := s.sessionHolding(b.id)
		if b.far == nil || b.far.focused == focused || (rs.focused() == b.id) != focused || in != "" && in != rs.model.ID {
			return
		}
		b.far.focused = focused
		if in != "" { // as a plugin's block, one a client may bring back does not hear
			s.eventFar(b, b.availability, "focus", focusEvent{Action: map[bool]string{true: "in", false: "out"}[focused]})
		}
	}
	for _, b := range s.blocks {
		tell(b, false)
	}
	if b := s.blocks[rs.focused()]; b != nil {
		tell(b, true)
	}
}

// eventFar sends the host an event a client gave the block.
func (s *Server) eventFar(b *block, a *Availability, typ string, event any) error {
	if e, ok := event.(*pasteEvent); ok {
		// JSON can be longer here than as the client wrote it.
		if first, rest := CutPaste(e.Text); rest != "" {
			if err := s.eventFar(b, a, typ, &pasteEvent{first}); err != nil {
				return err
			}
			return s.eventFar(b, a, typ, &pasteEvent{rest})
		}
	}
	c, session, id := b.far.where()
	if a == nil && c == nil {
		a = &hostUnreachable
	}
	full := a == nil && c.unanswered.Load() > maxUnanswered/2 // or one client's would end the link for all
	switch {
	case (a != nil || full) && typ == "focus": // which a view tells as it comes and goes
		return nil
	case a != nil:
		return a.refusal(b.id)
	case full:
		return apiErr(CodeConflict, "the block's host has yet to take the events before this one")
	}
	p, _ := json.Marshal(event)
	in, _ := json.Marshal(blockEventIn{SessionID: session, BlockID: id, Event: inputEvent{Type: typ, Payload: p}})
	c.post(request{Method: "block.event", Payload: in})
	return nil
}

// helloFar opens the data connection of a block on a host that a ticket is
// for: the terminal's as a stream of this server's own, which can be resumed,
// the rest as they come.
func (s *Server) helloFar(b *block, t *ticket, key string, ws *websocket.Conn) (*stream, pipe, byte) {
	c, session, id := b.far.where()
	if c == nil {
		return nil, nil, rejectUnavailable
	}
	if !t.host {
		var out dataConnectOut
		r, err := b.far.link.forward(c, "data.connect", dataConnectIn{SessionID: session, BlockID: id, DataRefID: t.ref,
			Subprotocol: ws.Subprotocol(), ChannelNonce: strconv.FormatUint(t.nonce, 10)}, t.client.id)
		if err != nil || json.Unmarshal(r.Payload, &out) != nil {
			return nil, nil, rejectUnavailable
		}
		raw, err := base64.RawURLEncoding.DecodeString(out.Ticket)
		if err != nil || len(raw) != 16 {
			return nil, nil, rejectUnavailable
		}
		key = string(raw)
	}
	far, _, _, err := c.dialDataOf(ws.Subprotocol(), append([]byte{msgHello}, key...))
	if err != nil {
		var re *rejectError
		if errors.As(err, &re) && rejectStatus[re.reason] != 0 {
			return nil, nil, re.reason
		}
		return nil, nil, rejectUnavailable
	}
	// The connection ends with the link's, or with what it serves.
	ctx, cancel := context.WithCancel(context.Background())
	context.AfterFunc(ctx, func() { far.CloseNow() })
	go func() {
		select {
		case <-c.Closed():
			cancel()
		case <-ctx.Done():
		}
	}()
	if ws.Subprotocol() != terminalProtocol {
		return nil, func(_ context.Context, ws *websocket.Conn) {
			defer cancel()
			ws.SetReadLimit(maxDataMessage)
			relay(ctx, ws, far)
		}, 0
	}
	st := &stream{b: b, client: t.client, via: t.via, who: t.who, ref: t.ref, sub: ws.Subprotocol(), nonce: t.nonce,
		token: string(newToken()), conn: ws, wake: make(chan struct{}, 1), hangUp: cancel}
	s.mu.Lock()
	defer s.mu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	// What may have ended while the host answered.
	if _, live := s.ctrls[t.asker()]; !live || b.closed || s.blocks[b.id] != b || b.streaming(t) {
		cancel()
		return nil, nil, rejectUnavailable
	}
	b.streams[st] = struct{}{}
	go st.fill(ctx, far)
	return st, nil, 0
}

// streaming reports whether the ticket's client has an open stream of its
// source; b.mu is held.
func (b *block) streaming(t *ticket) bool {
	for o := range b.streams {
		if o.isFor(t) {
			return true
		}
	}
	return false
}

// fill gives the stream what its block's host sends, until that ends, and then
// the stream as the host ended it.
func (st *stream) fill(ctx context.Context, far *websocket.Conn) {
	b := st.b
	for {
		_, p, err := far.Read(ctx)
		b.mu.Lock()
		if err != nil {
			code, reason := hostClose(err)
			st.finish(code, reason, true)
			b.mu.Unlock()
			return
		}
		st.push(p)
		b.mu.Unlock()
	}
}

// hostClose is how to close a client's data connection as its host's ended
// with err: as the host did, when that is a way a server closes one, and to
// be opened again when the host is gone.
func hostClose(err error) (websocket.StatusCode, string) {
	var ce websocket.CloseError
	if !errors.As(err, &ce) {
		return websocket.StatusTryAgainLater, reconnectRequired
	}
	switch ce.Code {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusProtocolError, websocket.StatusPolicyViolation,
		websocket.StatusInternalError, websocket.StatusTryAgainLater, 4000, uploadBroken:
		reason := hostText(ce.Reason)
		for len(reason) > 123 || !utf8.ValidString(reason) { // the most a close frame holds
			reason = reason[:len(reason)-1]
		}
		return ce.Code, reason
	}
	return websocket.StatusInternalError, "data provider failed"
}

// relay passes the messages of a client's data connection and a host's to each
// other until one ends, and closes the other as it did.
func relay(ctx context.Context, ws, far *websocket.Conn) {
	var wg sync.WaitGroup
	pass := func(from, to *websocket.Conn) {
		buf := make([]byte, maxDataMessage)
		for {
			typ, r, err := from.Reader(ctx)
			var w io.WriteCloser
			if err == nil {
				w, err = to.Writer(ctx, typ)
			}
			if err == nil {
				_, err = io.CopyBuffer(w, r, buf)
			}
			if err == nil {
				err = w.Close()
			}
			if err != nil { // in the middle of a message too, or the other way would wait on
				code, reason := hostClose(err)
				to.Close(code, reason)
				return
			}
		}
	}
	wg.Go(func() { pass(far, ws) })
	wg.Go(func() { pass(ws, far); far.CloseNow() })
	wg.Wait()
}

// channelNonce is a data.connect's channel_nonce, 0 when it has none.
func channelNonce(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, apiErr(CodeBadRequest, "channel_nonce must be a decimal number from 1 to 18446744073709551615")
	}
	return n, nil
}

// newNonce draws a stream's nonce, which is never 0.
func newNonce() uint64 { return binary.LittleEndian.Uint64(newToken()) | 1 }
