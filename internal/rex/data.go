//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

// rejectStatus is the status a data connection closes with after each
// REJECT.
var rejectStatus = map[byte]websocket.StatusCode{
	rejectUnknown:     websocket.StatusPolicyViolation,
	rejectConnected:   websocket.StatusPolicyViolation,
	rejectUnavailable: websocket.StatusTryAgainLater,
	rejectLimit:       websocket.StatusTryAgainLater,
	rejectMalformed:   websocket.StatusProtocolError,
	rejectFailed:      websocket.StatusInternalError,
	rejectSubprotocol: websocket.StatusPolicyViolation,
}

// ticket is what data.connect issued: a data connection's HELLO uses it
// once.
type ticket struct {
	client *ctrl
	// via is the client whose connection asked for it, when that is another
	// server's and client one of that server's own.
	via         *ctrl
	who         string
	session     string
	block       string
	ref         string
	subprotocol string
	nonce       uint64 // the stream's
	expires     time.Time
	// host marks one a host of the list issued: it opens the data connection
	// there.
	host bool
}

// isFor reports whether a stream is the one a ticket would open again: of the
// same source, for the same client, by way of the same server.
func (st *stream) isFor(t *ticket) bool {
	return st.client.id == t.client.id && st.via == t.via && st.ref == t.ref
}

// asker is the client on whose connection the ticket was asked for.
func (t *ticket) asker() *ctrl {
	if t.via != nil {
		return t.via
	}
	return t.client
}

// key tells principals apart, for what only the same one may use.
func (p principal) key() string { return p.Kind + "/" + p.Display }

type dataConnectIn struct {
	SessionID   string `json:"session_id" jsonschema:"The session of the block, which the connection attached to with session.attach."`
	BlockID     string `json:"block_id" jsonschema:"The block whose data to stream."`
	DataRefID   string `json:"data_ref_id" jsonschema:"The block's data source, terminal for a terminal's output." rex:"data.Ref"`
	Subprotocol string `json:"subprotocol,omitempty" jsonschema:"The subprotocol the data connection will ask for; the ticket then works with that one only."`
	// ChannelNonce is for a server that opens the stream for a client of its
	// own, which it has told the nonce.
	ChannelNonce string `json:"channel_nonce,omitempty" jsonschema:"The nonce the stream's messages and its WELCOME carry, a decimal number from 1 to 18446744073709551615; the server draws one when left out."`
}

type dataConnectOut struct {
	Ticket      string `json:"ticket" jsonschema:"The ticket for the data connection's HELLO, good once, from the same user only."`
	ExpiresInMS uint32 `json:"expires_in_ms" jsonschema:"How long the ticket is good for, in milliseconds."`
}

func dataMethods() []*method {
	return []*method{
		def("data.connect", "Issue a ticket to open a data connection that streams a block's data.", (*Server).dataConnect).readsOnly().optional("session_id", "block_id", "data_ref_id").
			example(dataConnectIn{SessionID: exSession, BlockID: exBlock, DataRefID: terminalDataRef, Subprotocol: terminalProtocol},
				dataConnectOut{Ticket: "AAECAwQFBgcICQoLDA0ODw", ExpiresInMS: uint32(ticketLife / time.Millisecond)}).
			note("The connection must have attached to the session with session.attach; otherwise the call fails with conflict.",
				"Send the ticket, decoded from base64url, in the HELLO of a WebSocket to /api/data. It works once, even when the handshake fails, and only for the user who asked for it.",
				"With a subprotocol, a data connection of another subprotocol is refused with REJECT 0x07. A data source the block lacks closes the connection with status 1008 after the WELCOME.",
				"An empty data_ref_id fails with bad_request; a block not in the session, with not_found."),
	}
}

// As in Rex, the session is looked for before the rest is read.
func (s *Server) dataConnect(c *ctrl, in dataConnectIn) (dataConnectOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return dataConnectOut{}, err
	}
	nonce, err := channelNonce(in.ChannelNonce)
	if err != nil {
		return dataConnectOut{}, err
	}
	if in.DataRefID == "" {
		return dataConnectOut{}, apiErr(CodeBadRequest, "invalid data reference: reference is empty")
	}
	if _, ok := c.sessions[in.SessionID]; !ok {
		return dataConnectOut{}, apiErr(CodeConflict, "attach to session %s with session.attach first", in.SessionID)
	}
	if !rs.hasBlock(in.BlockID) || s.blocks[in.BlockID] == nil {
		return dataConnectOut{}, apiErr(CodeNotFound, "block not found: %s", quotedID("block", in.BlockID))
	}
	b := s.blocks[in.BlockID]
	if a := b.availability; a != nil {
		return dataConnectOut{}, a.refusal(in.BlockID)
	}
	return s.issueTicket(c, in.SessionID, in.BlockID, in.DataRefID, in.Subprotocol, nonce), nil
}

// dropTickets forgets the tickets that have expired; s.mu is held.
func (s *Server) dropTickets() {
	now := time.Now()
	for k, t := range s.tickets {
		if now.After(t.expires) {
			delete(s.tickets, k)
		}
	}
}

// issueTicket issues a ticket for a data connection to a block, of a stream
// with a nonce, drawn here when it is 0.
func (s *Server) issueTicket(c *ctrl, session, block, ref, sub string, nonce uint64) dataConnectOut {
	s.dropTickets()
	if nonce == 0 {
		nonce = newNonce()
	}
	raw := newToken()
	s.tickets[string(raw)] = &ticket{
		client: c, via: c.via, nonce: nonce, who: c.principal.key(), session: session, block: block,
		ref: ref, subprotocol: sub, expires: time.Now().Add(ticketLife),
	}
	return dataConnectOut{Ticket: b64(raw), ExpiresInMS: uint32(ticketLife / time.Millisecond)}
}

// stream is a block's data streamed to a client: it outlives its
// connection, for a while, to be resumed on another. Its fields are the
// block's to change, under the block's lock.
type stream struct {
	b      *block
	client *ctrl
	via    *ctrl // as a ticket's
	who    string
	ref    string
	sub    string
	nonce  uint64
	token  string
	// buf holds the stream from offset start: what was sent, as far back
	// as keepBehind, and what waits to be. sent is the offset the
	// connection reached.
	buf   []byte
	start uint64
	sent  uint64
	// held is what waits for the terminal to reach ground: Rex's
	// messages, which must not land inside a program's escape sequence.
	held []byte
	conn *websocket.Conn
	wake chan struct{}
	// ended, with the status and reason to close with; drain sends what
	// is left first.
	ended  bool
	drain  bool
	code   websocket.StatusCode
	reason string
	expire *time.Timer
	// hangUp ends the data connection to the host that fills it, for a block
	// that runs on one.
	hangUp func()
}

func (st *stream) end() uint64 { return st.start + uint64(len(st.buf)) }

// push adds to the stream.
func (st *stream) push(p []byte) {
	if st.ended {
		return
	}
	st.buf = append(st.buf, p...)
	// What is behind is dropped once it is twice keepBehind, by moving the
	// rest down: slicing it off the front on every push left the buffer
	// no room, and each few megabytes of output made a new one.
	if behind := st.sent - st.start; behind > 2*keepBehind {
		cut := behind - keepBehind
		st.buf = st.buf[:copy(st.buf, st.buf[cut:])]
		st.start += cut
	}
	if st.end()-st.sent > maxAhead {
		st.finish(websocket.StatusTryAgainLater, reconnectRequired, false)
		return
	}
	st.poke()
}

// message adds one of Rex's messages, marked with the stream's nonce.
func (st *stream) message(v any) {
	j, _ := json.Marshal(v)
	st.insert(fmt.Appendf(nil, "\x1b_rex1;%d;%s\x1b\\", st.nonce, j))
}

// insert adds what is not the program's output where the terminal is at
// ground: now, or once the program's output reaches it.
func (st *stream) insert(p []byte) {
	if st.b.atGround() {
		st.push(p)
		return
	}
	st.held = append(st.held, p...)
	st.b.holding = true
}

func (st *stream) poke() {
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

// finish ends the stream: its connection closes with code, once what is
// left is sent when drain is set.
func (st *stream) finish(code websocket.StatusCode, reason string, drain bool) {
	if st.ended {
		return
	}
	st.ended, st.code, st.reason, st.drain = true, code, reason, drain
	if st.expire != nil {
		st.expire.Stop()
	}
	delete(st.b.streams, st)
	if st.hangUp != nil {
		st.hangUp()
	}
	st.poke()
}

// resizeMsg and exitMsg are Rex's messages of a terminal stream.
type resizeMsg struct {
	Type  string  `json:"type"`
	Cols  int     `json:"cols"`
	Rows  int     `json:"rows"`
	CellW int     `json:"cell_width_px"`
	CellH int     `json:"cell_height_px"`
	Owner *string `json:"owner"`
}

type exitMsg struct {
	Type     string `json:"type"`
	ExitCode int    `json:"exit_code"`
}

// endStreams ends the block's streams that match.
func (b *block) endStreams(match func(*stream) bool, code websocket.StatusCode, reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for st := range b.streams {
		if match(st) {
			st.finish(code, reason, false)
		}
	}
}

// dataProtocols are the subprotocols of data connections.
var dataProtocols = []string{terminalProtocol, bytesProtocol, microphoneProtocol, speakerProtocol, speaker24kProtocol}

// serveData serves a data connection: its handshake, then its stream.
func (s *Server) serveData(w http.ResponseWriter, r *http.Request) {
	who := peer(r).key()
	// Compressed for a client that asks, as Rex compresses terminal data,
	// though its guide says data connections never are.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: dataProtocols, CompressionMode: websocket.CompressionNoContextTakeover})
	if err != nil {
		return
	}
	defer ws.CloseNow() // as serveControl does; the writer may end before it has
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reject := func(reason byte) {
		ws.Write(ctx, websocket.MessageBinary, []byte{msgReject, reason})
		ws.Close(rejectStatus[reason], "data handshake rejected")
	}
	late := time.AfterFunc(helloTimeout, func() { reject(rejectMalformed) })
	typ, msg, err := ws.Read(ctx)
	if !late.Stop() || err != nil {
		ws.CloseNow()
		return
	}
	var st *stream
	var p pipe
	nonce := newNonce()
	var reason byte
	switch {
	case typ == websocket.MessageBinary && len(msg) >= 17 && msg[0] == msgHello:
		st, p, nonce, reason = s.hello(string(msg[1:17]), who, ws)
	case typ == websocket.MessageBinary && len(msg) >= 25 && msg[0] == msgResume:
		st, reason = s.resume(string(msg[1:17]), binary.LittleEndian.Uint64(msg[17:25]), who, ws)
	default:
		reason = rejectMalformed
	}
	if reason != 0 {
		reject(reason)
		return
	}
	if p != nil {
		// shortcut: a byte stream cannot be resumed, though its WELCOME says how long it would wait, as Rex's does; keep one for a resume when a client needs it.
		if ws.Write(ctx, websocket.MessageBinary, welcomeOf(newToken(), nonce)) != nil {
			ws.CloseNow() // as p finds, and ends what it has open
		}
		go keepalive(ctx, ws)
		p(ctx, ws)
		return
	}
	if st == nil {
		// A source the block lacks: a WELCOME, as Rex sends it, then the close.
		ws.Write(ctx, websocket.MessageBinary, welcomeOf(newToken(), nonce))
		ws.Close(websocket.StatusPolicyViolation, "data provider unavailable")
		return
	}
	b := st.b
	b.mu.Lock()
	welcome := welcomeOf([]byte(st.token), st.nonce)
	wake := st.wake
	b.mu.Unlock()
	// A client that has given up, as a host kept it waiting, may ask again.
	if err = ws.Write(ctx, websocket.MessageBinary, welcome); err == nil {
		go keepalive(ctx, ws)
		go st.write(ctx, ws, wake)
	}
	// What the client sends after the WELCOME is ignored.
	for err == nil {
		_, _, err = ws.Read(ctx)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.conn != ws || st.ended {
		return // a resume took it over, or it ended
	}
	st.conn = nil
	if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
		st.finish(websocket.StatusNormalClosure, "", false)
		return
	}
	st.expire = time.AfterFunc(reconnectWindow, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if st.conn == nil {
			st.finish(websocket.StatusGoingAway, "data provider canceled", false)
		}
	})
}

func welcomeOf(token []byte, nonce uint64) []byte {
	m := make([]byte, welcomeSize)
	m[0] = msgWelcome
	copy(m[1:17], token)
	binary.LittleEndian.PutUint32(m[20:24], uint32(reconnectWindow/time.Millisecond))
	binary.LittleEndian.PutUint64(m[24:32], nonce)
	return m
}

// hello starts a stream from a ticket, or returns the pipe of a byte
// stream, and its nonce. Neither, with no reason, is a data source the block
// lacks.
func (s *Server) hello(key, who string, ws *websocket.Conn) (*stream, pipe, uint64, byte) {
	s.mu.Lock()
	t := s.tickets[key]
	delete(s.tickets, key)
	if t == nil || time.Now().After(t.expires) || t.who != who {
		s.mu.Unlock()
		return nil, nil, 0, rejectUnknown
	}
	_, live := s.ctrls[t.asker()]
	rs, err := s.rsession(t.session)
	if !live || err != nil {
		s.mu.Unlock()
		return nil, nil, 0, rejectUnknown
	}
	if t.subprotocol != "" && t.subprotocol != ws.Subprotocol() {
		s.mu.Unlock()
		return nil, nil, 0, rejectSubprotocol
	}
	b := s.blocks[t.block]
	inSession := rs.hasBlock(t.block)
	owned := b != nil && b.owner != nil && b.owner.id == t.client.id
	s.mu.Unlock()
	if b == nil || !inSession {
		return nil, nil, 0, rejectUnavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for o := range b.streams {
		if o.isFor(t) {
			if o.conn != nil {
				return nil, nil, 0, rejectConnected
			}
			o.finish(websocket.StatusGoingAway, "data provider canceled", false)
		}
	}
	if b.closed {
		return nil, nil, 0, rejectUnavailable
	}
	if b.far != nil {
		b.mu.Unlock() // its host is asked, which may take long
		st, p, reason := s.helloFar(b, t, key, ws)
		b.mu.Lock()
		return st, p, t.nonce, reason
	}
	if ws.Subprotocol() == bytesProtocol {
		return nil, b.takePipe(t.ref), t.nonce, 0
	}
	if b.creator == audio {
		if t.ref != audioDataRef || ws.Subprotocol() != audioProtocol(b.flavor) {
			return nil, nil, t.nonce, 0
		}
		return nil, audioPipe(owned), t.nonce, 0
	}
	if b.vt == nil || t.ref != terminalDataRef || ws.Subprotocol() != terminalProtocol {
		return nil, nil, t.nonce, 0
	}
	st := &stream{b: b, client: t.client, via: t.via, who: who, ref: t.ref, sub: ws.Subprotocol(), nonce: t.nonce,
		token: string(newToken()), conn: ws, wake: make(chan struct{}, 1)}
	// The stream starts with libghostty's snapshot of the terminal, as
	// Rex's does; one taken inside an escape sequence carries its start.
	snap, err := b.vt.Snapshot()
	if err != nil {
		return nil, nil, 0, rejectFailed
	}
	st.push(snap)
	st.message(b.resizeMsg())
	if !b.theme.builtIn() {
		st.message(themeMsg{Type: "theme", Theme: b.theme})
	}
	if b.exited {
		st.message(exitMsg{Type: "child_exited", ExitCode: b.code})
	}
	b.streams[st] = struct{}{}
	b.reprocess.Store(true)
	if b.tui != nil {
		b.tui.revive()
	}
	return st, nil, t.nonce, 0
}

// resume continues a stream on a new connection, from the byte the
// client counted.
func (s *Server) resume(token string, count uint64, who string, ws *websocket.Conn) (*stream, byte) {
	s.mu.Lock()
	var st *stream
	for _, b := range s.blocks {
		b.mu.Lock()
		for o := range b.streams {
			if o.token == token {
				st = o
			}
		}
		b.mu.Unlock()
	}
	s.mu.Unlock()
	if st == nil {
		return nil, rejectUnknown
	}
	b := st.b
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case st.ended || st.who != who:
		return nil, rejectUnknown
	case st.sub != ws.Subprotocol():
		return nil, rejectSubprotocol
	case count > st.end():
		st.finish(websocket.StatusProtocolError, "data handshake rejected", false)
		return nil, rejectMalformed
	case count < st.start:
		st.finish(websocket.StatusTryAgainLater, "data handshake rejected", false)
		return nil, rejectUnavailable
	}
	if old := st.conn; old != nil {
		go old.CloseNow()
	}
	if st.expire != nil {
		st.expire.Stop()
	}
	st.conn, st.sent, st.token, st.wake = ws, count, string(newToken()), make(chan struct{}, 1)
	return st, 0
}

// reconnectRequired is why the server closes, with 1013, a stream whose
// reader is more than maxAhead behind, as Rex's does.
const reconnectRequired = "data reconnect required"

// A terminal gives the server what a program prints about a kilobyte at a
// time, and a message for each cost a system call and a wake-up at both
// ends for every kilobyte. So while output flows, a message smaller than
// gatherUnder waits for more, until gatherFor after the one before it.
const (
	gatherFor   = time.Millisecond
	gatherUnder = 16 << 10
)

// holdFor is how long a stream's writer waits before sending pending
// bytes, its last message having gone since ago: not at all after a
// pause, as for the echo of a key, nor for a message already large.
func holdFor(pending uint64, since time.Duration) time.Duration {
	if pending >= gatherUnder || since >= gatherFor {
		return 0
	}
	return gatherFor - since
}

// write sends the stream on its connection until the connection ends or
// another takes it over.
func (st *stream) write(ctx context.Context, ws *websocket.Conn, wake chan struct{}) {
	b := st.b
	var chunk []byte   // kept between messages
	var last time.Time // when the last message went
	// The connection closes when ctx ends, which is what a write given ctx
	// arranges anew for each of its frames: once here, the writes take a
	// context that never ends.
	stop := context.AfterFunc(ctx, func() { ws.CloseNow() })
	defer stop()
	for {
		b.mu.Lock()
		if st.conn != ws {
			b.mu.Unlock()
			return
		}
		end := st.end()
		if st.ended && (!st.drain || st.sent == end) {
			code, reason := st.code, st.reason
			b.mu.Unlock()
			stop() // the close is said in full, as before
			ws.Close(code, reason)
			return
		}
		if st.sent == end {
			b.mu.Unlock()
			select {
			case <-wake:
				continue
			case <-ctx.Done():
				return
			}
		}
		if d := holdFor(end-st.sent, time.Since(last)); d > 0 && !st.ended {
			b.mu.Unlock()
			time.Sleep(d)
			continue
		}
		last = time.Now()
		i := st.sent - st.start
		chunk = append(chunk[:0], st.buf[i:min(uint64(len(st.buf)), i+maxDataMessage)]...)
		b.mu.Unlock()
		if ws.Write(context.Background(), websocket.MessageBinary, chunk) != nil {
			return
		}
		b.mu.Lock()
		if st.conn == ws {
			st.sent += uint64(len(chunk))
		}
		b.mu.Unlock()
	}
}
