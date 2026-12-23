//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
)

// pingInterval is how often a connection is pinged, pingTimeout how long
// each ping waits for its pong, and pingMisses how many pings in a row
// may go unanswered before the connection closes.
var pingInterval, pingTimeout, pingMisses = 120 * time.Second, 60 * time.Second, 3

type connKey struct{}

// handler serves Rex's endpoints.
func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/control", s.serveControl)
	mux.HandleFunc("GET /api/data", s.serveData)
	mux.HandleFunc("GET /api/tailnet/dial", s.serveTailnetDial)
	mux.HandleFunc("GET /api/pairing/dial", servePairingDial)
	mux.HandleFunc("GET /api/help", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(apiHelp{HTTP: endpoints{"/api/help", "/api/control", "/api/data", "/llms.txt", "/llms.html"}, HelpAll: helpAll(s.offered())})
	})
	mux.HandleFunc("GET /llms.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Write([]byte(llmsText(s.offered())))
	})
	mux.HandleFunc("GET /llms.html", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// shortcut: the guide is shown as its Markdown, preformatted, where Rex renders it; render it if anyone reads it in a browser.
		fmt.Fprintf(w, "<!doctype html>\n<meta charset=\"utf-8\">\n<title>GoRex API</title>\n<pre>%s</pre>\n", html.EscapeString(llmsText(s.offered())))
	})
	return mux
}

// apiHelp is what GET /api/help serves: help.all's answer, after where
// the server serves its endpoints.
type apiHelp struct {
	HTTP endpoints `json:"http"`
	HelpAll
}

type endpoints struct {
	HelpPath     string `json:"help_path"`
	ControlPath  string `json:"control_path"`
	DataPath     string `json:"data_path"`
	LLMSTxtPath  string `json:"llms_txt_path"`
	LLMSHTMLPath string `json:"llms_html_path"`
}

// peer is who is at the other end of a request's connection.
func peer(r *http.Request) principal {
	c, ok := r.Context().Value(connKey{}).(net.Conn)
	if !ok {
		panic("rex: a request without its connection")
	}
	if tc, ok := c.(*tailnetConn); ok {
		return tc.principal()
	}
	if _, ok := c.(*tailnetdConn); ok {
		return r.Context().Value(principalKey{}).(principal)
	}
	if _, ok := c.(*net.TCPConn); ok {
		return anonymous(c)
	}
	return peerPrincipal(c)
}

// wsConn is a control connection of a client. What it sends waits in out
// and goes out in order from one goroutine, so that a slow client never
// holds up the server.
type wsConn struct {
	ws *websocket.Conn
	// nc is the connection it came on.
	nc net.Conn
	// rev is the API revision the connection speaks.
	rev  int
	mu   sync.Mutex
	out  [][]byte
	evts []bool
	// backlog is the size of the events in out, and seq the last event's
	// number.
	backlog int
	seq     uint64
	pending map[string]bool
	// calls are the client.perform requests waiting for this
	// connection's reply, by the call_id of the event that asked, the
	// last of which was callSeq.
	calls   map[string]*pendingCall
	callSeq uint64
	// relays are the calls on its other servers the client was asked to
	// make for a configuration file action, by their call_id (calls_relay.go).
	relays map[string]chan replyIn
	// lastOrdered is the id of the last request of a method run in
	// order, and orderedAfter the one before it, which client.action
	// gives.
	lastOrdered, orderedAfter string
	// free frees the line of requests of the client.action that runs,
	// which a question it asks does; prompt is the question the
	// connection shows, as promptCall.
	free       func()
	prompt     *openPrompt
	promptCall string
	closed     bool
	wake       chan struct{}
	// done is closed once the connection has ended.
	done chan struct{}
}

func newWSConn(ws *websocket.Conn, rev int) *wsConn {
	return &wsConn{ws: ws, rev: rev, pending: map[string]bool{}, calls: map[string]*pendingCall{}, wake: make(chan struct{}, 1), done: make(chan struct{})}
}

// queue puts a message out; an event counts to the backlog, past which
// the connection closes.
func (w *wsConn) queue(b []byte, event bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.out, w.evts = append(w.out, b), append(w.evts, event)
	if event {
		w.backlog += len(b)
		if w.backlog > maxBacklog {
			// The rest goes no more: the close follows what is on its way.
			w.out, w.evts = nil, nil
			w.closeLocked(websocket.StatusPolicyViolation, "event backlog exceeded")
			return
		}
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// dropped is the payload of an event_dropped, but for its size.
type dropped struct {
	EventType      string `json:"event_type"`
	SessionID      string `json:"session_id,omitempty"`
	BlockID        string `json:"block_id,omitempty"`
	CreatorName    string `json:"creator_name,omitempty"`
	BlockEventName string `json:"block_event_name,omitempty"`
	Size           int    `json:"size"`
}

// maxEvent is the largest message an event may be, the message limit
// but in tests.
var maxEvent = maxMessageBytes

// event numbers an event and puts it out. One larger than a message may
// be goes as an event_dropped of the same number, which drop describes.
func (w *wsConn) event(e Event, drop dropped) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	if w.rev < newest {
		var ok bool
		if e, ok = downgradeEvent(e, w.rev); !ok {
			w.mu.Unlock()
			return
		}
	}
	w.seq++
	seq := w.seq
	w.mu.Unlock()
	b, _ := json.Marshal(eventMsg{Type: "event", Seq: seq, Payload: e})
	if len(b) > maxEvent && w.rev < since["event_dropped"] {
		return // shortcut: a gap in seq where Rex's numbering is unseen; check against Rex once an event can be made that large there
	}
	if len(b) > maxEvent {
		inner, _ := json.Marshal(e)
		drop.Size = len(inner)
		d, _ := json.Marshal(drop)
		b, _ = json.Marshal(eventMsg{Type: "event", Seq: seq, Payload: Event{Type: "event_dropped", Payload: d}})
	}
	w.queue(b, true)
}

// lastSeq is the number of the last event queued.
func (w *wsConn) lastSeq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seq
}

func (w *wsConn) close(code websocket.StatusCode, reason string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeLocked(code, reason)
}

func (w *wsConn) closeLocked(code websocket.StatusCode, reason string) {
	if w.closed {
		return
	}
	w.closed = true
	go w.ws.Close(code, reason)
}

// drop ends the connection without a close frame, its peer reading EOF.
func (w *wsConn) drop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		w.closed = true
		go w.ws.CloseNow()
	}
}

// write writes what is queued until the connection ends.
func (w *wsConn) write(ctx context.Context) {
	for {
		w.mu.Lock()
		if len(w.out) == 0 {
			w.mu.Unlock()
			select {
			case <-w.wake:
				continue
			case <-ctx.Done():
				return
			}
		}
		b, event := w.out[0], w.evts[0]
		w.out, w.evts = w.out[1:], w.evts[1:]
		w.mu.Unlock()
		if err := w.ws.Write(ctx, websocket.MessageText, b); err != nil {
			return
		}
		if event {
			w.mu.Lock()
			w.backlog -= len(b)
			w.mu.Unlock()
		}
	}
}

// keepalive pings a connection on Rex's schedule, closing it after too
// many pings in a row go unanswered.
func keepalive(ctx context.Context, ws *websocket.Conn) { ping(ctx, ws, pingInterval, pingTimeout) }

// ping pings a connection every so often, each ping waiting timeout for its
// pong, and closes it after pingMisses in a row without one.
func ping(ctx context.Context, ws *websocket.Conn, every, timeout time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	misses := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		err := ws.Ping(pctx)
		cancel()
		if err == nil {
			misses = 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if misses++; misses >= pingMisses {
			ws.Close(websocket.StatusGoingAway, "keepalive timeout")
			return
		}
	}
}

// serveControl serves a control connection: its hello, then its
// requests, their responses and the events of its client.
func (s *Server) serveControl(w http.ResponseWriter, r *http.Request) {
	who := peer(r)
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{controlProtocol},
		CompressionMode: websocket.CompressionNoContextTakeover,
	})
	if err != nil {
		return
	}
	defer ws.CloseNow() // a client that ends without a close frame leaves this side open
	if ws.Subprotocol() != controlProtocol {
		ws.Close(websocket.StatusProtocolError, "protocol error")
		return
	}
	ws.SetReadLimit(maxMessageBytes)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hctx, hcancel := context.WithTimeout(ctx, helloTimeout)
	typ, b, err := ws.Read(hctx)
	hcancel()
	if err != nil {
		ws.CloseNow() // no hello in time: dropped without a close frame, as Rex
		return
	}
	var h hello
	switch {
	case typ != websocket.MessageText:
		ws.Close(websocket.StatusUnsupportedData, "protocol error")
		return
	case !utf8.Valid(b):
		ws.Close(websocket.StatusInvalidFramePayloadData, "protocol error")
		return
	}
	if json.Unmarshal(b, &h) != nil || h.Type != "hello" {
		ws.Close(websocket.StatusProtocolError, "protocol error")
		return
	}
	rev, refused := negotiate(h)
	if refused != "" {
		ws.Close(websocket.StatusPolicyViolation, refused)
		return
	}
	conn := newWSConn(ws, rev)
	conn.nc = r.Context().Value(connKey{}).(net.Conn)
	c, resumed := s.join(conn, who, h)
	if c == nil {
		ws.Close(websocket.StatusGoingAway, "server stopping")
		return
	}
	welcome, _ := json.Marshal(welcomeMsg{
		Type: "welcome", Protocol: controlProtocol, Limits: limits{MaxMessageBytes: maxMessageBytes},
		Client: &welcomeClient{ID: c.id, ReconnectToken: c.token, Resumed: resumed},
		// As Rex's, at every revision: server.status's device_policy is
		// left out only when there is no policy.
		Features:    []string{"device_policy"},
		APIRevision: rev, APIServerRevision: apiRevision,
	})
	conn.queue(welcome, false)
	if resumed {
		s.mu.Lock()
		if !c.lostAt.IsZero() {
			c.lostAt = time.Time{}
			s.connectionBack(c)
		}
		s.mu.Unlock()
	}
	go conn.write(ctx)
	go keepalive(ctx, ws)
	// The ordered methods run one at a time, in the order they came, as
	// Rex's do; readRequests runs the others as they come.
	reqs := make(chan request, 256)
	go func() {
		for req := range reqs {
			s.mu.Lock()
			conn.orderedAfter, conn.lastOrdered = conn.lastOrdered, req.ID
			s.mu.Unlock()
			if waitsForHost(req) {
				go s.serveRequest(c, conn, req)
				continue
			}
			if req.Method != "client.action" {
				s.serveRequest(c, conn, req)
				continue
			}
			// An action that asks the person a question lets the
			// requests after it run while the question waits.
			freed := make(chan struct{})
			free := sync.OnceFunc(func() { close(freed) })
			s.mu.Lock()
			conn.free = free
			s.mu.Unlock()
			go func() {
				s.serveRequest(c, conn, req)
				free()
			}()
			<-freed
		}
	}()
	err = s.readRequests(ctx, c, conn, reqs)
	close(reqs)
	cancel()
	close(conn.done)
	s.leave(c, conn, websocket.CloseStatus(err) == -1)
}

// readRequests reads a connection's messages until it ends, closing it
// when it breaks the protocol.
func (s *Server) readRequests(ctx context.Context, c *ctrl, conn *wsConn, reqs chan<- request) error {
	for {
		typ, b, err := conn.ws.Read(ctx)
		if err != nil {
			return err
		}
		switch {
		case typ != websocket.MessageText:
			conn.close(websocket.StatusUnsupportedData, "protocol error")
			continue
		case !utf8.Valid(b):
			conn.close(websocket.StatusInvalidFramePayloadData, "protocol error")
			continue
		}
		var msg map[string]json.RawMessage
		var kind string
		if json.Unmarshal(b, &msg) != nil || json.Unmarshal(msg["type"], &kind) != nil {
			conn.close(websocket.StatusProtocolError, "protocol error")
			continue
		}
		if kind == "hello" {
			conn.close(websocket.StatusProtocolError, "protocol error")
			continue
		}
		if kind != "request" {
			continue // a newer client's message
		}
		var req request
		// As Rex's, a request must name its method.
		ok := json.Unmarshal(msg["id"], &req.ID) == nil && req.ID != "" && json.Unmarshal(msg["method"], &req.Method) == nil && req.Method != ""
		conn.mu.Lock()
		dup := conn.pending[req.ID]
		if ok && !dup {
			conn.pending[req.ID] = true
		}
		conn.mu.Unlock()
		if !ok || dup {
			conn.close(websocket.StatusProtocolError, "protocol error")
			continue
		}
		req.Payload = msg["payload"]
		if raw := msg["forwarded_for"]; raw != nil && json.Unmarshal(raw, &req.ForwardedFor) != nil {
			conn.close(websocket.StatusProtocolError, "protocol error")
			continue
		}
		if !ordered[req.Method] {
			go s.serveRequest(c, conn, req)
			continue
		}
		reqs <- req
	}
}

// serveRequest runs a request and queues its response.
func (s *Server) serveRequest(c *ctrl, conn *wsConn, req request) {
	res := response{Type: "response", ID: req.ID, Seq: conn.lastSeq()}
	payload, name := req.Payload, s.compatName(req.Method, req.Payload)
	var err error
	if conn.rev < newest {
		if err = tooLow(req.Method, name, conn.rev); err == nil {
			payload, err = upgrade(name, payload, conn.rev)
		}
	}
	var data any
	if err == nil {
		c, err = s.actingAs(c, req)
	}
	if err == nil {
		data, err = s.run(c, req.Method, payload, false)
	}
	if err == nil {
		res.Payload, err = json.Marshal(data)
		if err == nil && conn.rev < newest {
			res.Payload = downgrade(name, res.Payload, conn.rev)
		}
		if err == nil && len(res.Payload) > maxMessageBytes-1024 {
			res.Payload, err = nil, apiErr(CodeTooLarge, "the result of %s is larger than the message limit", req.Method)
		}
		if err == nil && c.via != nil {
			res.IssuedTickets = s.issuedWith(res.Payload)
		}
	}
	if err != nil {
		var ae *APIError
		if !errors.As(err, &ae) {
			ae = apiErr(CodeInternal, "%v", err).(*APIError)
		}
		res.Error = &wireError{Code: ae.Code, Message: ae.Msg, Status: ae.Status}
		if ae.Code == CodeBlockUnavailable && conn.rev < since["block_availability_changed"] {
			res.Error.Code = CodeConflict // as Rex tells a peer older than revision 42
		}
	}
	b, _ := json.Marshal(res)
	conn.mu.Lock()
	delete(conn.pending, req.ID)
	conn.mu.Unlock()
	conn.queue(b, false)
}

// run calls a method and saves what it changed. A configuration file's
// Lua calls with anySession, which asks no attachment of c, as Rex's do.
func (s *Server) run(c *ctrl, name string, params json.RawMessage, anySession bool) (any, error) {
	data, m, err := s.call(c, name, params, anySession)
	if err == nil && !m.readOnly {
		s.save()
	}
	return data, err
}

// join makes the connection's client: the one its reconnect token names,
// when it is the same principal's, or a new one; none once the server is
// stopping.
func (s *Server) join(conn *wsConn, who principal, h hello) (c *ctrl, resumed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return nil, false
	}
	if h.ReconnectToken != "" {
		for o := range s.ctrls {
			if o.token == h.ReconnectToken && o.principal.Display == who.Display && o.principal.Kind == who.Kind {
				c, resumed = o, true
				break
			}
		}
	}
	fresh := c == nil
	if fresh {
		s.ctrlSeq++
		c = &ctrl{id: newID("client"), seq: s.ctrlSeq, connected: time.Now(), sessions: map[string]attachment{}}
		s.ctrls[c] = struct{}{}
	}
	before := c.listed()
	if c.expire != nil {
		c.expire.Stop()
		c.expire = nil
	}
	if old := c.conn; old != nil {
		old.close(websocket.StatusPolicyViolation, "replaced by a reconnection")
	}
	c.conn, c.principal, c.token = conn, who, b64(newToken())
	if h.Client != nil {
		label := c.label
		c.info = clean(*h.Client)
		if c.info.Label == "" || checkClientLabel(c.info.Label) != nil {
			c.info.Label = label
		}
		c.label = c.info.Label
	}
	switch after := c.listed(); {
	case fresh:
		s.serverEvent("client_joined", clientJoined{Client: after}, "all")
	case after.Info != before.Info:
		s.clientChanged(c)
	}
	return c, resumed
}

// clean cuts what a client says of itself to Rex's limits.
func clean(in clientInfo) clientInfo {
	cut := func(s string) string {
		if len(s) > 256 {
			s = s[:256]
		}
		return s
	}
	return clientInfo{Kind: cut(in.Kind), Platform: cut(in.Platform), Name: cut(in.Name), Version: cut(in.Version), Label: cut(in.Label)}
}

// leave ends a client whose connection ended, or keeps it a while to
// reconnect when the connection dropped and it has something to keep.
func (s *Server) leave(c *ctrl, conn *wsConn, dropped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropRequests(c, conn)
	if conn.prompt != nil {
		s.leavePrompt(conn, nil)
	}
	if c.conn != conn {
		return // a reconnection took the client over
	}
	c.conn = nil
	s.idleFrom = time.Now()
	if dropped && len(c.sessions) > 0 && !s.stopping {
		c.lostAt = time.Now()
		s.connectionLost(c)
		c.expire = time.AfterFunc(reconnectWindow, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if c.conn == nil {
				s.endClient(c)
			}
		})
		return
	}
	s.endClient(c)
}

// endClient forgets a client, taking it out of its sessions and ending
// the data streams it opened.
func (s *Server) endClient(c *ctrl) {
	for _, rs := range s.rsessions {
		if _, attached := c.sessions[rs.model.ID]; !attached && s.releaseAll(c, rs) {
			s.bump(rs) // it owned a block by a request forwarded for it
		}
		kill(s.detach(c, rs))
	}
	kill(s.free(c, "request", func(*closeHold) bool { return true }))
	delete(s.ctrls, c)
	if c.scripts != nil {
		go c.scripts.Close()
		c.scripts = nil
	}
	s.serverEvent("client_left", clientLeft{ClientID: c.id}, "all")
	for _, b := range s.blocks {
		delete(b.desired, c)
		delete(b.themes, c)
		b.endStreams(func(st *stream) bool { return st.client == c || st.via == c }, websocket.StatusGoingAway, "data provider canceled")
	}
}

// serve serves Rex's endpoints on the listeners until the server quits.
func (s *Server) serve() {
	h := admit(s.handler())
	newSrv := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:     h,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
			ErrorLog:    log.New(log.Writer(), "rex: http: ", 0),
		}
	}
	// Built-in Tailscale's node is served by srv, each listener by its own.
	srv := newSrv(h)
	s.mu.Lock()
	s.httpSrv = srv
	for i := range s.listeners {
		l := &s.listeners[i]
		l.live = &liveConns{conns: map[net.Conn]struct{}{}}
		l.srv = newSrv(l.live.track(h))
		for _, ln := range l.lns {
			go l.srv.Serve(ln)
		}
	}
	s.mu.Unlock()
	go s.watchPolicy(policyEvery, policyRecheck)
	if t := s.opts.Tailscale; t.On {
		in := tailscaleEnableIn{AllowTailnetMembers: t.AllowMembers, AuthKey: t.AuthKey, AdvertiseTags: t.Tags}
		if _, err := s.tailscaleEnable(nil, in); err != nil {
			log.Printf("rex: tailscale: %v", err)
		}
	}
	<-s.quit
	srv.Close()
	s.mu.Lock()
	for _, l := range s.listeners {
		l.srv.Close()
	}
	s.mu.Unlock()
	s.closeTailnet()
	s.mu.Lock()
	s.stopping = true
	// Rex drops its clients' connections as it stops, with no close frame.
	for c := range s.ctrls {
		if c.conn != nil {
			c.conn.drop()
		}
	}
	for _, b := range s.blocks {
		b.endStreams(func(*stream) bool { return true }, websocket.StatusGoingAway, "data provider canceled")
	}
	s.mu.Unlock()
}
