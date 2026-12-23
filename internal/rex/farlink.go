//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"gorex/internal/rexlua"

	"github.com/coder/websocket"
)

// A block can run on a host of the server's list, as Rex's API revision 45
// has it. The server is then a client of the host's server: over one
// connection, the link, it makes the blocks, passes on what its own clients
// ask of them (far.go), and hears their events.
//
// Whatever the host sends is outside input. It is bounded, it reaches only the
// blocks made there, and nothing waits for it with one of the server's locks
// held.
//
// Unlike Rex, which connects to every host as it is put in the list, the
// server connects when a block on the host is first asked for, and hangs up a
// while after the last one has gone.

// hostLimits is how long the server waits for a host.
type hostLimits struct {
	dial   time.Duration // to connect to one endpoint, ssh's login included
	answer time.Duration // for what the server itself asks
	call   time.Duration // for a client's call to a block
	ping   time.Duration // between pings, each of which waits as long
	linger time.Duration // before an unused link closes
	retry  time.Duration // at most, between tries to connect
	// cleanup is how long the server goes on trying to reach a host only to
	// close what it left there.
	cleanup time.Duration
}

// hostWaits is what a server starts with.
var hostWaits = hostLimits{dial: 20 * time.Second, answer: 15 * time.Second, call: 2 * time.Minute, ping: 15 * time.Second, linger: 10 * time.Second, retry: time.Minute, cleanup: time.Hour}

const (
	hostRetry      = 250 * time.Millisecond
	hostRevision   = 46 // the oldest with forwarded_for
	maxUnanswered  = 1024
	maxHostEvent   = 256 << 10
	maxHostMessage = 1 << 10 // of an error's text
	// maxHostEvents is how much a host's events may take a second. The rest are
	// dropped: a client that reads slowly is hung up on for its backlog.
	maxHostEvents = 1 << 20
	// maxHostUI is how many kinds of user interface a flavor may name; every
	// view of its session repeats them.
	maxHostUI = 16
)

// hostUnreachable is a block's availability while its host is away, as Rex's.
var hostUnreachable = Availability{State: "unavailable", Reason: "host_unreachable", Message: "the block's host cannot be reached"}

// hostAwaited is that of a block of before the server started, until its host is
// reached.
var hostAwaited = Availability{State: "unavailable", Reason: "creator_missing", Message: "the block waits for its host to be reached"}

// SSHRoute is a way to one host's server over ssh. Dial connects through
// connect, which is given how to open a connection to the server, and Close
// ends every ssh process of the route.
type SSHRoute interface {
	Dial(ctx context.Context, connect SSHConnect) (*Client, error)
	Close()
}

// SSHConnect says hello to a server reached through dial.
type SSHConnect func(ctx context.Context, dial DialFunc) (*Client, error)

// hostLink is the server's connection to a host that runs blocks of its
// sessions, dropped and made again as need be. Its lock comes after the
// server's.
type hostLink struct {
	s      *Server
	host   string // its ID in the host list
	ctx    context.Context
	cancel context.CancelFunc
	kick   chan struct{} // cuts the wait before the next try short
	ended  chan struct{} // closed once run has returned

	mu     sync.Mutex
	client *Client       // nil while the host is away
	tried  chan struct{} // closed as a try to connect ends, and made anew
	err    error         // why the last try failed
	// creators are the host's, by flavor, and hostID its own host_id.
	creators map[string]*blockCreator
	hostID   string
	// sessions are the host's sessions that hold blocks, by the session here
	// they are for.
	sessions map[string]*farSession
	uses     int // creates under way
	// While blocks are being made, the events of blocks not yet known wait in
	// early.
	making int
	early  []hostEvent
	// heard is how much its events took since the second that began then.
	heard      int
	heardSince time.Time
	// closing is what to close on the host once it is back.
	closing []hostLeft
}

// farSession is a session on the host, made for a session here.
type farSession struct {
	making sync.Mutex // held while it is made
	label  string     // of the session here as it was made
	id     string
	blocks map[string]*block // by their IDs on the host
	uses   int               // blocks on their way
	lost   []string          // flavors asked for whose answers never came
}

// hostLeft is what to end on a host: a block, a session, or both.
type hostLeft struct {
	Session string `json:"session"`
	Block   string `json:"block,omitempty"`
	Destroy bool   `json:"destroy,omitempty"` // the session too
}

// hostEvent is an event of a block's on the host.
type hostEvent struct {
	session, block, typ, name string
	payload                   json.RawMessage
}

// link returns the link to a host of the list, in use until done is called;
// s.mu is held.
func (s *Server) link(host string) (l *hostLink, done func()) {
	l = s.links[host]
	if l == nil {
		l = &hostLink{s: s, host: host, kick: make(chan struct{}, 1), ended: make(chan struct{}), tried: make(chan struct{}), sessions: map[string]*farSession{}}
		l.ctx, l.cancel = context.WithCancel(context.Background())
		if s.links == nil {
			s.links = map[string]*hostLink{}
		}
		s.links[host] = l
		go l.run()
	}
	l.mu.Lock()
	l.uses++
	l.mu.Unlock()
	return l, func() {
		l.mu.Lock()
		l.uses--
		l.mu.Unlock()
		l.release()
	}
}

// idle reports whether nothing here needs the link; l.mu is held.
func (l *hostLink) idle() bool { return l.uses == 0 && len(l.sessions) == 0 && len(l.closing) == 0 }

// release ends the link when nothing needs it any more: at once when it is
// down, else after a while.
func (l *hostLink) release() {
	l.mu.Lock()
	idle, up := l.idle(), l.client != nil
	l.mu.Unlock()
	if !idle {
		return
	}
	end := func() {
		l.s.mu.Lock()
		defer l.s.mu.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.idle() && l.s.links[l.host] == l {
			delete(l.s.links, l.host)
			l.cancel()
		}
	}
	if !up {
		end()
		return
	}
	time.AfterFunc(l.s.hostWaits.linger, end)
}

// run keeps the link up until it is cancelled.
func (l *hostLink) run() {
	defer close(l.ended)
	wait, away := hostRetry, time.Now()
	for {
		c, hangUp, err := l.connect()
		l.publish(c, err)
		if c != nil {
			up := time.Now()
			l.watch(c)
			// One that hangs up each time it is met is dialled about once a
			// second; after a link that lasted, at once.
			if wait = min(wait, 4*hostRetry); time.Since(up) > wait {
				wait = hostRetry
			}
			hangUp()
			away = time.Now()
			l.dropped()
		}
		if l.ctx.Err() != nil {
			return
		}
		l.forget(away)
		select {
		case <-l.ctx.Done():
			return
		case <-l.kick:
		case <-time.After(wait):
		}
		wait = min(2*wait, l.s.hostWaits.retry)
	}
}

// forget gives up what is left to close on a host away for too long.
func (l *hostLink) forget(away time.Time) {
	l.mu.Lock()
	n := len(l.closing)
	if n == 0 || len(l.sessions) > 0 || time.Since(away) < l.s.hostWaits.cleanup {
		l.mu.Unlock()
		return
	}
	l.closing = nil
	l.mu.Unlock()
	log.Printf("rex: %s stayed away: %d blocks closed here may still run there", l.host, n)
	l.release()
}

// connect makes one try at each of the host's endpoints, and finds the
// sessions and blocks of before again. hangUp ends what the connection needs.
func (l *hostLink) connect() (c *Client, hangUp func(), err error) {
	label, endpoints, err := l.s.endpointsOf(l.host)
	if err != nil {
		return nil, nil, err
	}
	var errs []error
	for _, e := range endpoints {
		ctx, cancel := context.WithTimeout(l.ctx, l.s.hostWaits.dial)
		c, hangUp, err = l.s.dialHost(ctx, e)
		cancel()
		if err == nil {
			// It may have events to tell as soon as it is asked anything.
			c.OnEvent(l.hear)
			if err = l.meet(c); err == nil {
				return c, hangUp, nil
			}
			hangUp()
		}
		errs = append(errs, fmt.Errorf("%s: %w", e, err))
		if l.ctx.Err() != nil {
			break
		}
	}
	return nil, nil, fmt.Errorf("connecting to host %q: %w", label, errors.Join(errs...))
}

// endpointsOf returns the label and endpoints a host of the list has now.
func (s *Server) endpointsOf(host string) (string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, err := s.listedHost(host)
	if err != nil {
		return "", nil, err
	}
	if h == nil {
		return "", nil, errors.New("no such host")
	}
	var r hostRecord
	if err := json.Unmarshal(h.raw, &r); err != nil {
		return "", nil, err
	}
	return r.Label, r.Endpoints, nil
}

// listedHost is the host of the list with an ID, nil when there is none; s.mu
// is held.
func (s *Server) listedHost(id string) (*listedHost, error) {
	f, err := s.readHosts()
	if err != nil {
		return nil, err
	}
	list, _ := s.hostList(f)
	i := slices.IndexFunc(list, func(h listedHost) bool { return rexlua.CanonicalID("host", h.id) == id })
	if i < 0 {
		return nil, nil
	}
	return &list[i], nil
}

// dialHost connects to a host's server at endpoint, as one server to another.
func (s *Server) dialHost(ctx context.Context, endpoint string) (*Client, func(), error) {
	info := clientInfo{Kind: "other", Platform: platform(), Name: "GoRex server", Version: Version}
	hello := func(hc *http.Client, base string) (*Client, error) {
		return sayHelloFrom(ctx, hc, base, info, "", hostRevision)
	}
	direct := func(c *Client, err error) (*Client, func(), error) {
		if err != nil {
			return nil, nil, err
		}
		return c, func() { c.ws.CloseNow() }, nil
	}
	switch {
	case strings.HasPrefix(endpoint, "ssh://"):
		if s.opts.SSH == nil {
			return nil, nil, errors.New("this server has no way to run ssh")
		}
		route, err := s.opts.SSH(endpoint)
		if err != nil {
			return nil, nil, err
		}
		c, err := route.Dial(ctx, func(ctx context.Context, dial DialFunc) (*Client, error) {
			return sayHelloFrom(ctx, clientThrough(dial), socketBase, info, "", hostRevision)
		})
		if err != nil {
			route.Close()
			return nil, nil, err
		}
		return c, func() { c.ws.CloseNow(); route.Close() }, nil
	case strings.HasPrefix(endpoint, "unix://"), strings.HasPrefix(endpoint, "npipe://"):
		u, err := url.Parse(endpoint)
		if err != nil || u.Path == "" {
			return nil, nil, fmt.Errorf("%q names no socket", endpoint)
		}
		return direct(hello(socketClient(filepath.FromSlash(u.Path)), socketBase))
	}
	var errs []error
	for _, u := range ProbeURLs(endpoint) {
		hc, base := urlClient(u, s.sock)
		c, err := hello(hc, base)
		if err == nil {
			return direct(c, nil)
		}
		errs = append(errs, err)
	}
	return nil, nil, errors.Join(errs...)
}

// ask calls a method of the host for the server itself, in bounded time.
func (l *hostLink) ask(c *Client, method string, params, out any) error {
	ctx, cancel := context.WithTimeout(l.ctx, l.s.hostWaits.answer)
	defer cancel()
	return hostError(c.CallContext(ctx, method, params, out))
}

// isID reports whether a host gave a well-formed ID of a kind.
func isID(kind, id string) bool { return rexlua.IDError(kind, id) == "" }

// meet asks a host just reached for its creators, then finds the blocks it
// runs for this server, making those it has lost anew, as Rex does.
func (l *hostLink) meet(c *Client) error {
	var list struct {
		Creators []struct {
			Name    string   `json:"name"`
			HostID  string   `json:"host_id"`
			Flavors []flavor `json:"flavors"`
			API     blockAPI `json:"api"`
		} `json:"creators"`
	}
	if err := l.ask(c, "block_creator.list", map[string]any{}, &list); err != nil {
		return err
	}
	creators, hostID := map[string]*blockCreator{}, ""
	for _, cr := range list.Creators {
		if !flavorName.MatchString(cr.Name) {
			continue
		}
		if isHostID(cr.HostID) {
			hostID = cr.HostID
		}
		cleanAPI(&cr.API)
		made := &blockCreator{name: cr.Name, flavors: cr.Flavors, declared: &cr.API}
		for _, f := range cr.Flavors {
			long := slices.ContainsFunc(f.UI, func(kind string) bool { return len(kind) > 64 })
			if name, ok := strings.CutPrefix(f.Flavor, cr.Name+"."); ok && !strings.Contains(name, ".") && len(f.UI) <= maxHostUI && !long {
				creators[f.Flavor] = made
			}
		}
	}
	l.mu.Lock()
	l.creators, l.hostID = creators, hostID
	sessions := map[string]*farSession{}
	for here, fs := range l.sessions {
		sessions[here] = fs
	}
	closing := slices.Clone(l.closing)
	l.mu.Unlock()
	for _, left := range closing { // which only a client attached to the session may close
		var ae *APIError
		if err := l.ask(c, "session.attach", inSession{SessionID: left.Session}, nil); err != nil && !errors.As(err, &ae) {
			return err
		}
	}
	for here, fs := range sessions {
		if err := l.find(c, here, fs); err != nil {
			return err
		}
	}
	return nil
}

// cleanAPI takes out of an API a host declares what would drive the terminal
// that rex block inspect prints it in.
func cleanAPI(api *blockAPI) {
	maps.DeleteFunc(api.Events, func(name string, _ any) bool { return !eventName(name) })
	maps.DeleteFunc(api.Methods, func(name string, _ apiMethod) bool { return !eventName(name) })
	for name, m := range api.Methods {
		m.Description = shown(m.Description)
		for i, a := range m.Actions {
			m.Actions[i].Name, m.Actions[i].Title = shown(a.Name), shown(a.Title)
		}
		api.Methods[name] = m
	}
}

// isHostID reports whether a host's own host_id is fit to show: a word.
func isHostID(id string) bool {
	return id != "" && len(id) <= 128 && strings.IndexFunc(id, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) < 0
}

// find attaches to a session on the host again, and makes the blocks it has
// lost anew with the options they were made with. One that cannot be made
// again closes.
func (l *hostLink) find(c *Client, here string, fs *farSession) error {
	l.mu.Lock()
	id := fs.id
	blocks := map[string]*block{}
	for far, b := range fs.blocks {
		blocks[far] = b
	}
	l.mu.Unlock()
	if id == "" {
		return nil // no block was ever made in it
	}
	there := map[string]bool{}
	var ae *APIError
	l.mu.Lock()
	l.making++ // what a block made anew tells before its ID is known waits
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if l.making--; l.making == 0 {
			l.early = nil
		}
		l.mu.Unlock()
	}()
	err := l.ask(c, "session.attach", inSession{SessionID: id}, nil)
	if err == nil {
		var list struct {
			Blocks []struct {
				ID        string `json:"block_id"`
				Flavor    string `json:"flavor"`
				Placement string `json:"placement"`
			} `json:"blocks"`
		}
		if err := l.ask(c, "session.list_blocks", inSession{SessionID: id}, &list); err != nil {
			return err
		}
		l.mu.Lock()
		for _, b := range list.Blocks {
			there[b.ID] = true
			// One whose making was not answered before the link broke.
			if i := slices.Index(fs.lost, b.Flavor); i >= 0 && blocks[b.ID] == nil && b.Placement != "placed" && isID("block", b.ID) {
				fs.lost = slices.Delete(fs.lost, i, i+1)
				l.closing = append(l.closing, hostLeft{Session: id, Block: b.ID})
			}
		}
		fs.lost = nil
		l.mu.Unlock()
	} else if !errors.As(err, &ae) || ae.Code != CodeSessionNotFound {
		return err
	}
	if len(there) == 0 && err != nil {
		if id, err = l.newSession(c, here, fs); err != nil {
			return err
		}
		l.mu.Lock()
		fs.id = id
		l.mu.Unlock()
	}
	for far, b := range blocks {
		if there[far] {
			continue
		}
		again, err := l.newBlock(c, id, b.flavor, b.far.options)
		l.mu.Lock()
		if err != nil && !errors.As(err, &ae) {
			fs.lost = append(fs.lost, b.flavor)
			l.mu.Unlock()
			return err
		}
		still, ended := fs.blocks[far] == b, false
		delete(fs.blocks, far)
		if err == nil && fs.blocks[again] != nil {
			err = errors.New("the host gave a block ID twice")
		}
		switch {
		case err == nil && still:
			fs.blocks[again], b.far.id = b, again
			ended = l.heardEarly(b)
		case err == nil: // closed here meanwhile
			l.closing = append(l.closing, hostLeft{Session: id, Block: again, Destroy: l.sessions[here] != fs})
		}
		l.mu.Unlock()
		if ended {
			b.far.gone(b)
		}
		if err != nil && still {
			log.Printf("rex: block %s could not be made again on %s: %v", b.id, l.host, err)
			b.far.gone(b)
		}
	}
	return nil
}

// newSession makes the session on the host for one here, and attaches to it.
func (l *hostLink) newSession(c *Client, here string, fs *farSession) (string, error) {
	label := fs.label
	l.s.mu.Lock()
	if rs, err := l.s.rsession(here); err == nil {
		label = rs.model.Label
	}
	l.s.mu.Unlock()
	if label == "" {
		label = "session"
	}
	const mark = " (remote)" // Rex's
	if r := []rune(label); len(r)+len(mark) > 128 {
		label = string(r[:128-len(mark)])
	}
	drop := func(id string) {
		p, _ := json.Marshal(inSession{SessionID: id})
		c.post(request{Method: "session.attach", Payload: p}) // which ending it takes
		l.mu.Lock()
		defer l.mu.Unlock()
		l.leave(hostLeft{Session: id, Destroy: true})
	}
	id, err := l.made(func() (string, error) {
		var out createOut
		err := hostError(c.CallContext(context.Background(), "session.create", map[string]string{"label": label + mark}, &out))
		if err == nil && !isID("session", out.SessionID) {
			err = apiErr(CodeInternal, "the host answered with no session ID")
		}
		return out.SessionID, err
	}, drop)
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	for _, o := range l.sessions {
		if o != fs && o.id == id {
			l.mu.Unlock()
			return "", apiErr(CodeInternal, "the host gave a session ID twice")
		}
	}
	l.mu.Unlock()
	if err := l.ask(c, "session.attach", inSession{SessionID: id}, nil); err != nil {
		drop(id)
		return "", err
	}
	return id, nil
}

// made is the ID of what ask has the host make. What the host makes too late
// is dropped.
func (l *hostLink) made(ask func() (string, error), drop func(id string)) (string, error) {
	type answer struct {
		id  string
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		id, err := ask()
		ch <- answer{id, err}
	}()
	select {
	case a := <-ch:
		return a.id, a.err
	case <-time.After(l.s.hostWaits.answer):
	case <-l.ctx.Done():
	}
	go func() {
		if a := <-ch; a.err == nil {
			drop(a.id)
		}
	}()
	return "", errHostSlow
}

// heardEarly gives a block, whose ID on the host has just become known, its
// events of before that, reporting whether it closed; l.mu is held.
func (l *hostLink) heardEarly(b *block) (closed bool) {
	for _, e := range l.early {
		if l.blockOf(e) != b {
			continue
		}
		if e.typ == "block_event" {
			b.far.tell(b, e)
		}
		closed = closed || e.typ == "block_closed"
	}
	return closed
}

// newBlock makes a block in a session on the host, returning its ID there. A
// block whose answer comes too late is closed.
func (l *hostLink) newBlock(c *Client, session, flavor string, options json.RawMessage) (string, error) {
	id, err := l.made(func() (string, error) {
		c.posted(l.ctx)
		var out newBlockOut
		err := hostError(c.CallContext(context.Background(), "session.new_block", newBlockIn{inSession: inSession{session}, Flavor: flavor, Options: options}, &out))
		if err == nil && !isID("block", string(out.BlockID)) {
			err = apiErr(CodeInternal, "the host answered with no block ID")
		}
		return string(out.BlockID), err
	}, func(id string) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.leave(hostLeft{Session: session, Block: id})
	})
	if err == nil {
		// The one who asked for the block is its first owner there: not
		// this server's place.
		p, _ := json.Marshal(disownIn{inSession: inSession{session}, BlockIDs: []ID{ID(id)}})
		c.post(request{Method: "session.disown_block", Payload: p})
	}
	return id, err
}

var errHostSlow = errors.New("the host did not answer in time")

// inBlock is a request's session_id and block_id.
func inBlock(session, block string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"session_id": session, "block_id": block})
	return b
}

// publish says how a try to connect ended. When it did well, the host's
// blocks are available again, their owners told to it, and what was closed
// meanwhile is closed there.
func (l *hostLink) publish(c *Client, err error) {
	s := l.s
	s.mu.Lock()
	l.mu.Lock()
	l.client, l.err = c, err
	close(l.tried)
	l.tried = make(chan struct{})
	var back []*block
	var closing []hostLeft
	if c != nil {
		closing = slices.Clone(l.closing)
		for _, fs := range l.sessions {
			for _, b := range fs.blocks {
				back = append(back, b)
			}
		}
	}
	hostID := l.hostID
	creators := l.creators
	for _, left := range closing {
		l.leave(left)
	}
	l.mu.Unlock()
	for _, b := range back {
		b.far.hostID = hostID
		if cr := creators[b.flavor]; cr != nil {
			b.far.api = cr.farAPI(b.flavor)
		}
		s.farAvailability(b, nil)
		if b.owner != nil {
			b.far.follow(b.owner.id, "")
		}
	}
	s.mu.Unlock()
	if c != nil {
		go s.save() // the IDs of blocks made anew
		l.release()
	}
}

// farAvailability sets the availability of a block on a host, telling the
// session it is in when it is in one; s.mu is held.
func (s *Server) farAvailability(b *block, a *Availability) {
	if b.availability == a {
		return
	}
	if rs, err := s.rsession(s.sessionHolding(b.id)); err == nil && s.blocks[b.id] == b {
		s.setAvailability(rs, b, a)
		return
	}
	b.availability = a // held for an undo, or not in its session yet
}

// watch returns once the connection to the host is gone, ending it when its
// pings go unanswered or the link is cancelled.
func (l *hostLink) watch(c *Client) {
	ctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	go ping(ctx, c.ws, l.s.hostWaits.ping, l.s.hostWaits.ping)
	select {
	case <-c.Closed():
	case <-l.ctx.Done():
	}
}

// dropped makes the host's blocks unavailable: the link is gone.
func (l *hostLink) dropped() {
	s := l.s
	s.mu.Lock()
	defer s.mu.Unlock()
	l.mu.Lock()
	l.client, l.err = nil, errConnectionLost
	l.early = nil
	var away []*block
	for _, fs := range l.sessions {
		for _, b := range fs.blocks {
			away = append(away, b)
		}
	}
	l.mu.Unlock()
	for _, b := range away {
		s.farAvailability(b, &hostUnreachable)
		b.endStreams(func(*stream) bool { return true }, websocket.StatusTryAgainLater, reconnectRequired)
	}
}

// reach returns the connection to the host, waiting for the try under way, or
// one made now, to end. s.mu is not held.
func (l *hostLink) reach() (*Client, error) {
	now := func() (*Client, <-chan struct{}, error) {
		// publish has the server's lock until it has told a host that is back
		// what it missed, which comes before what is asked of it next.
		l.s.mu.Lock()
		defer l.s.mu.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.client, l.tried, l.err
	}
	c, tried, _ := now()
	if c != nil {
		return c, nil
	}
	select {
	case l.kick <- struct{}{}:
	default:
	}
	select {
	case <-tried:
	case <-time.After(l.s.hostWaits.dial + l.s.hostWaits.answer):
		return nil, errHostSlow
	case <-l.ctx.Done():
		return nil, errConnectionLost
	}
	c, _, err := now()
	if c == nil {
		return nil, err
	}
	return c, nil
}

// hear takes an event of the host's, on the connection's reading goroutine:
// those of the blocks it runs for this server, and nothing else.
func (l *hostLink) hear(e Event) {
	var se SessionEvent
	if e.Type != "session_event" || json.Unmarshal(e.Payload, &se) != nil || se.Event.Type != "block_event" && se.Event.Type != "block_closed" {
		return
	}
	var p struct {
		BlockID string          `json:"block_id"`
		Name    string          `json:"name"`
		Payload json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(se.Event.Payload, &p) != nil || len(p.Payload) > maxHostEvent {
		return
	}
	ev := hostEvent{session: se.SessionID, block: p.BlockID, typ: se.Event.Type, name: p.Name, payload: p.Payload}
	l.mu.Lock()
	if now := time.Now(); now.Sub(l.heardSince) >= time.Second {
		l.heard, l.heardSince = 0, now
	}
	if l.heard += len(p.Payload) + 256; l.heard > maxHostEvents && ev.typ == "block_event" {
		l.mu.Unlock()
		return
	}
	b := l.blockOf(ev)
	if b == nil && l.making > 0 && len(l.early) < maxEarlyEvents {
		l.early = append(l.early, ev)
	}
	l.mu.Unlock()
	if b != nil {
		b.far.hear(b, ev)
	}
}

// blockOf is the block here an event of the host's is for, nil when it is for
// none; l.mu is held.
func (l *hostLink) blockOf(ev hostEvent) *block {
	for _, fs := range l.sessions {
		if fs.id == ev.session {
			return fs.blocks[ev.block]
		}
	}
	return nil
}

// leave closes on the host what is left there: now, or once the host is back
// when it is away. It stays in closing, which the server saves, until the host
// has answered. The channel closes then, or when the host is found to be away.
// l.mu is held.
func (l *hostLink) leave(left hostLeft) <-chan struct{} {
	done := make(chan struct{})
	if !slices.Contains(l.closing, left) {
		l.closing = append(l.closing, left)
	}
	c := l.client
	if c == nil {
		close(done)
		return done
	}
	session, _ := json.Marshal(inSession{SessionID: left.Session})
	var sent []<-chan error
	if left.Block != "" {
		sent = append(sent, c.post(request{Method: "block.close", Payload: inBlock(left.Session, left.Block)}))
	}
	if left.Destroy {
		sent = append(sent, c.post(request{Method: "session.destroy", Payload: session}))
	}
	go func() {
		defer close(done)
		for _, ch := range sent {
			if <-ch != nil {
				return // publish sends it again as the link is back
			}
		}
		l.mu.Lock()
		l.closing = slices.DeleteFunc(l.closing, func(h hostLeft) bool { return h == left })
		l.mu.Unlock()
		l.release()
	}()
	return done
}

// owed is what a server that starts after this one has to close on the host:
// what this one could not, the blocks held for an undo, which end with it, and
// a session whose first block is still being made.
// s.mu is held.
func (l *hostLink) owed() []hostLeft {
	l.mu.Lock()
	defer l.mu.Unlock()
	owed := slices.Clone(l.closing)
	for _, fs := range l.sessions {
		held := 0
		if len(fs.blocks) == 0 && fs.id != "" {
			owed = append(owed, hostLeft{Session: fs.id, Destroy: true})
		}
		for id, b := range fs.blocks {
			if l.s.sessionHolding(b.id) == "" {
				held++
				owed = append(owed, hostLeft{Session: fs.id, Block: id, Destroy: held == len(fs.blocks)})
			}
		}
	}
	return owed
}

// post sends a request after those posted before it, without waiting for its
// answer. The channel gives an error when there is none, and closes. A server
// that leaves too many unanswered is hung up on.
func (c *Client) post(req request) <-chan error {
	ch := make(chan error, 1)
	if c.unanswered.Add(1) > maxUnanswered {
		c.unanswered.Add(-1)
		go c.ws.CloseNow()
		ch <- errConnectionLost
		close(ch)
		return ch
	}
	c.mu.Lock()
	before, sent := c.lastSent, make(chan struct{})
	c.lastSent = sent
	c.mu.Unlock()
	go func() {
		defer close(ch)
		defer c.unanswered.Add(-1)
		markSent := sync.OnceFunc(func() { close(sent) })
		defer markSent()
		if before != nil {
			<-before
		}
		if _, err := c.exchange(context.Background(), req, markSent); err != nil {
			ch <- err
		}
	}()
	return ch
}

// posted waits until what was posted before is on its way, so that the host has
// heard who owns its blocks before what is asked next. It reports whether it is.
func (c *Client) posted(ctx context.Context) bool {
	c.mu.Lock()
	before := c.lastSent
	c.mu.Unlock()
	if before == nil {
		return true
	}
	select {
	case <-before:
		return true
	case <-ctx.Done():
		return false
	}
}

// forward makes a call for a client of this server's, naming it to the host.
func (l *hostLink) forward(c *Client, method string, params any, client string) (response, error) {
	p, err := json.Marshal(params)
	if err != nil {
		return response{}, err
	}
	ctx, cancel := context.WithTimeout(l.ctx, l.s.hostWaits.call)
	defer cancel()
	if !c.posted(ctx) {
		return response{}, errHostSlow
	}
	r, err := c.exchange(ctx, request{Method: method, Payload: p, ForwardedFor: client}, func() {})
	if err != nil {
		if ctx.Err() != nil && l.ctx.Err() == nil {
			err = errHostSlow
		}
		return r, err
	}
	if e := r.Error; e != nil {
		return r, hostError(&APIError{Code: e.Code, Msg: e.Message, Status: e.Status})
	}
	return r, nil
}

// hostError is a host's refusal as this server gives it on: its code and
// words, but for what is not fit to pass on. Another error stays as it is.
func hostError(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) {
		return err
	}
	out := &APIError{Code: ae.Code, Msg: hostText(ae.Msg), Status: ae.Status}
	if known, ok := statusOf[ae.Code]; !ok {
		out.Code, out.Status = CodeInternal, statusOf[CodeInternal]
	} else if ae.Status < 400 || ae.Status > 599 {
		out.Status = known
	}
	return out
}

// hostText is a host's text for people, cut and as shown gives it.
func hostText(s string) string {
	if len(s) > maxHostMessage {
		s = s[:maxHostMessage] + "…"
	}
	return shown(s)
}

// shown is a host's text without what would drive a terminal, or put the words
// around it in another order.
func shown(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

// closeLinks ends every link as the server stops, once the hosts have answered
// what they were asked last, or two seconds have gone.
func (s *Server) closeLinks() {
	s.mu.Lock()
	links := s.links
	s.links = nil
	s.mu.Unlock()
	busy := func(l *hostLink) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.client != nil && (l.client.unanswered.Load() > 0 || l.uses > 0)
	}
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		if !slices.ContainsFunc(slices.Collect(maps.Values(links)), busy) {
			break
		}
	}
	for _, l := range links {
		l.cancel()
	}
	for _, l := range links {
		<-l.ended
	}
}
