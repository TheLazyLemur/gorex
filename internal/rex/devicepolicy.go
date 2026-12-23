package rex

import (
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"gorex/internal/devicepolicy"

	"github.com/coder/websocket"
)

// listenFeature is the feature of the device policy an endpoint needs,
// and whether it needs one: a TCP endpoint lets in anonymous callers,
// a tailnet one Tailscale's.
func listenFeature(l Listen) (devicepolicy.Feature, bool) {
	switch {
	case l.Network == "tcp":
		return devicepolicy.Anonymous, true
	case strings.HasPrefix(l.Network, "tailnet"):
		return devicepolicy.Tailscale, true
	}
	return 0, false
}

// allowedListens is o's extra endpoints the device policy allows, the
// others left out as Rex 1.0.2-preview.2 leaves them, saying so, and
// built-in Tailscale turned off in o if the policy turns it off, with
// what it turned off, as server.status lists it. A TCP primary endpoint
// the policy turns off fails the server.
func allowedListens(o *ServeOptions) ([]Listen, []devicepolicy.Item, error) {
	p := o.DevicePolicy()
	if o.Socket == "" {
		if err := p.Check(devicepolicy.Anonymous); err != nil {
			return nil, nil, fmt.Errorf("refusing to serve: --listen %s is a TCP endpoint, and the device policy turns off TCP listeners (%v). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint", o.Primary.Endpoint, err)
		}
	}
	var off []devicepolicy.Item
	// turnedOff logs that the device policy turned off item, which source
	// asked for, and keeps it.
	turnedOff := func(item, source string, f devicepolicy.Feature, err error) {
		log.Printf("rex: the device policy turned off something this server was asked for: %s (from %s, setting %s): %v", item, source, devicepolicy.Key(f), err)
		off = append(off, devicepolicy.NewItem(item, source, err))
	}
	// In Rex's order: --tailscale, --allow-anonymous, then each endpoint.
	if o.Tailscale.On {
		if err := p.Check(devicepolicy.Tailscale); err != nil {
			turnedOff("--tailscale", "--tailscale", devicepolicy.Tailscale, err)
			o.Tailscale.On = false
		}
	}
	if o.AllowAnonymous {
		if err := p.Check(devicepolicy.Anonymous); err != nil {
			turnedOff("--allow-anonymous", "--allow-anonymous", devicepolicy.Anonymous, err)
		}
	}
	var out []Listen
	for _, l := range o.Extra {
		if f, ok := listenFeature(l); ok {
			if err := p.Check(f); err != nil {
				turnedOff(l.Endpoint, "--extra-listen", f, err)
				continue
			}
		}
		out = append(out, l)
	}
	return out, off, nil
}

// policyStatus is the device policy as server.status reports it to c:
// what the server turned off as it started, and the endpoints it still
// serves that the policy now turns off. From API revision 57 the server
// turns those off itself (watchPolicy), so the list is usually empty,
// but for a primary endpoint it keeps as the policy is untrusted or asks
// for a newer Rex.
func (s *Server) policyStatus(c *ctrl) *devicepolicy.Status {
	p := s.opts.DevicePolicy()
	s.mu.Lock()
	ls := s.listeners
	s.mu.Unlock()
	var restart []devicepolicy.Item
	for _, l := range ls {
		if err := blocked(p, l); err != nil {
			restart = append(restart, devicepolicy.NewItem(l.Endpoint, l.source(), err))
		}
	}
	return p.Status(c.principal.local(), s.policyOff, restart)
}

// blocked is why the policy p turns off the listener l, nil when it
// does not: a TCP listener lets in anonymous callers, a tailnet one
// Tailscale's.
func blocked(p *devicepolicy.Policy, l listener) error {
	f, ok := map[string]devicepolicy.Feature{"tcp": devicepolicy.Anonymous, "tailscale": devicepolicy.Tailscale}[l.Transport]
	if !ok {
		return nil
	}
	return p.Check(f)
}

// source is the flag that asked for l.
func (l listener) source() string {
	if l.Primary {
		return "--listen"
	}
	return "--extra-listen"
}

// policyEvery is how often a running server reads the device policy,
// and policyRecheck how long after a read that turns something off it
// reads again, acting only on what both turn off, as Rex's.
var policyEvery, policyRecheck = time.Minute, time.Second

// tailscaleItem names built-in Tailscale among what the policy turns
// off, as Rex's log does.
const tailscaleItem = "Tailscale"

// policyRefused is the close reason of a connection the policy turned
// off.
const policyRefused = "the device policy no longer allows this connection"

// policyCloseWait is how long a client the policy turned off has to take
// its close frame before its connection is cut.
const policyCloseWait = time.Second

// watchPolicy applies the device policy to what the server serves until
// it quits, as Rex's does from API revision 57, reading it as policyEvery
// and policyRecheck say: what the policy turns off stays off until the
// server restarts.
func (s *Server) watchPolicy(every, recheck time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-t.C:
		}
		p, off := devicepolicy.Confirmed(s.opts.DevicePolicy, recheck, s.runningOff)
		select {
		case <-s.quit: // while it waited to read again
			return
		default:
		}
		for _, name := range off {
			s.turnOff(p, name)
		}
	}
}

// runningOff names what the server serves that p turns off: its
// listeners by endpoint, and built-in Tailscale. A primary listener is
// turned off only by a key of the policy: one that is untrusted or asks
// for a newer Rex may be half written, or not understood.
func (s *Server) runningOff(p *devicepolicy.Policy) []string {
	s.mu.Lock()
	ls, ts := s.listeners, s.tsNode != nil
	s.mu.Unlock()
	var off []string
	for _, l := range ls {
		err := blocked(p, l)
		if err != nil && (!l.Primary || err.(*devicepolicy.BlockedError).Rule.Cause == "key") {
			off = append(off, l.Endpoint)
		}
	}
	if ts && p.Check(devicepolicy.Tailscale) != nil {
		off = append(off, tailscaleItem)
	}
	return off
}

// turnOff turns off what name names, which p turns off: built-in
// Tailscale, as rex server tailscale off does; the primary listener by
// stopping the server with an error, as one started under p would not
// start; another listener by closing it and every connection it accepted,
// its clients' with status 1008. It waits for no client, so that one that
// never answers its close holds up nothing else the policy turns off.
func (s *Server) turnOff(p *devicepolicy.Policy, name string) {
	logOff := func(it devicepolicy.Item) {
		from := ""
		if it.Source != "" {
			from = "from " + it.Source + ", "
		}
		log.Printf("rex: the device policy turned off something that was running: %s (%ssetting %s): %s", it.Name, from, it.Setting, it.Reason)
	}
	if name == tailscaleItem {
		logOff(devicepolicy.NewItem(name, "", p.Check(devicepolicy.Tailscale)))
		s.tailscaleDisable(nil, struct{}{})
		return
	}
	s.mu.Lock()
	i := slices.IndexFunc(s.listeners, func(l listener) bool { return l.Endpoint == name })
	if i < 0 {
		panic("rex: the device policy turned off a listener the server does not serve: " + name)
	}
	l := s.listeners[i]
	logOff(devicepolicy.NewItem(l.Endpoint, l.source(), blocked(p, l)))
	if l.Primary {
		s.policyStop = fmt.Errorf("stopped serving: the device policy now turns off --listen %s (%v). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint", l.Endpoint, blocked(p, l))
		s.mu.Unlock()
		s.shutdown()
		return
	}
	// A copy, as a status being answered may hold the old list.
	s.listeners = slices.Delete(slices.Clone(s.listeners), i, i+1)
	conns := l.live.shut()
	var ctrls []*wsConn
	for c := range s.ctrls {
		if c.conn != nil && slices.Contains(conns, c.conn.nc) {
			ctrls = append(ctrls, c.conn)
		}
	}
	s.mu.Unlock()
	l.srv.Close()
	for _, w := range ctrls {
		go w.closeNow(websocket.StatusPolicyViolation, policyRefused)
	}
	time.AfterFunc(policyCloseWait, func() {
		for _, c := range conns {
			c.Close()
		}
	})
}

// liveConns are the connections of a listener's requests that run.
type liveConns struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// track keeps the connection of each request h serves while it runs,
// and refuses requests once the listener is shut.
func (lc *liveConns) track(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(connKey{}).(net.Conn)
		lc.mu.Lock()
		if lc.closed {
			lc.mu.Unlock()
			panic(http.ErrAbortHandler) // closes the connection
		}
		lc.conns[c] = struct{}{}
		lc.mu.Unlock()
		defer func() {
			lc.mu.Lock()
			delete(lc.conns, c)
			lc.mu.Unlock()
		}()
		h.ServeHTTP(w, r)
	})
}

// shut lets no more requests in, and gives the connections of those
// that run.
func (lc *liveConns) shut() []net.Conn {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.closed = true
	return slices.Collect(maps.Keys(lc.conns))
}

// tailscaleBlocked is why built-in Tailscale may not turn on, as Rex's
// answers server.tailscale.enable and login: nil when it may.
func (s *Server) tailscaleBlocked() error {
	if err := s.opts.DevicePolicy().Check(devicepolicy.Tailscale); err != nil {
		return apiErr(CodeBlockedByDevicePolicy, "Tailscale is turned off by this machine's device policy: %v", err)
	}
	return nil
}
