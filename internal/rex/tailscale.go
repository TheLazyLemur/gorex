//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/logtail"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/util/dnsname"
)

func init() {
	// Built-in Tailscale sends Tailscale no logs, as Rex's does not.
	envknob.SetNoLogsNoSupport()
	logtail.Disable()
}

// TailscaleOptions are how built-in Tailscale starts when a call or a
// flag does not say: rex server run's --tailscale flags.
type TailscaleOptions struct {
	// On starts it as the server starts, with AuthKey, Tags and
	// AllowMembers; Hostname and ControlURL serve every start.
	On                   bool
	Hostname, ControlURL string
	AuthKey              string
	Tags                 []string
	AllowMembers         bool
}

type tailscaleEnableIn struct {
	Hostname            string   `json:"hostname,omitempty" jsonschema:"The device's name if this call starts it, as studio; the server's own, or rex, when left out."`
	AllowTailnetMembers bool     `json:"allow_tailnet_members" jsonschema:"Whether anyone the tailnet's access rules allow may connect, not only the user who signed the device in. Applies even while the device is on."`
	Outbound            bool     `json:"outbound,omitempty" jsonschema:"Whether commands and apps on the server's machine may connect to tailnet devices through the device, so that the machine needs no Tailscale of its own. Off when left out. Applies even while the device is on."`
	AuthKey             string   `json:"auth_key,omitempty" jsonschema:"An auth key that signs the device in with no browser, if this call starts it. Never logged, kept or returned."`
	AdvertiseTags       []string `json:"advertise_tags,omitempty" jsonschema:"The tags, as tag:rex, the device signs in with if this call starts it; they need allow_tailnet_members."`
	ControlURL          string   `json:"control_url,omitempty" jsonschema:"The control server the device signs in with if this call starts it, as a Headscale server's URL; the server's own, or Tailscale's, when left out."`
}

type tailscaleRenameIn struct {
	Hostname string `json:"hostname" jsonschema:"The device's new name: 1 to 63 ASCII letters, digits and hyphens, with no hyphen first or last."`
}

type tailscaleOut struct {
	Tailscale tailscaleStatus `json:"tailscale" jsonschema:"Built-in Tailscale after the call."`
}

func tailscaleMethods() []*method {
	localNote := "Only a client on the server's own machine, over its Unix socket or named pipe, may call it; any other fails with status 403."
	off := tailscaleStatus{State: "disabled"}
	policyNote := "When the machine's device policy turns Tailscale off, or cannot be trusted, the call fails with blocked_by_device_policy (status 403); rex server device-policy shows why."
	return []*method{
		def("server.tailscale.enable", "Turn built-in Tailscale on, so that devices on the tailnet can reach the server.", (*Server).tailscaleEnable).readsOnly().localOnly().gatedBy((*Server).tailscaleBlocked).
			example(tailscaleEnableIn{AllowTailnetMembers: false}, tailscaleOut{tailscaleStatus{State: "starting", HTTPS: tailscaleHTTPS{State: "pending"}}}).
			note("Built-in Tailscale is a tsnet node in the server: the server joins the tailnet as a device of its own, with no Tailscale installed on the machine.",
				"While it is on, a call only applies allow_tailnet_members and outbound, and keeps the device and its connections; hostname, auth_key, advertise_tags and control_url are ignored.",
				"outbound lets every program on the machine act on the tailnet as the device: GET /api/tailnet/dial, over the socket, connects to a host of the server's host list through it.",
				"A device that has never signed in signs in with auth_key, or else its state becomes needs_login, and the link to sign in with shows in auth_url and the server's log.",
				"The device keeps its sign-in in the state directory, one for each control server, so later calls need no key. The key is never logged, kept or returned.",
				"Tags make a device with no owner, so advertise_tags needs allow_tailnet_members; a tag that is not a valid Tailscale tag fails with bad_request, as tags without allow_tailnet_members do.",
				"The call returns once the device has started. The server is reachable over the tailnet once https.state is available; tailscale_status_changed reports each step to the connections that called session.attach_all or session.bootstrap.",
				"The HTTPS listener needs a certificate from the control server. When it cannot have one, or the listener fails, built-in Tailscale turns off, its state disabled and error saying why.",
				"While the server stops, the call fails with conflict.", policyNote, localNote),
		def("server.tailscale.disable", "Turn built-in Tailscale off, keeping its sign-in for the next enable.", (*Server).tailscaleDisable).readsOnly().localOnly().
			example(struct{}{}, tailscaleOut{off}).
			note("Every connection that came over the tailnet closes; sessions keep running.",
				"The next server.tailscale.enable signs in with the kept sign-in; server.tailscale.logout forgets it.",
				"While built-in Tailscale is off, the call changes nothing.", localNote),
		def("server.tailscale.login", "Ask Tailscale for a link that signs the server's device in.", (*Server).tailscaleLogin).readsOnly().localOnly().gatedBy((*Server).tailscaleBlocked).
			example(struct{}{}, tailscaleOut{tailscaleStatus{State: "needs_login", AuthURL: "https://login.tailscale.com/a/1a2b3c4d5e6f", HTTPS: tailscaleHTTPS{State: "pending"}}}).
			note("The call starts the sign-in, and returns without waiting for the link: an empty auth_url arrives later in tailscale_status_changed, and in server.status.",
				"A device that is signed in, or signing in, is left as it is, so calling it again is safe.",
				"While built-in Tailscale is off, the call fails with conflict.",
				"When Tailscale fails the request, or takes more than 10 seconds, the call fails.", policyNote, localNote),
		def("server.tailscale.logout", "Sign the server's device out of Tailscale, and turn built-in Tailscale off.", (*Server).tailscaleLogout).readsOnly().localOnly().
			example(struct{}{}, tailscaleOut{off}).
			note("The next server.tailscale.enable signs in again.",
				"While built-in Tailscale is off, the call changes nothing, and the kept sign-in stays.",
				"When signing out fails, or takes more than 10 seconds, the call fails and built-in Tailscale stays on.", localNote),
		def("server.tailscale.rename", "Rename the server's Tailscale device, keeping its sign-in.", (*Server).tailscaleRename).readsOnly().localOnly().optional("hostname").
			example(tailscaleRenameIn{Hostname: "studio"}, tailscaleOut{tailscaleStatus{State: "running", DNSName: "rex.tail1234.ts.net", HTTPS: tailscaleHTTPS{State: "available", URL: "https://rex.tail1234.ts.net"}}}).
			note("Until the server stops, an enable with no hostname uses the new name too.",
				"dns_name may still be the old name in the result; tailscale_status_changed brings the new one.",
				"While built-in Tailscale is off, the call fails with conflict: enable takes a hostname then.",
				"A name that is not one DNS label fails with bad_request.", localNote),
	}
}

// tailnetNode is built-in Tailscale while it is on: the server's tsnet
// node, and the HTTPS listener it serves the API on there.
type tailnetNode struct {
	ts         *tsnet.Server
	lc         *local.Client
	controlURL string
	cancel     context.CancelFunc
	// allow lets in anyone the tailnet's rules allow, and owner is the
	// user who signed the device in, the only one let in otherwise.
	allow atomic.Bool
	owner atomic.Int64
	// outbound lets the machine's clients connect to the tailnet through
	// the node.
	outbound atomic.Bool
	// suffix is the tailnet's MagicDNS suffix, once known.
	suffix atomic.Pointer[string]
	// https is the listener, once it serves, and url its address.
	https net.Listener
	url   string
	// conns are the connections open over the tailnet.
	mu    sync.Mutex
	conns map[*tailnetConn]struct{}
}

// TailnetCertificate, when set, is the certificate built-in Tailscale
// serves HTTPS with for the device's name, in place of the control
// server's: tests set it, as their control server issues none.
var TailnetCertificate func(name string) (tls.Certificate, error)

// tailnetListen listens on the node's HTTPS port, and returns the name
// its certificate is for: tsnet's certificate, which the control server
// issues, or TailnetCertificate's.
func tailnetListen(n *tailnetNode, st *ipnstate.Status) (net.Listener, string, error) {
	if TailnetCertificate != nil {
		name := strings.TrimSuffix(st.Self.DNSName, ".")
		cert, err := TailnetCertificate(name)
		if err != nil {
			return nil, "", err
		}
		ln, err := n.ts.Listen("tcp", ":443")
		if err != nil {
			return nil, "", err
		}
		return tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}}), name, nil
	}
	if len(st.CertDomains) == 0 {
		return nil, "", fmt.Errorf("The control server at %s doesn't issue HTTPS certificates, which GoRex needs to serve over the tailnet. On Headscale, turn on dns.certificates with a dns.challenge.provider, then turn Tailscale on again.", n.shownControlURL())
	}
	ln, err := n.ts.ListenTLS("tcp", ":443")
	return ln, st.CertDomains[0], err
}

func (n *tailnetNode) shownControlURL() string {
	if n.controlURL == "" {
		return ipn.DefaultControlURL
	}
	return n.controlURL
}

func (n *tailnetNode) close() {
	n.cancel()
	n.ts.Close()
}

// shut closes the node's connections, its clients' with a close frame,
// before the node: once the node is gone, nothing it sends arrives, and
// its peers would wait on their connections for ever.
func (n *tailnetNode) shut(ctrls []*wsConn) {
	if n.https != nil {
		n.https.Close()
	}
	var wg sync.WaitGroup
	for _, w := range ctrls {
		wg.Go(func() { w.closeNow(websocket.StatusGoingAway, "tailscale turned off") })
	}
	wg.Wait()
	n.mu.Lock()
	conns := slices.Collect(maps.Keys(n.conns))
	n.mu.Unlock()
	for _, c := range conns {
		c.Conn.Close()
	}
	// shortcut: a closed connection's FIN leaves the node's TCP stack
	// within this; wait on its queue if a peer is ever seen to miss it.
	time.Sleep(200 * time.Millisecond)
	n.close()
}

// closeNow closes the connection with a close frame, waiting for the
// peer's answer, as closing the server's last way to it must.
func (w *wsConn) closeNow(code websocket.StatusCode, reason string) {
	w.mu.Lock()
	closed := w.closed
	w.closed = true
	w.mu.Unlock()
	if !closed {
		w.ws.Close(code, reason)
	}
}

func (s *Server) tailscaleEnable(_ *ctrl, in tailscaleEnableIn) (tailscaleOut, error) {
	s.tsOp.Lock()
	defer s.tsOp.Unlock()
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return tailscaleOut{}, apiErr(CodeConflict, "the server is stopping")
	}
	if n := s.tsNode; n != nil {
		n.allow.Store(in.AllowTailnetMembers)
		n.outbound.Store(in.Outbound)
		st := s.tsStatus
		st.AllowTailnetMembers, st.Outbound = in.AllowTailnetMembers, in.Outbound
		s.setTailscale(st)
		defer s.mu.Unlock()
		return tailscaleOut{s.tsStatus}, nil
	}
	hostname := firstOf(in.Hostname, s.tsHostname, s.opts.Tailscale.Hostname, "rex")
	s.mu.Unlock()
	if len(in.AdvertiseTags) > 0 && !in.AllowTailnetMembers {
		return tailscaleOut{}, apiErr(CodeBadRequest, "tailscale: advertising tags gives this node a machine identity with no owner, so owner-only access would admit nobody. Pass --tailscale-allow-tailnet-members (allow_tailnet_members in the API) or drop the tags.")
	}
	for _, tag := range in.AdvertiseTags {
		if err := tailcfg.CheckTag(tag); err != nil {
			return tailscaleOut{}, apiErr(CodeBadRequest, "invalid tailscale tag %q: %v", tag, err)
		}
	}
	// As Rex's, the name is not checked: Tailscale makes one it can use of it.
	control := firstOf(in.ControlURL, s.opts.Tailscale.ControlURL)
	dir := filepath.Join(s.opts.StateDir, "tsnet", "node")
	if control != "" {
		if u, err := url.Parse(control); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return tailscaleOut{}, apiErr(CodeBadRequest, "invalid tailscale control URL %q: an http or https URL is needed", control)
		}
		sum := sha256.Sum256([]byte(control))
		dir += "-" + hex.EncodeToString(sum[:8])
	}
	ts := &tsnet.Server{Dir: dir, Hostname: hostname, ControlURL: control, AuthKey: in.AuthKey, AdvertiseTags: in.AdvertiseTags,
		Logf:     func(string, ...any) {},
		UserLogf: func(format string, args ...any) { log.Printf("rex: tailscale: "+format, args...) },
	}
	log.Printf("rex: tailscale: starting node %s, control server %s", hostname, firstOf(control, ipn.DefaultControlURL))
	if err := ts.Start(); err != nil {
		ts.Close()
		return tailscaleOut{}, apiErr(CodeInternal, "starting tailscale: %v", err)
	}
	lc, err := ts.LocalClient()
	if err != nil {
		ts.Close()
		return tailscaleOut{}, apiErr(CodeInternal, "starting tailscale: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &tailnetNode{ts: ts, lc: lc, controlURL: control, cancel: cancel, conns: map[*tailnetConn]struct{}{}}
	n.allow.Store(in.AllowTailnetMembers)
	n.outbound.Store(in.Outbound)
	s.mu.Lock()
	s.tsNode = n
	s.setTailscale(n.status(nil))
	out := tailscaleOut{s.tsStatus}
	s.mu.Unlock()
	go s.watchTailnet(ctx, n)
	return out, nil
}

// firstOf is the first of values that is not empty.
func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) tailscaleDisable(*ctrl, struct{}) (tailscaleOut, error) {
	s.tsOp.Lock()
	defer s.tsOp.Unlock()
	s.stopTailnet(tailscaleStatus{State: "disabled"})
	return s.tailscaleNow(), nil
}

func (s *Server) tailscaleLogin(*ctrl, struct{}) (tailscaleOut, error) {
	n, st := s.tailnetOn()
	if n == nil {
		return tailscaleOut{}, apiErr(CodeConflict, "enable Tailscale before requesting a sign-in link")
	}
	if st.State == "needs_login" && st.AuthURL == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := n.lc.StartLoginInteractive(ctx); err != nil {
			return tailscaleOut{}, apiErr(CodeInternal, "tailscale login request: %v", err)
		}
	}
	return s.tailscaleNow(), nil
}

func (s *Server) tailscaleLogout(*ctrl, struct{}) (tailscaleOut, error) {
	s.tsOp.Lock()
	defer s.tsOp.Unlock()
	n, _ := s.tailnetOn()
	if n == nil {
		return s.tailscaleNow(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.lc.Logout(ctx); err != nil {
		return tailscaleOut{}, apiErr(CodeInternal, "signing out of tailscale: %v", err)
	}
	s.stopTailnet(tailscaleStatus{State: "disabled"})
	return s.tailscaleNow(), nil
}

func (s *Server) tailscaleRename(_ *ctrl, in tailscaleRenameIn) (tailscaleOut, error) {
	s.tsOp.Lock()
	defer s.tsOp.Unlock()
	n, _ := s.tailnetOn()
	if n == nil {
		return tailscaleOut{}, apiErr(CodeConflict, "enable Tailscale before renaming it, or pass the hostname when enabling it")
	}
	if err := dnsname.ValidLabel(in.Hostname); err != nil {
		return tailscaleOut{}, apiErr(CodeBadRequest, "%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := n.lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: in.Hostname}, HostnameSet: true}); err != nil {
		return tailscaleOut{}, apiErr(CodeInternal, "renaming the tailscale node: %v", err)
	}
	s.mu.Lock()
	s.tsHostname = in.Hostname
	s.mu.Unlock()
	return s.tailscaleNow(), nil
}

func (s *Server) tailnetOn() (*tailnetNode, tailscaleStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tsNode, s.tsStatus
}

func (s *Server) tailscaleNow() tailscaleOut {
	s.mu.Lock()
	defer s.mu.Unlock()
	return tailscaleOut{s.tsStatus}
}

// setTailscale makes st built-in Tailscale's status, and tells the
// watchers when it changed. The caller holds s.mu.
func (s *Server) setTailscale(st tailscaleStatus) {
	a, _ := json.Marshal(st)
	b, _ := json.Marshal(s.tsStatus)
	s.tsStatus = st
	if string(a) != string(b) {
		s.sessionEvent("tailscale_status_changed", st)
	}
}

// stopTailnet turns built-in Tailscale off, its status st, and closes
// the connections that came over the tailnet. The caller holds s.tsOp.
func (s *Server) stopTailnet(st tailscaleStatus) {
	s.mu.Lock()
	n := s.tsNode
	s.tsNode = nil
	s.setTailscale(st)
	var ctrls []*wsConn
	for c := range s.ctrls {
		if c.principal.Transport == "tailscale" && c.conn != nil {
			ctrls = append(ctrls, c.conn)
		}
	}
	s.mu.Unlock()
	if n != nil {
		n.shut(ctrls)
	}
}

// watchTailnet follows the node n's state until it is turned off, and
// serves the API on its HTTPS port once it runs.
func (s *Server) watchTailnet(ctx context.Context, n *tailnetNode) {
	w, err := n.lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return
	}
	defer w.Close()
	for {
		if _, err := w.Next(); err != nil {
			return
		}
		st, err := n.lc.StatusWithoutPeers(ctx)
		if err != nil {
			continue
		}
		s.mu.Lock()
		if s.tsNode != n {
			s.mu.Unlock()
			return
		}
		serve := st.BackendState == ipn.Running.String() && n.https == nil
		s.setTailscale(n.status(st))
		s.mu.Unlock()
		if serve {
			s.serveTailnet(n, st)
		}
	}
}

// serveTailnet serves the API on the HTTPS port of n, or turns built-in
// Tailscale off when it cannot.
func (s *Server) serveTailnet(n *tailnetNode, st *ipnstate.Status) {
	ln, name, err := tailnetListen(n, st)
	if err != nil {
		log.Printf("rex: tailscale: tailnet listener failed; disabling tailnet serving: %v", err)
		s.tsOp.Lock()
		defer s.tsOp.Unlock()
		if current, _ := s.tailnetOn(); current == n {
			s.stopTailnet(tailscaleStatus{State: "disabled", Error: err.Error()})
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tsNode != n || s.httpSrv == nil {
		ln.Close()
		return
	}
	n.https, n.url = ln, "https://"+name
	go s.httpSrv.Serve(tailnetListener{ln, n})
	s.setTailscale(n.status(st))
	log.Printf("rex: tailscale: serving the API at %s", n.url)
}

// status is built-in Tailscale's status as st, the node's own, says:
// starting until the node has one.
func (n *tailnetNode) status(st *ipnstate.Status) tailscaleStatus {
	out := tailscaleStatus{State: "starting", AllowTailnetMembers: n.allow.Load(), Outbound: n.outbound.Load(), HTTPS: tailscaleHTTPS{State: "pending"}}
	if n.controlURL != ipn.DefaultControlURL {
		out.ControlURL = n.controlURL
	}
	if n.https != nil {
		out.HTTPS = tailscaleHTTPS{State: "available", URL: n.url}
	}
	if st == nil {
		return out
	}
	switch st.BackendState {
	case ipn.NeedsLogin.String():
		out.State, out.AuthURL = "needs_login", st.AuthURL
	case ipn.NeedsMachineAuth.String():
		out.State = "needs_machine_approval"
	case ipn.Running.String():
		out.State = "running"
	}
	if st.CurrentTailnet != nil {
		out.TailnetName = st.CurrentTailnet.Name
		suffix := st.CurrentTailnet.MagicDNSSuffix
		n.suffix.Store(&suffix)
	}
	if self := st.Self; self != nil && out.State != "needs_login" {
		out.DNSName = strings.TrimSuffix(self.DNSName, ".")
		if self.Tags != nil {
			out.Tags = self.Tags.AsSlice()
		}
		if u, ok := st.User[self.UserID]; ok && !self.UserID.IsZero() {
			out.Account.LoginName = u.LoginName
			if len(out.Tags) == 0 {
				n.owner.Store(int64(self.UserID))
			}
		}
	}
	return out
}

// closeTailnet turns built-in Tailscale off as the server stops.
func (s *Server) closeTailnet() {
	s.tsOp.Lock()
	defer s.tsOp.Unlock()
	s.mu.Lock()
	n := s.tsNode
	s.tsNode = nil
	s.mu.Unlock()
	if n != nil {
		n.close()
	}
}

// tailnetListener is the node's HTTPS listener, whose connections know
// who is at their other end.
type tailnetListener struct {
	net.Listener
	n *tailnetNode
}

func (l tailnetListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &tailnetConn{Conn: c, n: l.n}
	l.n.mu.Lock()
	l.n.conns[tc] = struct{}{}
	l.n.mu.Unlock()
	return tc, nil
}

func (c *tailnetConn) Close() error {
	c.n.mu.Lock()
	delete(c.n.conns, c)
	c.n.mu.Unlock()
	return c.Conn.Close()
}

// tailnetConn is a connection over the tailnet, and who Tailscale says
// is at its other end, asked once.
type tailnetConn struct {
	net.Conn
	n      *tailnetNode
	once   sync.Once
	who    principal
	user   int64
	tagged bool
}

func (c *tailnetConn) principal() principal {
	c.once.Do(func() {
		c.who = principal{Kind: "anonymous", Transport: "tailscale", Display: "anonymous", RemoteAddr: c.RemoteAddr().String(), Path: []string{"tailscale"}}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		who, err := c.n.lc.WhoIs(ctx, c.RemoteAddr().String())
		if err != nil || who.Node == nil || who.UserProfile == nil {
			return
		}
		c.tagged = who.Node.IsTagged()
		c.user = int64(who.UserProfile.ID)
		c.who.Kind = "tailscale"
		c.who.Node = strings.TrimSuffix(who.Node.Name, ".")
		c.who.Tags = who.Node.Tags
		if c.tagged {
			c.who.Display = c.who.Node
		} else {
			c.who.Display = who.UserProfile.LoginName
			c.who.UserID = strconv.FormatInt(c.user, 10)
			c.who.LoginName = who.UserProfile.LoginName
		}
	})
	return c.who
}

// refused says why the caller may not use the server, or nothing when it
// may: anyone Tailscale identified, with allow_tailnet_members, or else
// only the user who signed the device in.
func (c *tailnetConn) refused() string {
	p := c.principal()
	switch {
	case p.Kind != "tailscale":
		return "Tailscale could not identify this device"
	case c.n.allow.Load():
		return ""
	case !c.tagged && c.user == c.n.owner.Load():
		return ""
	}
	return fmt.Sprintf("%s may not use this server: only its Tailscale owner may, unless it lets in tailnet members", p.Display)
}

// admit answers every request of a caller the server does not let in
// with status 403. A caller through tailscaled is identified once for
// each request, which keeps who it is.
func admit(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var why string
		switch c := r.Context().Value(connKey{}).(type) {
		case *tailnetConn:
			why = c.refused()
		case *tailnetdConn:
			var p principal
			p, why = c.identify(r)
			r = r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
		}
		if why != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"error": why})
			return
		}
		h.ServeHTTP(w, r)
	})
}

// principalKey keeps the caller admit identified in its request.
type principalKey struct{}

// dialOut connects to addr for a dial tunnel: through built-in Tailscale
// when it runs and addr is on its tailnet, else as the machine connects.
func (s *Server) dialOut(network, addr string) (net.Conn, error) {
	s.mu.Lock()
	n := s.tsNode
	s.mu.Unlock()
	if n != nil && network == "tcp" && n.reaches(addr) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return n.ts.Dial(ctx, network, addr)
	}
	return net.DialTimeout(network, addr, 10*time.Second)
}

// reaches reports whether addr's host is on the node's tailnet: one of
// Tailscale's addresses, or a name under the tailnet's MagicDNS suffix.
func (n *tailnetNode) reaches(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return tsaddr.IsTailscaleIP(ip)
	}
	suffix := n.suffix.Load()
	return suffix != nil && *suffix != "" && strings.HasSuffix(strings.TrimSuffix(strings.ToLower(host), "."), "."+strings.ToLower(*suffix))
}
