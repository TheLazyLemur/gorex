package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// The app keeps a connection to each host it shows, as Rex's app does:
// this machine's own server, and every host of this machine's list
// (hosts.list) but those Disconnect Host… let go. The sidebar lists every
// host's sessions together, and a window shows a session of one of them,
// its actions going to that session's host. Connect Host… and Disconnect
// Host… connect a host and let it go, without changing the list, which
// Add Remote Host and Remove Host change; Switch Host and New Session on
// Host… show a host's session in the window; Forward Port… and
// client.url.open reach the window's host's ports and files from here.

// hostEntry is a host of hosts.list's, or this machine, which has no ID.
type hostEntry struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
	Icon      string   `json:"icon,omitempty"`
}

// hostConn is the app's connection to a host's server.
type hostConn struct {
	// remote is the host, nil for this machine's own server.
	remote *hostEntry
	// client is the connection, nil until it is made; failed says why it
	// could not be, "" while it is being made. tunnel is what it goes
	// through: the ssh tunnel to an ssh:// host (remote_ssh.go), or the
	// dial tunnels to a tailnet host (tailnet.go).
	client *rex.Client
	failed string
	tunnel hostLink
	// then are what to do once the connection being made is.
	then []func(c *hostConn)
	// server is what server.status said of the server, attached the
	// sessions the client attached to, and forwards the ports forwarded
	// from the host.
	server struct {
		PID       int       `json:"pid"`
		StartedAt time.Time `json:"started_at"`
	}
	attached map[string]bool
	forwards []*portForward
}

// hostName names the host.
func (h *hostConn) hostName() string {
	if h.remote != nil {
		return h.remote.Label
	}
	return thisMachine()
}

// hostID is the host's ID, "" for this machine.
func (h *hostConn) hostID() string {
	if h.remote != nil {
		return h.remote.ID
	}
	return ""
}

// local is the connection to this machine's own server.
func (s *shared) local() *hostConn { return s.conns[0] }

// connOf is the connection to the host of an ID, "" for this machine's,
// nil when the app has none.
func (s *shared) connOf(id string) *hostConn {
	if i := slices.IndexFunc(s.conns, func(h *hostConn) bool { return h.hostID() == id }); i >= 0 {
		return s.conns[i]
	}
	return nil
}

// connected reports whether the app is connected to a host.
func (s *shared) connected(h hostEntry) bool {
	c := s.connOf(h.ID)
	return c != nil && c.client != nil
}

// openExternal opens a URL with the system's handler for its scheme;
// tests put a stand-in in its place.
var openExternal = mygo.Shell.OpenExternal

// ownServer calls fn with a connection to this machine's own server, the
// one that keeps the hosts, whichever host the app shows.
func ownServer(fn func(c *rex.Client) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := rex.DialCLIForApp(ctx, rex.SocketPath())
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

// listHosts reads this machine's hosts.
func listHosts() ([]hostEntry, error) {
	var out struct {
		Hosts []hostEntry `json:"hosts"`
	}
	err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) })
	return out.Hosts, err
}

// loadHosts reads the hosts the host pages of the palette list, off the
// main thread.
func (a *App) loadHosts() {
	hosts, err := listHosts()
	a.update(func() {
		if err != nil {
			a.err = "Couldn't read the hosts: " + err.Error()
			return
		}
		a.hosts = hosts
	})
}

// connectSaved connects to every host of this machine's list that
// Disconnect Host… did not let go, as the app opens, off the main thread.
func (a *App) connectSaved() {
	hosts, err := listHosts()
	a.update(func() {
		if err != nil {
			a.err = "Couldn't read the hosts: " + err.Error()
			return
		}
		a.hosts = hosts
		for _, h := range hosts {
			if !slices.Contains(prefs.DisconnectedHosts, h.ID) {
				a.connectHost(h, nil)
			}
		}
	})
}

// remoteItems are the rows of the palette's host and forward pages.
func (a *App) remoteItems(match func(string) bool) []paletteItem {
	q := strings.TrimSpace(a.paletteQuery)
	var items []paletteItem
	all := append([]hostEntry{{Label: thisMachine()}}, a.hosts...)
	switch a.paletteFor {
	case paletteHosts, paletteNewOnHost:
		for _, h := range all {
			if !match(h.Label) {
				continue
			}
			detail := strings.Join(h.Endpoints, ", ")
			if a.connected(h) {
				detail = "connected"
			}
			run := func() { a.switchHost(h) }
			if a.paletteFor == paletteNewOnHost {
				run = func() { a.newSessionOn(h) }
			}
			items = append(items, paletteItem{title: h.Label, detail: detail, glyph: "server", run: run})
		}
	case paletteConnectHost:
		a.paletteWhy = "No disconnected hosts"
		for _, h := range a.hosts {
			if c := a.connOf(h.ID); match(h.Label) && (c == nil || c.failed != "") {
				items = append(items, paletteItem{title: h.Label, detail: strings.Join(h.Endpoints, ", "), glyph: "server", run: func() { a.connectHost(h, nil) }})
			}
		}
	case paletteDisconnectHost:
		a.paletteWhy = "No connected hosts"
		for _, c := range a.conns[1:] {
			if match(c.remote.Label) {
				items = append(items, paletteItem{title: c.remote.Label, detail: strings.Join(c.remote.Endpoints, ", "), glyph: "server", run: func() { a.disconnectHost(c) }})
			}
		}
	case paletteRemoveHost:
		for _, h := range a.hosts {
			if match(h.Label) {
				items = append(items, paletteItem{title: h.Label, detail: strings.Join(h.Endpoints, ", "), glyph: "server", run: func() { a.removeHost(h) }})
			}
		}
	case paletteAddHost:
		a.paletteWhy = ""
		if q == "" {
			return nil
		}
		endpoint, err := hostAddress(q)
		if err != nil {
			a.paletteWhy = err.Error()
			return nil
		}
		items = append(items, paletteItem{title: "Add " + q, glyph: "server", run: func() { a.addHost(endpoint) }})
	case paletteForward:
		if q != "" {
			items = append(items, paletteItem{title: "Forward " + q, detail: "to a port on " + thisMachine(), glyph: "command", run: func() { a.forwardPort(q) }})
		}
		for _, f := range a.forwards {
			if match(f.arg) {
				items = append(items, paletteItem{title: "Close Forward", detail: f.arg + " at " + f.url, glyph: "x", run: func() { a.closeForward(f) }})
			}
		}
	}
	return items
}

// hostAddress is the endpoint of an address Add Remote Host takes, as
// Rex's does: an http://, https:// or ssh:// address, or a socket's
// absolute path or a named pipe's; or a socket's endpoint, as Edit Host
// shows one.
func hostAddress(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, "unix://"), strings.HasPrefix(s, "npipe://"):
		if u, err := url.Parse(s); err == nil && u.Path != "" {
			return s, nil
		}
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return s, nil
		}
	case strings.HasPrefix(s, "ssh://"):
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return s, nil
		}
	case strings.HasPrefix(strings.ToLower(s), `\\.\pipe\`):
		return "npipe:////./pipe/" + s[len(`\\.\pipe\`):], nil
	case filepath.IsAbs(s):
		if st, err := os.Stat(s); err != nil || st.Mode()&fs.ModeSocket == 0 {
			return "", fmt.Errorf("%s is not a socket", s)
		}
		return rex.Endpoint(s), nil
	}
	return "", fmt.Errorf("%s is not an HTTP, HTTPS or ssh:// address, nor a socket's absolute path", s)
}

// hostLink is what a connection to a host goes through, stopped when
// the host is disconnected or removed.
type hostLink interface{ stop() }

// dialHost connects to a remote host's server at the first of its
// endpoints that answers, with what it goes through: an ssh:// one's
// tunnel, or a tailnet one's dial tunnels.
func (s *shared) dialHost(h hostEntry) (*rex.Client, hostLink, error) {
	var errs []error
	for _, e := range h.Endpoints {
		c, t, err := s.dialEndpoint(h.Label, e)
		if err == nil {
			return c, t, nil
		}
		errs = append(errs, err)
	}
	return nil, nil, errors.Join(errs...)
}

// dialEndpoint connects to the server at an endpoint of the host named
// label: an ssh:// one through the tunnel it starts, which the app's
// connection then needs, one on the tailnet through this machine's
// server when Connect through this server's Tailscale is on, others
// straight.
func (s *shared) dialEndpoint(label, endpoint string) (*rex.Client, hostLink, error) {
	if !strings.HasPrefix(endpoint, "ssh://") {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		d, err := s.tailnetDialer(endpoint)
		switch {
		case err != nil:
			return nil, nil, err
		case d != nil:
			c, err := rex.DialAppVia(ctx, endpoint, d.DialContext)
			if err != nil {
				d.Close()
				return nil, nil, err
			}
			return c, tailnetLink{d}, nil
		}
		c, err := rex.DialApp(ctx, endpoint)
		return c, nil, err
	}
	t, err := s.startTunnel(label, endpoint)
	if err != nil {
		return nil, nil, err
	}
	c, err := t.connect()
	if err != nil {
		t.stop()
		return nil, nil, err
	}
	return c, t, nil
}

// connectHost connects to a remote host, unless the app is connected or
// connecting to it, and calls then, if set, with its connection once
// made, on the main thread; a connection that fails stays in the sidebar,
// saying why, until Connect Host… tries again or Disconnect Host… lets
// it go.
//
// shortcut: Rex's app tries a failed host again by itself ("Connection attempt N failed"); GoRex's waits for Connect Host….
func (a *App) connectHost(h hostEntry, then func(c *hostConn)) {
	setDisconnected(h.ID, false)
	c := a.connOf(h.ID)
	if c != nil && c.client != nil {
		if then != nil {
			then(c)
		}
		return
	}
	fresh := c == nil
	if fresh {
		c = &hostConn{remote: &h}
		a.conns = append(a.conns, c)
	}
	if then != nil {
		c.then = append(c.then, then)
	}
	if !fresh && c.failed == "" {
		return // being made
	}
	c.failed = ""
	go func() {
		client, t, err := a.dialHost(h)
		a.update(func() {
			if !slices.Contains(a.conns, c) {
				// Disconnect Host… let it go meanwhile.
				if client != nil {
					go client.Close()
				}
				if t != nil {
					t.stop()
				}
				return
			}
			then := c.then
			c.then = nil
			if err != nil {
				c.failed = err.Error()
				return
			}
			c.client, c.tunnel = client, t
			a.hear(c)
			for _, fn := range then {
				fn(c)
			}
		})
	}()
}

// hear takes a host's events, reads its sessions, and reconnects when its
// connection drops.
func (s *shared) hear(h *hostConn) {
	c := h.client
	c.OnEvent(func(e rex.Event) { s.onEvent(h, e) })
	go func() {
		if err := c.Call("server.status", map[string]any{}, &h.server); err != nil {
			log.Printf("server.status: %v", err)
		}
		s.watch(h)
	}()
	go s.watchConnection(h, c)
	if prefs.ClientLabel != "" {
		go labelClient(c, prefs.ClientLabel)
	}
}

// switchHost shows a host's session in the window, connecting to it
// first.
func (a *App) switchHost(h hostEntry) {
	if h.ID == "" {
		a.useHost(a.local())
		return
	}
	a.err = "Connecting to " + h.Label + "…"
	a.connectHost(h, func(c *hostConn) {
		a.err = ""
		a.useHost(c)
	})
}

// useHost shows a session of a host's in the window, the first no other
// window shows, or a new one, unless the window shows one already.
func (a *App) useHost(c *hostConn) {
	if a.hostConn == c {
		return
	}
	a.forget()
	a.hostConn = c
	a.showSession(a.freeSession(nil))
}

// newSessionOn makes a session on a host, connecting to it first, and
// shows it in the window, as New Session on Host… does.
func (a *App) newSessionOn(h hostEntry) {
	if h.ID == "" {
		a.newSessionHere(a.local())
		return
	}
	a.connectHost(h, a.newSessionHere)
}

// newSessionHere makes a session on a host connected to and shows it.
func (a *App) newSessionHere(c *hostConn) {
	var out struct {
		ID string `json:"session_id"`
	}
	if err := c.client.Call("session.create", map[string]any{}, &out); err != nil {
		a.err = err.Error()
		return
	}
	a.forget()
	a.hostConn = c
	a.showSession(out.ID)
}

// disconnectHost lets a host go without taking it off the list, as
// Disconnect Host… does: its sessions leave the sidebar, and a window
// that showed one shows this machine's. The next launch leaves it
// disconnected too.
func (s *shared) disconnectHost(c *hostConn) {
	setDisconnected(c.hostID(), true)
	s.dropHost(c)
}

// dropHost closes the connection to a remote host.
func (s *shared) dropHost(c *hostConn) {
	if !slices.Contains(s.conns, c) {
		return
	}
	s.conns = slices.DeleteFunc(s.conns, func(o *hostConn) bool { return o == c })
	client, tunnel, forwards := c.client, c.tunnel, c.forwards
	c.forwards = nil
	if client != nil {
		client.OnEvent(nil)
	}
	go func() {
		for _, f := range forwards {
			f.close()
		}
		if client != nil {
			client.Close()
		}
		if tunnel != nil {
			tunnel.stop()
		}
	}()
	s.world.dropHost(c)
	s.eachWindow(func(w *App) {
		if w.hostConn == c {
			w.useHost(s.local())
		}
	})
}

// setDisconnected keeps whether Disconnect Host… let a host go.
func setDisconnected(id string, on bool) {
	if slices.Contains(prefs.DisconnectedHosts, id) == on {
		return
	}
	if on {
		prefs.DisconnectedHosts = append(prefs.DisconnectedHosts, id)
	} else {
		prefs.DisconnectedHosts = slices.DeleteFunc(prefs.DisconnectedHosts, func(o string) bool { return o == id })
	}
	saveSettings()
}

// actionServers are the hosts a configuration file action may call,
// client.action's servers: every remote host connected, by its label.
func (s *shared) actionServers() []map[string]string {
	list := []map[string]string{}
	for _, c := range s.conns[1:] {
		if c.client != nil {
			list = append(list, map[string]string{"name": c.remote.Label, "id": c.remote.ID})
		}
	}
	return list
}

// relayCall makes the call a configuration file action on the home
// server asks of another host, client_call_requested's, on that host's
// connection, and answers the home server with its outcome.
func (s *shared) relayCall(home *hostConn, payload json.RawMessage) {
	var p struct {
		CallID string          `json:"call_id"`
		Server string          `json:"server"`
		Method string          `json:"method"`
		Args   json.RawMessage `json:"args"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		log.Printf("client_call_requested: %v", err)
		return
	}
	answer := func(c *rex.Client) {
		reply := map[string]any{"call_id": p.CallID}
		var out json.RawMessage
		err := errors.New("the app is not connected to that host")
		if c != nil {
			err = c.Call(p.Method, p.Args, &out)
		}
		var api *rex.APIError
		switch {
		case errors.As(err, &api):
			reply["error"] = map[string]any{"code": api.Code, "message": api.Msg}
		case err != nil:
			reply["error"] = map[string]any{"code": "internal", "message": err.Error()}
		default:
			reply["result"] = out
		}
		if err := home.client.Call("client.reply", reply, nil); err != nil {
			log.Printf("client.reply: %v", err)
		}
	}
	w := s.front()
	if w == nil {
		go answer(nil)
		return
	}
	w.update(func() {
		var c *rex.Client
		if h := s.connOf(p.Server); h != nil && p.Server != "" {
			c = h.client
		}
		go answer(c)
	})
}

// reconnected lets the connection a host had go, once c took its place:
// its events no longer reach the app, and the forwards carry on over c.
func (s *shared) reconnected(h *hostConn, old, c *rex.Client) {
	for _, f := range h.forwards {
		f.client.Store(c)
	}
	if old != nil && old != c {
		old.OnEvent(nil)
		go old.Close()
	}
}

// addHost adds a host at an endpoint to this machine's list, once its
// server answers, and shows it.
func (a *App) addHost(endpoint string) {
	if i := slices.IndexFunc(a.hosts, func(h hostEntry) bool { return slices.Contains(h.Endpoints, endpoint) }); i >= 0 {
		a.err = fmt.Sprintf("%s is the host %s already.", endpoint, a.hosts[i].Label)
		return
	}
	h := hostEntry{ID: rex.NewHostID(), Label: a.freeLabel(endpointName(endpoint)), Endpoints: []string{endpoint}}
	a.err = "Connecting to " + endpoint + "…"
	go func() {
		c, t, err := a.dialEndpoint(h.Label, endpoint)
		var status struct {
			HostID string `json:"host_id"`
		}
		if err == nil {
			err = c.Call("server.status", map[string]any{}, &status)
		}
		if err == nil {
			added, _ := os.Hostname()
			put := map[string]any{"id": h.ID, "label": h.Label, "endpoints": h.Endpoints, "added_from": added}
			if status.HostID != "" {
				put["host_id"] = status.HostID
			}
			err = ownServer(func(own *rex.Client) error { return own.Call("hosts.put", map[string]any{"host": put}, nil) })
		}
		a.update(func() {
			if err != nil {
				if c != nil {
					go c.Close()
				}
				if t != nil {
					t.stop()
				}
				a.err = fmt.Sprintf("Couldn't add %s: %v", endpoint, err)
				return
			}
			a.err = ""
			a.hosts = append(a.hosts, h)
			hc := &hostConn{remote: &h, client: c, tunnel: t}
			a.conns = append(a.conns, hc)
			a.hear(hc)
			a.useHost(hc)
		})
	}()
}

// freeLabel is name, or name and a number when a host has it.
func (a *App) freeLabel(name string) string {
	label := name
	for n := 2; slices.ContainsFunc(a.hosts, func(h hostEntry) bool { return strings.EqualFold(h.Label, label) }); n++ {
		label = name + " " + strconv.Itoa(n)
	}
	return label
}

// endpointName is what a new host is called: its address's host name,
// or its socket's folder.
//
// shortcut: Rex's app names a host it adds by a rule not checked; this one is GoRex's own.
func endpointName(endpoint string) string {
	u, err := url.Parse(endpoint)
	switch {
	case err != nil:
		return endpoint
	case u.Scheme == "unix" || u.Scheme == "npipe":
		return filepath.Base(filepath.Dir(u.Path))
	}
	return u.Hostname()
}

// removeHost takes a host off this machine's list, letting it go.
func (a *App) removeHost(h hostEntry) {
	go func() {
		err := ownServer(func(c *rex.Client) error { return c.Call("hosts.remove", map[string]any{"id": h.ID}, nil) })
		a.update(func() {
			if err != nil {
				a.err = fmt.Sprintf("Couldn't remove %s: %v", h.Label, err)
				return
			}
			a.hosts = slices.DeleteFunc(a.hosts, func(o hostEntry) bool { return o.ID == h.ID })
			setDisconnected(h.ID, false)
			if c := a.connOf(h.ID); c != nil {
				a.dropHost(c)
			}
		})
	}()
}

// portForward is a port the host reaches, forwarded to the same port on
// this machine's loopback, as Rex's app forwards one: a dial tunnel block
// of a session of the host's takes each connection to the listener here.
type portForward struct {
	arg            string
	target         rex.ForwardTarget
	url            string
	session, block string
	client         atomic.Pointer[rex.Client]
	ln             net.Listener
}

// forwardPort forwards the port a URL, host:port or port names on the
// window's host to the same port here, and opens it here, as rex forward
// open does; a port forwarded already opens through its forward.
func (a *App) forwardPort(arg string) {
	a.forwardOn(a.hostConn, a.session, arg, func(f *portForward, err error) {
		if err != nil {
			a.err = fmt.Sprintf("Couldn't forward %s: %v", arg, err)
			return
		}
		go openExternal(f.url)
	})
}

// forwardOn forwards the port arg names on a host to the same port here
// through a tunnel block of one of its sessions, as Rex's forwards, and
// calls done on the main thread with the forward, the one the host has
// already when it forwards that port, or why it could not.
func (a *App) forwardOn(h *hostConn, session, arg string, done func(*portForward, error)) {
	t, err := rex.ParseForwardTarget(arg)
	if err != nil {
		done(nil, err)
		return
	}
	if i := slices.IndexFunc(h.forwards, func(f *portForward) bool { return f.target.Host == t.Host && f.target.Port == t.Port }); i >= 0 {
		done(h.forwards[i], nil)
		return
	}
	c := h.client
	go func() {
		f, err := startForward(c, session, arg, t)
		a.update(func() {
			switch {
			case err != nil:
				done(nil, err)
			case h.client != c || !slices.Contains(a.conns, h):
				// The host's connection changed or went meanwhile.
				f.close()
			default:
				h.forwards = append(h.forwards, f)
				done(f, nil)
			}
		})
	}()
}

// startForward listens on the target's port on this machine's loopback,
// as Rex's does ("Port 3000 on this Mac is already in use.", its
// PortForwardError.addressInUse), and makes the forward's tunnel block.
func startForward(c *rex.Client, session, arg string, t rex.ForwardTarget) (*portForward, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(t.Port)))
	// 10048 is Windows' WSAEADDRINUSE, which syscall does not name there.
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.Errno(10048)) {
		here := thisMachine()
		return nil, fmt.Errorf("Port %d on %s is already in use.", t.Port, strings.ToLower(here[:1])+here[1:])
	}
	if err != nil {
		return nil, err
	}
	var out struct {
		BlockID string `json:"block_id"`
	}
	to := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	opts := map[string]any{"host": t.Host, "port": t.Port, "client_address": ln.Addr().String()}
	if err := c.Call("session.new_block", map[string]any{"session_id": session, "flavor": rex.DialFlavor, "options": opts, "label": "fwd -L " + ln.Addr().String() + ":" + to}, &out); err != nil {
		ln.Close()
		return nil, err
	}
	f := &portForward{arg: arg, target: t, url: t.At(net.JoinHostPort("localhost", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))), session: session, block: out.BlockID, ln: ln}
	f.client.Store(c)
	go f.accept()
	return f, nil
}

// accept carries each connection to the listener through the tunnel.
func (f *portForward) accept() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			ctx := context.Background()
			ws, err := f.client.Load().OpenBytes(ctx, f.session, f.block, rex.ConnRef())
			if err != nil {
				conn.Close()
				return
			}
			rex.Relay(ctx, ws, conn, nil)
		}()
	}
}

// close stops listening and closes the tunnel block.
func (f *portForward) close() {
	f.ln.Close()
	if err := f.client.Load().Call("block.close", map[string]any{"session_id": f.session, "block_id": f.block}, nil); err != nil {
		log.Printf("block.close: %v", err)
	}
}

// forwardClosed drops the host's forward whose tunnel block closed, its
// listener with it, as rex forward and Rex's app do.
func (h *hostConn) forwardClosed(block string) {
	h.forwards = slices.DeleteFunc(h.forwards, func(f *portForward) bool {
		if f.block == block {
			f.ln.Close()
		}
		return f.block == block
	})
}

// closeForward closes a forward of the host's.
func (h *hostConn) closeForward(f *portForward) {
	h.forwards = slices.DeleteFunc(h.forwards, func(o *portForward) bool { return o == f })
	go f.close()
}

// loopback reports whether a host name is this machine's own.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && ip.IsLoopback()
}

// watchConnection waits for a host's connection to drop, then reconnects.
func (s *shared) watchConnection(h *hostConn, client *rex.Client) {
	<-client.Closed()
	s.redial(h, client, 1)
}

// redial continues the app's client of a host on a new connection, once
// a while has passed, as Rex's app does, until one is made, unless the
// app let the connection go itself (Restart Server, Disconnect Host…,
// quitting); the windows showing the host say so meanwhile.
func (s *shared) redial(h *hostConn, client *rex.Client, attempt int) {
	w := s.front()
	if w == nil {
		return
	}
	w.update(func() {
		if h.client != client || !slices.Contains(s.conns, h) || s.appQuitting || w.quitting {
			return
		}
		msg := fmt.Sprintf("Lost the connection to %s. Reconnecting…", h.hostName())
		if attempt > 1 {
			msg = fmt.Sprintf("Lost the connection to %s. Reconnecting (attempt %d)…", h.hostName(), attempt)
		}
		s.eachWindow(func(a *App) {
			if a.hostConn == h {
				a.err = msg
			}
		})
		go func() {
			time.Sleep(min(100*time.Millisecond<<attempt, 5*time.Second))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := client.Resume(ctx)
			cancel()
			w := s.front()
			if w == nil {
				if c != nil {
					c.Close()
				}
				return
			}
			w.update(func() {
				switch {
				case err != nil:
					go s.redial(h, client, attempt+1)
				case h.client != client || !slices.Contains(s.conns, h):
					go c.Close()
				default:
					s.reconnect(h, c)
				}
			})
		}()
	})
}
