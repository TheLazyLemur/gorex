package main

import (
	"context"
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
	"time"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// The app shows one host at a time, as Rex's Switch Host moves it: this
// machine's own server, or one of the hosts it keeps (hosts.list), whose
// server the app's one connection then reaches. Add Remote Host and
// Remove Host change that list; Forward Port… and client.url.open reach
// the host's ports and files from here.
//
// shortcut: Rex's app keeps every host connected at once, listing their sessions together; GoRex's shows one host's at a time. Keep a client per host if the sidebar is to list them all.

// hostEntry is a host Switch Host lists: one of hosts.list's, or this
// machine, which has no ID.
type hostEntry struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
}

// openExternal opens a URL with the system's handler for its scheme;
// tests put a stand-in in its place.
var openExternal = mygo.Shell.OpenExternal

// hostName names the host the app shows.
func (s *shared) hostName() string {
	if s.remote != nil {
		return s.remote.Label
	}
	return thisMachine()
}

// showing reports whether the app shows the host.
func (s *shared) showing(h hostEntry) bool {
	if s.remote == nil {
		return h.ID == ""
	}
	return s.remote.ID == h.ID
}

// ownServer calls fn with a connection to this machine's own server, the
// one that keeps the hosts, whichever host the app shows.
func ownServer(fn func(c *rex.Client) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := rex.DialCLI(ctx, rex.SocketPath())
	if err != nil {
		return err
	}
	defer c.Close()
	return fn(c)
}

// loadHosts reads the hosts the host pages of the palette list, off the
// main thread.
func (a *App) loadHosts() {
	var out struct {
		Hosts []hostEntry `json:"hosts"`
	}
	err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) })
	a.update(func() {
		if err != nil {
			a.err = "Couldn't read the hosts: " + err.Error()
			return
		}
		a.hosts = out.Hosts
	})
}

// remoteItems are the rows of the palette's host and forward pages.
func (a *App) remoteItems(match func(string) bool) []paletteItem {
	q := strings.TrimSpace(a.paletteQuery)
	var items []paletteItem
	switch a.paletteFor {
	case paletteHosts:
		for _, h := range append([]hostEntry{{Label: thisMachine()}}, a.hosts...) {
			if !match(h.Label) {
				continue
			}
			detail := strings.Join(h.Endpoints, ", ")
			if a.showing(h) {
				detail = "connected"
			}
			items = append(items, paletteItem{title: h.Label, detail: detail, glyph: "server", run: func() { a.switchHost(h) }})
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
// Rex's does: an http:// or https:// address, or a socket's absolute
// path.
func hostAddress(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return s, nil
		}
	case strings.HasPrefix(s, "ssh://"):
		// shortcut: ssh:// hosts need stories 80 and 110 (unit 6.3+, another machine): Rex's app logs in there, answering ssh's questions, and starts a server.
		return "", errors.New("GoRex does not reach ssh:// hosts yet")
	case filepath.IsAbs(s):
		if st, err := os.Stat(s); err != nil || st.Mode()&fs.ModeSocket == 0 {
			return "", fmt.Errorf("%s is not a socket", s)
		}
		return rex.Endpoint(s), nil
	}
	return "", fmt.Errorf("%s is not an HTTP, HTTPS or ssh:// address, nor a socket's absolute path", s)
}

// dialHost connects to a host's server, as the app: this machine's,
// started when none runs, or a remote host's at the first of its
// endpoints that answers.
func dialHost(h hostEntry) (*rex.Client, error) {
	if h.ID == "" {
		return rex.Connect()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	for _, e := range h.Endpoints {
		c, err := rex.DialApp(ctx, e)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// switchHost shows a host's sessions in the app's windows, once its
// server answers.
func (a *App) switchHost(h hostEntry) {
	if a.showing(h) {
		return
	}
	a.err = "Connecting to " + h.Label + "…"
	go func() {
		c, err := dialHost(h)
		a.update(func() {
			if err != nil {
				a.err = fmt.Sprintf("Couldn't connect to %s: %v", h.Label, err)
				return
			}
			a.err = ""
			a.useHost(h, c)
		})
	}()
}

// useHost takes a connection to a host's server for the app's, on the
// main thread; the forwards from the host before go, as their tunnels
// are its.
func (s *shared) useHost(h hostEntry, c *rex.Client) {
	for _, f := range s.forwards {
		f.close()
	}
	s.forwards, s.remote = nil, nil
	if h.ID != "" {
		s.remote = &h
	}
	s.reconnect(c)
}

// reconnected lets the connection the app had go, once c took its place:
// its events no longer reach the app, and the forwards carry on over c.
func (s *shared) reconnected(old, c *rex.Client) {
	for _, f := range s.forwards {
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
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := rex.DialApp(ctx, endpoint)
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
				a.err = fmt.Sprintf("Couldn't add %s: %v", endpoint, err)
				return
			}
			a.err = ""
			a.hosts = append(a.hosts, h)
			a.useHost(h, c)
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

// removeHost takes a host off this machine's list; the app shows this
// machine again when it showed that host.
func (a *App) removeHost(h hostEntry) {
	go func() {
		err := ownServer(func(c *rex.Client) error { return c.Call("hosts.remove", map[string]any{"id": h.ID}, nil) })
		a.update(func() {
			if err != nil {
				a.err = fmt.Sprintf("Couldn't remove %s: %v", h.Label, err)
				return
			}
			a.hosts = slices.DeleteFunc(a.hosts, func(o hostEntry) bool { return o.ID == h.ID })
			if a.showing(h) {
				a.switchHost(hostEntry{Label: thisMachine()})
			}
		})
	}()
}

// portForward is a port the host reaches, forwarded to a loopback port
// here, as rex forward open forwards one: a dial tunnel block of the
// window's session takes each connection to the listener here.
//
// shortcut: a forward whose tunnel block closes keeps listening, each connection then failing; Rex's app drops it. Watch block_closed as rex forward does.
type portForward struct {
	arg            string
	target         rex.ForwardTarget
	url            string
	session, block string
	client         atomic.Pointer[rex.Client]
	ln             net.Listener
}

// forwardPort forwards the port a URL, host:port or port names on the
// host to a loopback port here, and opens it here, as rex forward open
// does; a port forwarded already opens through its forward.
func (a *App) forwardPort(arg string) {
	t, err := rex.ParseForwardTarget(arg)
	if err != nil {
		a.err = err.Error()
		return
	}
	for _, f := range a.forwards {
		if f.target.Host == t.Host && f.target.Port == t.Port {
			go openExternal(t.At(f.ln.Addr().String()))
			return
		}
	}
	c, session := a.client, a.session
	go func() {
		f, err := startForward(c, session, arg, t)
		a.update(func() {
			switch {
			case err != nil:
				a.err = fmt.Sprintf("Couldn't forward %s: %v", arg, err)
				return
			case a.client != c:
				f.close()
				return
			}
			a.forwards = append(a.forwards, f)
			go openExternal(f.url)
		})
	}()
}

// startForward listens on a loopback port here and makes the forward's
// tunnel block.
func startForward(c *rex.Client, session, arg string, t rex.ForwardTarget) (*portForward, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
	f := &portForward{arg: arg, target: t, url: t.At(ln.Addr().String()), session: session, block: out.BlockID, ln: ln}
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

func (a *App) closeForward(f *portForward) {
	a.forwards = slices.DeleteFunc(a.forwards, func(o *portForward) bool { return o == f })
	go f.close()
}

// openURL is client.url.open: a link opens with the system's handler,
// but on a remote host a localhost one opens through a forward of its
// port, and a file:// one is downloaded through the focused terminal and
// its copy opened.
func (a *App) openURL(args map[string]any) {
	raw, _ := args["url"].(string)
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme == "":
		a.err = fmt.Sprintf("Couldn't open %q: not a URL", raw)
	case a.remote != nil && u.Scheme == "file":
		a.downloadAndOpen(u.Path)
	case a.remote != nil && (u.Scheme == "http" || u.Scheme == "https") && loopback(u.Hostname()):
		a.forwardPort(raw)
	case slices.Contains([]string{"http", "https", "mailto", "file"}, u.Scheme):
		go openExternal(raw)
	default:
		// shortcut: Rex's app asks before opening a link that starts another app; GoRex's refuses it.
		a.err = fmt.Sprintf("Couldn't open %s: GoRex opens http, https, mailto and file links only", raw)
	}
}

// loopback reports whether a host name is this machine's own.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && ip.IsLoopback()
}

// downloadAndOpen downloads a file of the host through the focused
// terminal into a folder of its own, so that no copy is overwritten,
// and opens the copy.
func (a *App) downloadAndOpen(path string) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		a.err = "Couldn't open " + path + ": no terminal to download it through"
		return
	}
	c, session, block := a.client, a.session, t.Focus.Block
	go func() {
		local, err := download(c, session, block, path)
		if err != nil {
			a.update(func() { a.err = fmt.Sprintf("Couldn't download %s: %v", path, err) })
			return
		}
		openExternal((&url.URL{Scheme: "file", Path: filepath.ToSlash(local)}).String())
	}()
}

// download copies a file of the host into a new folder of downloads in
// the app's directory, returning the copy's path.
func download(c *rex.Client, session, block, path string) (string, error) {
	base := filepath.Join(rex.Dir(), "downloads")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(base, "")
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, ".partial")
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	name, err := c.Download(ctx, session, block, path, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	local := filepath.Join(dir, filepath.Base(name))
	return local, os.Rename(tmp, local)
}

// watchConnection waits for the connection to drop, then reconnects.
func (s *shared) watchConnection(client *rex.Client) {
	<-client.Closed()
	s.redial(client, 1)
}

// redial continues the app's client on a new connection, once a while
// has passed, as Rex's app does, until one is made, unless the app let
// the connection go itself (Restart Server, Switch Host, quitting); its
// windows say so meanwhile.
func (s *shared) redial(client *rex.Client, attempt int) {
	w := s.front()
	if w == nil {
		return
	}
	w.update(func() {
		if s.client != client || s.appQuitting || w.quitting {
			return
		}
		msg := fmt.Sprintf("Lost the connection to %s. Reconnecting…", s.hostName())
		if attempt > 1 {
			msg = fmt.Sprintf("Lost the connection to %s. Reconnecting (attempt %d)…", s.hostName(), attempt)
		}
		s.eachWindow(func(a *App) { a.err = msg })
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
					go s.redial(client, attempt+1)
				case s.client != client:
					go c.Close()
				default:
					s.reconnect(c)
				}
			})
		}()
	})
}
