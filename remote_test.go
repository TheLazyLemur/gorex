package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// remoteServer starts another test server in a directory of its own, a
// remote host's stand-in, and returns its socket's path once it answers.
func remoteServer(t *testing.T) string {
	t.Helper()
	dir := testDir(t)
	o := rex.DefaultOptions(dir)
	// A host has no configuration file of the test's.
	o.Shell, o.ExitEmpty, o.Config = testShell.path, false, filepath.Join(dir, "init.lua")
	if remoteRex {
		rexShells(t)
		startRex(t, o.Socket, dir, o.Config)
	} else {
		go serveWith(o)
	}
	endpoint := rex.Endpoint(o.Socket)
	dialed := func() (*rex.Client, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return rex.DialApp(ctx, endpoint)
	}
	c, err := dialed()
	for i := 0; i < 250 && err != nil; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = dialed()
	}
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Version string `json:"rex_version"`
	}
	c.Call("server.version", map[string]any{}, &v)
	t.Logf("host server %s at %s", v.Version, endpoint)
	t.Cleanup(func() {
		c.Shutdown()
		time.Sleep(100 * time.Millisecond)
		os.RemoveAll(dir)
	})
	return o.Socket
}

// putHost adds a host at a socket to this machine's server's list.
func putHost(t *testing.T, label, sock string) hostEntry {
	t.Helper()
	h := hostEntry{ID: rex.NewHostID(), Label: label, Endpoints: []string{rex.Endpoint(sock)}}
	err := ownServer(func(c *rex.Client) error {
		return c.Call("hosts.put", map[string]any{"host": h}, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// ownHosts are the labels and endpoints of this machine's server's hosts.
func ownHosts(t *testing.T) string {
	t.Helper()
	var out struct {
		Hosts []hostEntry `json:"hosts"`
	}
	if err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) }); err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, h := range out.Hosts {
		s = append(s, h.Label+" "+strings.Join(h.Endpoints, " "))
	}
	return strings.Join(s, "; ")
}

// instance is the instance_id of the server the app is connected to.
func instance(t *testing.T, a *App) string {
	t.Helper()
	var out struct {
		InstanceID string `json:"instance_id"`
	}
	if err := a.client.Call("server.status", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
	return out.InstanceID
}

// pick opens a page of the palette with an action, types the query
// once the page's rows are in, and chooses the first row.
func pick(t *testing.T, a *App, tt *ui.Tester, action, query string, ready func() bool) {
	t.Helper()
	actionNamed(action).run(a, nil)
	waitFor(t, tt, action+"'s rows", ready)
	tt.Frame()
	tt.Type(query)
	tt.Frame()
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
}

// opened puts a stand-in for the browser in place, which keeps what it is
// given to open.
func opened(t *testing.T) chan string {
	t.Helper()
	ch := make(chan string, 8)
	was := openExternal
	openExternal = func(u string) error { ch <- u; return nil }
	t.Cleanup(func() { openExternal = was })
	return ch
}

// next is the next URL the stand-in for the browser was given, running
// frames while it waits.
func next(t *testing.T, tt *ui.Tester, ch chan string) string {
	t.Helper()
	var u string
	waitFor(t, tt, "a URL to open", func() bool {
		select {
		case u = <-ch:
			return true
		default:
			return false
		}
	})
	return u
}

// get is the body of a GET of a URL.
func get(t *testing.T, u string) string {
	t.Helper()
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// hostWeb starts a web server on the IPv6 loopback, standing in for one
// on a host: a forward of its port listens on the same port of 127.0.0.1
// here, which it leaves free. A forward reaches it by [::1], its URL's
// host: a dial of localhost tries 127.0.0.1 too once ::1 takes 300 ms, as
// it may under load, and that reaches the forward itself.
func hostWeb(t *testing.T) *url.URL {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "page "+r.URL.Path) }))
	web.Listener = ln
	web.Start()
	t.Cleanup(web.Close)
	u, _ := url.Parse(web.URL)
	return u
}

// getHere is get of a localhost URL through 127.0.0.1, where forwards
// listen, not ::1, where hostWeb's server does.
func getHere(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = "127.0.0.1:" + u.Port()
	return get(t, u.String())
}

// TestForwardPortInUse checks that Forward Port… of a port taken here
// says so and opens nothing, as Rex's app does.
func TestForwardPortInUse(t *testing.T) {
	// given
	// ... the app, a web server on 127.0.0.1, and a stand-in for the browser
	a, tt := newTestApp(t)
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer web.Close()
	u, _ := url.Parse(web.URL)
	browser := opened(t)

	// when
	// ... Forward Port… takes the web server's port
	pick(t, a, tt, "client.host.forward_port", u.Port(), func() bool { return true })
	waitFor(t, tt, "the error", func() bool { return a.err != "" })

	// then
	// ... it says the port is in use here, and opened nothing
	want := "Couldn't forward " + u.Port() + ": Port " + u.Port() + " on " + strings.ToLower(thisMachine()[:1]) + thisMachine()[1:] + " is already in use."
	if a.err != want || len(browser) != 0 || len(a.forwards) != 0 {
		t.Errorf("error %q, want %q; %d opened, %d forwards", a.err, want, len(browser), len(a.forwards))
	}
}

// TestReconnect checks that the app continues its client on a new
// connection when its connection drops, as Rex's app does (story 85).
func TestReconnect(t *testing.T) {
	// given
	// ... the app watching its connection, its shell running
	a, tt := newTestApp(t)
	go a.watchConnection(a.hostConn, a.client)
	p := a.tab().Focus
	waitFor(t, tt, "the shell", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
	old := a.client

	// when
	// ... the connection drops with no close, as a network drops one
	old.Drop()
	waitFor(t, tt, "the reconnection", func() bool { return a.client != old && a.err == "" })

	// then
	// ... the app is the same client on the new connection, and its window shows the shell again
	if a.client.ID != old.ID {
		t.Errorf("client %s after the reconnection, %s before", a.client.ID, old.ID)
	}
	q := a.tab().Focus
	waitFor(t, tt, "the shell again", func() bool { return q.term != nil && strings.Contains(q.term.Text(), testShell.prompt) })
}

// TestHostAddressOfAPipe checks that Add Remote Host takes a named
// pipe's path, which is no socket file, as its endpoint.
func TestHostAddressOfAPipe(t *testing.T) {
	// given
	// ... a named pipe's path
	pipe := `\\.\pipe\gorex-1`

	// when
	// ... Add Remote Host reads it
	endpoint, err := hostAddress(pipe)

	// then
	// ... it is the pipe's endpoint
	if endpoint != "npipe:////./pipe/gorex-1" || err != nil {
		t.Errorf("endpoint %q (%v)", endpoint, err)
	}
}

// TestAddRemoteHost checks that Add Remote Host… adds a server's socket
// to this machine's hosts and shows that server's sessions.
func TestAddRemoteHost(t *testing.T) {
	// given
	// ... the app on this machine's server, and another server standing in for a remote host
	a, tt := newTestApp(t)
	here := instance(t, a)
	sock := remoteServer(t)

	// when
	// ... Add Remote Host… takes the other server's socket path
	pick(t, a, tt, "client.host.add", sock, func() bool { return true })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" && a.err == "" })

	// then
	// ... the host, named after the socket's folder, is in this machine's list, and the window shows its server's session
	name := filepath.Base(filepath.Dir(sock))
	if got, want := ownHosts(t), name+" "+rex.Endpoint(sock); got != want {
		t.Errorf("hosts %q, want %q", got, want)
	}
	if a.remote.Label != name || instance(t, a) == here {
		t.Errorf("showing %+v on server %s, this machine's %s", a.remote, instance(t, a), here)
	}
}

// TestSwitchHost checks that Switch Host shows a host's sessions, then
// this machine's again.
func TestSwitchHost(t *testing.T) {
	// given
	// ... the app on this machine's session, and a host in its list
	a, tt := newTestApp(t)
	here, session := instance(t, a), a.session
	h := putHost(t, "devbox", remoteServer(t))

	// when
	// ... Switch Host chooses the host, then This Mac
	pick(t, a, tt, "client.host.switch", "devbox", func() bool { return len(a.hosts) == 1 })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })
	there := instance(t, a)
	pick(t, a, tt, "client.host.switch", thisMachine(), func() bool { return len(a.hosts) == 1 })
	waitFor(t, tt, "this machine's session", func() bool { return a.remote == nil && a.session == session })

	// then
	// ... the window showed the host's server, then this machine's and its session again
	if there == here || instance(t, a) != here {
		t.Errorf("servers %s then %s, this machine's %s (host %+v)", there, instance(t, a), here, h)
	}
}

// TestHostChipOfRemoteHost checks that the host chip's popover in a
// window showing a host names none of this machine's details: Rex's API
// sends no machine's model, chip or memory.
func TestHostChipOfRemoteHost(t *testing.T) {
	// given
	// ... the app, knowing this machine's details, showing a host's session
	a, tt := newTestApp(t)
	a.host = rex.HostInfo{Name: "here", Model: "Test Mac", Chip: "Test Chip", Memory: 16 << 30, OS: "Test OS", User: "tester"}
	putHost(t, "devbox", remoteServer(t))
	pick(t, a, tt, "client.host.switch", "devbox", func() bool { return len(a.hosts) == 1 })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })

	// when
	// ... the sidebar, which takes the title bar's place, is hidden and the host chip clicked
	a.noSidebar = true
	tt.Frame()
	click(t, tt, "Host devbox")

	// then
	// ... its popover names the host and none of this machine's details
	shown := slices.ContainsFunc([]string{"Test Mac", "Test Chip", "16 GB", "Test OS", "tester"}, tt.HasText)
	if !a.hostOpen || shown {
		t.Errorf("open %v, this machine's details shown %v; texts %q", a.hostOpen, shown, tt.Texts())
	}
}

// TestHostKeepsKeymap checks that the keys this machine's configuration
// file binds work on a host that has no configuration file, as Rex's.
func TestHostKeepsKeymap(t *testing.T) {
	// given
	// ... an app whose configuration file binds a mode, showing a split pane of a host
	a, tt := newConfiguredApp(t, func(string) string {
		return `rex.mode("panes", { exclusive = true })
rex.bind("ctrl+g", "client.mode.enter", { name = "panes" })
rex.bind("panes/z", "pane.zoom")
`
	})
	a.switchHost(putHost(t, "devbox", remoteServer(t)))
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })
	a.split(false)
	p := a.tab().Focus
	waitFor(t, tt, "the shell and the keymap", func() bool {
		_, mode := a.keyModes["panes"]
		return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) && mode
	})

	// when
	// ... Ctrl+G enters the mode and Z zooms
	tt.TypeKey(ui.Ctrl, ui.KeyG, "")
	tt.Frame()
	tt.TypeKey(0, ui.KeyZ, "z")
	tt.Frame()

	// then
	// ... the host's pane is zoomed
	waitFor(t, tt, "the zoom", func() bool { return a.tab().Zoom == p })
}

// TestRemoveHost checks that Remove Host… takes the host the app shows
// off the list, and the app shows this machine again.
func TestRemoveHost(t *testing.T) {
	// given
	// ... the app showing a host of its list
	a, tt := newTestApp(t)
	here := instance(t, a)
	h := putHost(t, "devbox", remoteServer(t))
	a.switchHost(h)
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })

	// when
	// ... Remove Host… chooses it
	pick(t, a, tt, "client.host.remove", "devbox", func() bool { return len(a.hosts) == 1 })
	waitFor(t, tt, "this machine's session", func() bool { return a.remote == nil && a.session != "" })

	// then
	// ... the list is empty, and the app is on this machine's server
	if got := ownHosts(t); got != "" || instance(t, a) != here {
		t.Errorf("hosts %q, server %s, this machine's %s", got, instance(t, a), here)
	}
}

// TestForwardPort checks that Forward Port… reaches a port of the host
// from the same port here, and opens it, as Rex's app does.
func TestForwardPort(t *testing.T) {
	// given
	// ... the app, a web server on the host's IPv6 loopback, its port free here on 127.0.0.1, and a stand-in for the browser
	a, tt := newTestApp(t)
	u := hostWeb(t)
	browser := opened(t)

	// when
	// ... Forward Port… takes the web server's address
	pick(t, a, tt, "client.host.forward_port", u.Host, func() bool { return true })
	got := next(t, tt, browser)

	// then
	// ... a localhost URL of the same port opened, which reaches the web server through the forward
	at, _ := url.Parse(got)
	if at.Hostname() != "localhost" || at.Port() != u.Port() || getHere(t, got+"/x") != "page /x" {
		t.Errorf("opened %q", got)
	}
}

// TestForwardTunnelClosed checks that a forward whose tunnel block
// closes stops listening and leaves the list, as Rex's app drops it.
func TestForwardTunnelClosed(t *testing.T) {
	// given
	// ... a forward Forward Port… made of a web server's port
	a, tt := newTestApp(t)
	u := hostWeb(t)
	browser := opened(t)
	pick(t, a, tt, "client.host.forward_port", u.Port(), func() bool { return true })
	next(t, tt, browser)
	f := a.forwards[0]

	// when
	// ... its tunnel block closes
	if err := a.client.Call("block.close", map[string]any{"session_id": f.session, "block_id": f.block}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, tt, "the forward to go", func() bool { return len(a.forwards) == 0 })

	// then
	// ... the port is free here again
	ln, err := net.Listen("tcp", "127.0.0.1:"+u.Port())
	if err != nil {
		t.Fatalf("port %s still taken: %v", u.Port(), err)
	}
	ln.Close()
}

// TestOpenURL checks that client.url.open on a remote host opens a
// loopback link through a forward of its port, a file:// one as a
// downloaded copy, and any other link as it is (story 111).
func TestOpenURL(t *testing.T) {
	// given
	// ... the app showing a host, a web server on the host's IPv6 loopback, a file, and a stand-in for the browser
	a, tt := newTestApp(t)
	a.switchHost(putHost(t, "devbox", remoteServer(t)))
	waitFor(t, tt, "the host's shell", func() bool {
		p := a.tab()
		return a.remote != nil && p != nil && p.Focus.term != nil && strings.Contains(p.Focus.term.Text(), testShell.prompt)
	})
	u := hostWeb(t)
	file := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(file, []byte("the host's notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	browser := opened(t)
	open := func(link string) string {
		a.perform([]byte(fmt.Sprintf(`{"call_id":"1","action":"client.url.open","args":{"url":%q}}`, link)))
		return next(t, tt, browser)
	}

	// when
	// ... client.url.open asks for the web server's page by its loopback address, the file, and another site
	page := open(u.String() + "/docs?x=1")
	copied := open(fileURL(file))
	other := open("https://example.com/a")

	// then
	// ... the page opened through a forward, the file as a copy here, and the other site as it was
	at, _ := url.Parse(page)
	if at.Port() != u.Port() || getHere(t, page) != "page /docs" {
		t.Errorf("opened %q for the page", page)
	}
	c, _ := url.Parse(copied)
	here := filepath.FromSlash(pathOf(c))
	b, err := os.ReadFile(here)
	if err != nil || string(b) != "the host's notes" || here == file || filepath.Base(here) != "notes.txt" {
		t.Errorf("opened %q for the file, holding %q (%v)", copied, b, err)
	}
	if other != "https://example.com/a" {
		t.Errorf("opened %q for the other site", other)
	}
}

// keepDisconnected sets the hosts Disconnect Host… let go for a test,
// and puts the list back after it.
func keepDisconnected(t *testing.T, ids ...string) {
	t.Helper()
	was := prefs.DisconnectedHosts
	prefs.DisconnectedHosts = ids
	t.Cleanup(func() { prefs.DisconnectedHosts = was })
}

// hostSessions are the labels of the sessions the app knows of on the
// host named name.
func hostSessions(a *App, name string) []string {
	var out []string
	for _, ss := range a.worldSessions() {
		if ss.hostName() == name {
			out = append(out, ss.Label)
		}
	}
	return out
}

// TestConnectSavedHosts checks that the app connects to each host of the
// list as it opens, but those Disconnect Host… let go, and lists them in
// the sidebar as Rex's does: a connected host without sessions under its
// name with New Session, the others as Disconnected Hosts to connect.
func TestConnectSavedHosts(t *testing.T) {
	// given
	// ... the app, and two hosts in the list, one of them let go before
	a, tt := newTestApp(t)
	putHost(t, "devbox", remoteServer(t))
	off := putHost(t, "buildbox", remoteServer(t))
	keepDisconnected(t, off.ID)

	// when
	// ... the app connects to the hosts of its list
	a.connectSaved()
	waitFor(t, tt, "devbox's connection", func() bool {
		_, made := tt.Find("New Session on devbox")
		_, off := tt.Find("Connect")
		return made && off
	})

	// then
	// ... devbox is connected and under its name with New Session, buildbox is not and is listed to connect
	texts := strings.Join(tt.Texts(), "|")
	for _, want := range []string{thisMachine(), "devbox|New Session", "1 Disconnected Host|buildbox|Connect"} {
		if !strings.Contains(texts, want) {
			t.Errorf("sidebar %q, want %q in it", texts, want)
		}
	}
	if a.connOf(off.ID) != nil {
		t.Errorf("connected to buildbox, which was let go")
	}
}

// TestLastWindowLetsHostsGo checks that closing the last window lets
// every connected host go, not every other one: a host kept connected
// went on adding its sessions to the next window's list, so Change
// Session… listed them again each time.
func TestLastWindowLetsHostsGo(t *testing.T) {
	// given
	// ... the app connected to two hosts
	a, tt := newTestApp(t)
	putHost(t, "devbox", remoteServer(t))
	putHost(t, "buildbox", remoteServer(t))
	a.connectSaved()
	waitFor(t, tt, "both hosts' connections", func() bool {
		_, dev := tt.Find("New Session on devbox")
		_, build := tt.Find("New Session on buildbox")
		return dev && build
	})

	// when
	// ... its last window closes
	a.closed()

	// then
	// ... it is connected to this machine's server alone
	if len(a.conns) != 1 || a.conns[0].remote != nil {
		t.Errorf("%d connections left, want this machine's alone", len(a.conns))
	}
}

// TestReopenLastWindow checks that a window opened after the last one
// closed, as from the Dock, shows the session again and opens tabs: the
// app kept the session with the connection it had closed, so the new
// window said "This session has no tabs" and that the connection was lost.
func TestReopenLastWindow(t *testing.T) {
	// given
	// ... the app on a session with a tab
	a, _ := newTestApp(t)
	s, session, tabs := a.shared, a.session, len(a.tabs)

	// when
	// ... its last window closes and another opens
	a.closed()
	s.conns = []*hostConn{{client: dial(t)}}
	b := s.restoreWindows()
	t.Cleanup(b.closed)

	// then
	// ... it shows the session with its tabs, and a new tab opens in it
	if b.err != "" || b.session != session || len(b.tabs) != tabs {
		t.Fatalf("the new window shows session %q with %d tabs and says %q, want %q, %d tabs", b.session, len(b.tabs), b.err, session, tabs)
	}
	b.newTab("")
	if b.err != "" || len(b.tabs) != tabs+1 {
		t.Errorf("a new tab leaves %d tabs and says %q, want %d tabs", len(b.tabs), b.err, tabs+1)
	}
}

// TestReopenLastWindowAsItWas checks that a window opened after the last
// one closed is as that one was: on its session, its sidebar as wide and
// the same sessions collapsed. Closing it kept an empty list of windows.
func TestReopenLastWindowAsItWas(t *testing.T) {
	// given
	// ... the app's one window on its second session, its sidebar wider and its first session collapsed
	keepPrefs(t)
	a, _ := newTestApp(t)
	s, first := a.shared, a.session
	a.showSession(a.createSession())
	a.width = sidebarW + 60
	a.setCollapsed(first, true)
	want := a.saved()

	// when
	// ... it closes and another opens
	a.closed()
	s.conns = []*hostConn{{client: dial(t)}}
	b := s.restoreWindows()
	t.Cleanup(b.closed)

	// then
	// ... the new window is as the closed one was
	if got := b.saved(); !reflect.DeepEqual(got, want) {
		t.Errorf("reopened %+v, want %+v", got, want)
	}
}

// TestDropHostWhileRead checks that a host let go while its blocks are read
// leaves nothing of them behind: a block kept without its title counted as
// read, and stayed without one when the host came back.
func TestDropHostWhileRead(t *testing.T) {
	// given
	// ... the app, which knows nothing of its session, and lets the host go as it asks for the first title
	a, tt := newTestApp(t)
	h, session, block := a.local(), a.session, a.tab().Focus.Block
	waitFor(t, tt, "the first read", func() bool {
		a.world.mu.Lock()
		defer a.world.mu.Unlock()
		_, ok := a.world.infos[block]
		return ok
	})
	a.world.forgetHost(h)
	guard := rex.CheckCall
	t.Cleanup(func() { rex.CheckCall = guard })
	rex.CheckCall = func(c *rex.Client, method string, params json.RawMessage) error {
		if method == "block.method" {
			a.world.dropHost(h)
		}
		return guard(c, method, params)
	}

	// when
	// ... it reads the session
	a.refreshView(h, session)

	// then
	// ... it keeps nothing of the block
	a.world.mu.Lock()
	defer a.world.mu.Unlock()
	_, title := a.world.titles[block]
	_, info := a.world.infos[block]
	if title || info {
		t.Errorf("title kept %v, program kept %v", title, info)
	}
}

// TestReopenBesideQuickTerminal checks that a click on the Dock icon opens
// a window when only the hidden quick terminal is left, on the connection
// it keeps.
func TestReopenBesideQuickTerminal(t *testing.T) {
	// given
	// ... the app with its quick terminal, the main window closed
	a, _ := newTestApp(t)
	s, client := a.shared, a.local().client
	q := &App{shared: s, hostConn: s.local(), quick: true}
	s.quickWin = q
	s.openWindow(q, "")
	t.Cleanup(q.closed)
	a.closed()

	// when
	// ... the Dock icon is clicked, then clicked again
	s.activate()
	b := s.front()
	t.Cleanup(b.closed)
	s.activate()

	// then
	// ... one window beside the quick terminal, on the same connection
	if b == q || len(s.windows) != 2 || s.local().client != client || b.err != "" || b.session == "" {
		t.Errorf("%d windows, the front one quick %v on session %q saying %q", len(s.windows), b.quick, b.session, b.err)
	}
}

// TestCloseWhileUpdated checks that a window closing while a host's
// goroutine updates it, as watch does, runs the update in the next frame,
// and that -race finds the two in step.
func TestCloseWhileUpdated(t *testing.T) {
	// given
	// ... the app, and a goroutine updating it
	a, _ := newTestApp(t)
	ran := false
	updated := make(chan struct{})
	go func() { a.update(func() { ran = true }); close(updated) }()

	// when
	// ... its window closes, and the next frame runs what was posted
	a.closed()
	<-updated
	a.runPosted()

	// then
	// ... the update ran
	if !ran {
		t.Error("the update did not run")
	}
}

// TestNewSessionOnHost checks that New Session on Host… makes a session
// on a host and shows it, while the sidebar keeps listing this machine's
// sessions with the host's, and a tab of this machine's chosen there
// shows this machine's server again.
func TestNewSessionOnHost(t *testing.T) {
	// given
	// ... the app on this machine's session, and a host in its list
	a, tt := newTestApp(t)
	here, session, wid := instance(t, a), a.session, a.tab().WID
	putHost(t, "devbox", remoteServer(t))

	// when
	// ... New Session on Host… chooses devbox, then the sidebar's tab of this machine's session is opened
	pick(t, a, tt, "session.new.on_host", "devbox", func() bool { return len(a.hosts) == 1 })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" && len(hostSessions(a, "devbox")) == 1 })
	there, mine, items := instance(t, a), hostSessions(a, thisMachine()), a.searchItems(func(string) bool { return true })
	a.openTab(session, wid, "")
	waitFor(t, tt, "this machine's session", func() bool { return a.remote == nil && a.session == session })

	// then
	// ... the window showed devbox's server with this machine's session still listed, the palette's rows under each host, then this machine's server
	if there == here || len(mine) != 1 || instance(t, a) != here {
		t.Errorf("servers %s then %s, this machine's %s; this machine's sessions %q", there, instance(t, a), here, mine)
	}
	hosts := map[string]bool{}
	for _, it := range items {
		hosts[strings.Split(it.detail, " · ")[0]] = true
	}
	if !hosts["devbox"] || !hosts[thisMachine()] {
		t.Errorf("palette rows' hosts %v", hosts)
	}
}

// TestDisconnectHost checks that Disconnect Host… lets a host go without
// taking it off the list, the window showing this machine's session and
// the next launch leaving it alone, and Connect Host… connects it again.
func TestDisconnectHost(t *testing.T) {
	// given
	// ... the app showing a session of a host of its list
	a, tt := newTestApp(t)
	keepDisconnected(t)
	h := putHost(t, "devbox", remoteServer(t))
	a.connectSaved()
	waitFor(t, tt, "the hosts", func() bool { return len(a.hosts) == 1 })
	a.newSessionOn(h)
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && len(hostSessions(a, "devbox")) == 1 })

	// when
	// ... Disconnect Host… chooses devbox, then Connect Host… does
	pick(t, a, tt, "client.host.disconnect", "devbox", func() bool { return true })
	waitFor(t, tt, "this machine's session", func() bool { return a.remote == nil && a.session != "" })
	gone, kept, hosts := hostSessions(a, "devbox"), slices.Clone(prefs.DisconnectedHosts), ownHosts(t)
	pick(t, a, tt, "client.host.connect", "devbox", func() bool { return true })
	waitFor(t, tt, "devbox's sessions again", func() bool { return len(hostSessions(a, "devbox")) == 1 })

	// then
	// ... devbox's sessions left the sidebar while it stayed in the list and was kept let go, until Connect Host…
	if len(gone) != 0 || !slices.Equal(kept, []string{h.ID}) || hosts != "devbox "+h.Endpoints[0] || len(prefs.DisconnectedHosts) != 0 {
		t.Errorf("devbox's sessions %q, let go %q, hosts %q, then let go %q", gone, kept, hosts, prefs.DisconnectedHosts)
	}
}

// TestDragTabToOtherHost checks that a tab dragged onto a session of
// another host stays where it was, its blocks running on its own host.
func TestDragTabToOtherHost(t *testing.T) {
	// given
	// ... the app on this machine's session, and a session on a host
	a, tt := newTestApp(t)
	session, wid := a.session, a.tab().WID
	a.connectHost(putHost(t, "devbox", remoteServer(t)), func(c *hostConn) { a.newSessionHere(c) })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && len(hostSessions(a, "devbox")) == 1 })
	remote := a.session
	a.openTab(session, wid, "")
	waitFor(t, tt, "this machine's session", func() bool { return a.session == session })

	// when
	// ... this machine's tab is dropped on the host's session
	a.dropTabs(&tabDrag{session: session, wids: []string{wid}}, remote, "")
	tt.Frame()

	// then
	// ... the tab is still this machine's
	if len(a.tabs) != 1 || a.tab().WID != wid {
		t.Errorf("tabs %d, the first %q, want %q", len(a.tabs), a.tab().WID, wid)
	}
}

// TestHostAction checks that a configuration file action run in a window
// showing a host's session runs on this machine's server, as Rex's app
// runs them on its home server, and its rex.session calls reach the
// host's session through the app.
func TestHostAction(t *testing.T) {
	// given
	// ... this machine's configuration file with an action that names its session, and the window on a host's session
	a, tt := newConfiguredApp(t, func(string) string {
		return `rex.action{ name = "name_it", title = "Name It", run = function(ctx)
  rex.session.set_label{ label = "named on " .. ctx.server }
end }
`
	})
	a.connectHost(putHost(t, "devbox", remoteServer(t)), func(c *hostConn) { a.newSessionHere(c) })
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && len(hostSessions(a, "devbox")) == 1 })

	// when
	// ... the action runs from the palette
	a.runAction("name_it", nil, "palette")

	// then
	// ... the host's session has the name
	waitFor(t, tt, "the name", func() bool { return slices.Equal(hostSessions(a, "devbox"), []string{"named on devbox"}) })
}
