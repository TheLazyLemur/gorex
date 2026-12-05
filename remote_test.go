package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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
	o.Shell, o.ExitEmpty = testShell.path, false
	go rex.ServeWith(o)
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

// TestReconnect checks that the app continues its client on a new
// connection when its connection drops, as Rex's app does (story 85).
func TestReconnect(t *testing.T) {
	// given
	// ... the app watching its connection, its shell running
	a, tt := newTestApp(t)
	go a.watchConnection(a.client)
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
// from a loopback port here, and opens it, as rex forward open does.
func TestForwardPort(t *testing.T) {
	// given
	// ... the app, a web server on a loopback port, and a stand-in for the browser
	a, tt := newTestApp(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "page "+r.URL.Path) }))
	defer web.Close()
	u, _ := url.Parse(web.URL)
	browser := opened(t)

	// when
	// ... Forward Port… takes the web server's port
	pick(t, a, tt, "client.host.forward_port", u.Port(), func() bool { return true })
	got := next(t, tt, browser)

	// then
	// ... a localhost URL of another port opened, which reaches the web server
	at, _ := url.Parse(got)
	if at.Hostname() != "localhost" || at.Port() == u.Port() || get(t, got+"/x") != "page /x" {
		t.Errorf("opened %q", got)
	}
}

// TestOpenURL checks that client.url.open on a remote host opens a
// localhost link through a forward of its port, a file:// one as a
// downloaded copy, and any other link as it is (story 111).
func TestOpenURL(t *testing.T) {
	// given
	// ... the app showing a host, a web server on a loopback port, a file, and a stand-in for the browser
	a, tt := newTestApp(t)
	a.switchHost(putHost(t, "devbox", remoteServer(t)))
	waitFor(t, tt, "the host's shell", func() bool {
		p := a.tab()
		return a.remote != nil && p != nil && p.Focus.term != nil && strings.Contains(p.Focus.term.Text(), testShell.prompt)
	})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "page "+r.URL.Path) }))
	defer web.Close()
	u, _ := url.Parse(web.URL)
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
	// ... client.url.open asks for the web server's page by localhost, the file, and another site
	page := open("http://localhost:" + u.Port() + "/docs?x=1")
	copied := open("file://" + file)
	other := open("https://example.com/a")

	// then
	// ... the page opened through a forward, the file as a copy here, and the other site as it was
	at, _ := url.Parse(page)
	if at.Port() == u.Port() || get(t, page) != "page /docs" {
		t.Errorf("opened %q for the page", page)
	}
	c, _ := url.Parse(copied)
	b, err := os.ReadFile(c.Path)
	if err != nil || string(b) != "the host's notes" || c.Path == file || filepath.Base(c.Path) != "notes.txt" {
		t.Errorf("opened %q for the file, holding %q (%v)", copied, b, err)
	}
	if other != "https://example.com/a" {
		t.Errorf("opened %q for the other site", other)
	}
}
