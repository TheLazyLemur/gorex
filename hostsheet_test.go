package main

import (
	"testing"

	"github.com/egoist/mygo/ui"
)

// savedHostSettings puts a host in this machine's list, has the app read
// and connect it, and opens Settings on Remote Hosts.
func savedHostSettings(t *testing.T) (*App, *ui.Tester, *ui.Tester, hostEntry) {
	t.Helper()
	keepPrefs(t)
	a, tt := newTestApp(t)
	h := putHost(t, "devbox", remoteServer(t))
	go a.connectSaved()
	waitFor(t, tt, "the host's connection", func() bool { return len(a.hosts) == 1 && a.connected(h) })
	st := openSettings(t, a)
	a.settings.page = "remoteHosts"
	st.Frame()
	return a, tt, st, h
}

// click clicks what shows or is labelled s, and draws a frame.
func click(t *testing.T, st *ui.Tester, s string) {
	t.Helper()
	if err := st.Click(s); err != nil {
		t.Fatalf("%v; texts %q", err, st.Texts())
	}
	st.Frame()
}

// rename types a name into Edit Host's Name field, in place of its own.
func rename(t *testing.T, st *ui.Tester, name string) {
	t.Helper()
	r, ok := st.Find("Name")
	if !ok {
		t.Fatalf("no Name; texts %q", st.Texts())
	}
	st.ClickAt(r.X+r.W+80, r.Y+r.H/2)
	st.Frame()
	st.Key(ui.Cmd, ui.KeyA)
	st.Type(name)
	st.Frame()
}

// TestRemoteHostsPage checks that Remote Hosts lists each saved host as
// Rex's: its name over its address, Connect, and ⓘ, which opens Edit
// Host with its URL, name and icon.
func TestRemoteHostsPage(t *testing.T) {
	// given
	// ... a connected host in the list, Settings on Remote Hosts
	_, _, st, h := savedHostSettings(t)

	// when
	// ... the host's ⓘ is clicked
	rows := st.HasText("devbox") && st.HasText(h.Endpoints[0]) && st.HasText("Connect") && st.HasText("Add Remote Host…")
	click(t, st, "Edit devbox")

	// then
	// ... the page listed the host, and the sheet shows Rex's header, its URL, name and icon, Forwards asking for a session of the host's, and Rex's buttons
	for _, s := range []string{"Edit Host", "Changes are saved locally on this Mac.", "Host Details", h.Endpoints[0], "Globe", "Forwards", "Open a session on devbox to add a forward.", "Remove Host…", "Cancel", "Save"} {
		if !rows || !st.HasText(s) {
			t.Errorf("rows shown %v; %q not shown; texts %q", rows, s, st.Texts())
		}
	}
}

// TestEditHostSave checks that Edit Host's Save keeps the host's new
// name and icon in this machine's list, as Rex's sheet saves them.
func TestEditHostSave(t *testing.T) {
	// given
	// ... Edit Host open on a host
	a, _, st, h := savedHostSettings(t)
	click(t, st, "Edit devbox")

	// when
	// ... the name becomes attic, the icon Cloud, and Save is clicked
	rename(t, st, "attic")
	click(t, st, "Globe")
	click(t, st, "Cloud")
	click(t, st, "Save")
	waitFor(t, st, "the sheet to close", func() bool { return a.settings.hostSheet == nil })

	// then
	// ... the list holds attic at the same address with the cloud icon, and the app calls it attic
	if got, want := ownHosts(t), "attic "+h.Endpoints[0]; got != want {
		t.Errorf("hosts %q, want %q", got, want)
	}
	if hs := savedHosts(t); len(hs) != 1 || hs[0].Icon != "cloud" || a.hosts[0].Label != "attic" || a.connOf(h.ID).hostName() != "attic" {
		t.Errorf("saved %+v, app's %+v", hs, a.hosts)
	}
}

// TestEditHostCancel checks that Edit Host's Cancel leaves the host as
// it was.
func TestEditHostCancel(t *testing.T) {
	// given
	// ... Edit Host open on a host, its name changed to attic
	a, _, st, h := savedHostSettings(t)
	click(t, st, "Edit devbox")
	rename(t, st, "attic")

	// when
	// ... Cancel is clicked
	click(t, st, "Cancel")

	// then
	// ... the sheet closed, and the host is devbox still
	if got, want := ownHosts(t), "devbox "+h.Endpoints[0]; a.settings.hostSheet != nil || got != want {
		t.Errorf("sheet %+v; hosts %q, want %q", a.settings.hostSheet, got, want)
	}
}

// TestEditHostForward checks that Edit Host's Forwards Add forwards the
// port typed on the host to the same port here, listed with its close,
// as Rex's sheet does, opening nothing.
func TestEditHostForward(t *testing.T) {
	// given
	// ... the app showing a session of a host's, a web server on the host's IPv6 loopback, and Edit Host open on the host
	a, tt, st, h := savedHostSettings(t)
	a.switchHost(h)
	waitFor(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })
	u := hostWeb(t)
	browser := opened(t)
	click(t, st, "Edit devbox")

	// when
	// ... the web server's address is typed and Add clicked
	click(t, st, "Port to forward")
	st.Type(u.Host)
	st.Frame()
	click(t, st, "Add")
	waitFor(t, tt, "the forward", func() bool { return len(a.connOf(h.ID).forwards) == 1 })
	st.Frame()

	// then
	// ... the sheet lists the forward, which reaches the web server from the same port here, and nothing opened
	row := st.HasText("devbox:"+u.Port()) && st.HasText("→ http://localhost:"+u.Port())
	if !row || getHere(t, "http://localhost:"+u.Port()+"/x") != "page /x" || len(browser) != 0 {
		t.Errorf("row shown %v, %d opened; texts %q", row, len(browser), st.Texts())
	}
}

// TestNewServerCard checks that Remote Hosts' Set up a new server opens
// the installation guide, as Rex's card does.
func TestNewServerCard(t *testing.T) {
	// given
	// ... Settings on Remote Hosts, and a stand-in for the browser
	keepPrefs(t)
	a, _ := newTestApp(t)
	st := openSettings(t, a)
	a.settings.page = "remoteHosts"
	st.Frame()
	browser := opened(t)

	// when
	// ... Installation Guide is clicked
	click(t, st, "Installation Guide")

	// then
	// ... the guide opened under the card's title
	if got := next(t, st, browser); got != installGuide || !st.HasText("Set up a new server") {
		t.Errorf("opened %q; texts %q", got, st.Texts())
	}
}

// savedHosts are this machine's server's hosts.
func savedHosts(t *testing.T) []hostEntry {
	t.Helper()
	hs, err := listHosts()
	if err != nil {
		t.Fatal(err)
	}
	return hs
}
