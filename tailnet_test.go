package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
	"gorex/internal/tailnettest"
)

// serverSettings opens Settings at its Server page, tall enough to show
// all of it.
func serverSettings(t *testing.T, a *App) *ui.Tester {
	t.Helper()
	st := openSettings(t, a)
	st.SetSize(860, 1400)
	a.settings.page = "server"
	st.Frame()
	return st
}

// goRexTailscale skips the test on the Rex modes, whose servers are Rex's,
// without the built-in Tailscale the test signs in.
func goRexTailscale(t *testing.T) {
	t.Helper()
	if onRex || remoteRex {
		t.Skip("needs GoRex's server's built-in Tailscale")
	}
}

// signInTailscale signs the server's built-in Tailscale in through
// Settings, as a person would: Sign In…, the sheet's hostname, Tab past
// the tags to the control server, the tests' Headscale, and the link the browser is
// given, which the test registers with Headscale.
func signInTailscale(t *testing.T, a *App, tt, st *ui.Tester) {
	t.Helper()
	tailnettest.Reachable(t)
	browser := opened(t)
	name := tailnettest.Name("gxa")
	tailnettest.Forget(t, name)
	for _, step := range []func() error{
		func() error { return st.Click("Sign In…") },
		func() error { return st.Click("Tailscale hostname") },
		func() error { st.Type(name); return nil },
		func() error { st.Key(0, ui.KeyTab); return nil },
		func() error { st.Key(0, ui.KeyTab); return nil },
		func() error { st.Type(tailnettest.ControlURL); return nil },
		func() error { return st.Click("Continue") },
	} {
		if err := step(); err != nil {
			t.Fatalf("%v; texts %q", err, st.Texts())
		}
		st.Frame()
	}
	var link string
	waitLong(t, tt, "the sign-in link", func() bool {
		select {
		case link = <-browser:
			return true
		default:
			return false
		}
	})
	tailnettest.Register(t, "gorex-test", link)
}

// waitLong is waitFor for the tailnet, whose control server and DERP
// take seconds to answer under a full run's load.
func waitLong(t *testing.T, tt *ui.Tester, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !cond(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; texts %q", what, tt.Texts())
		}
		tt.Frame()
	}
}

// testCertificates has built-in Tailscale serve HTTPS with certificates
// of the test's own, as Headscale issues none.
func testCertificates(t *testing.T) {
	t.Helper()
	was := rex.TailnetCertificate
	rex.TailnetCertificate = tailnettest.SelfSigned
	t.Cleanup(func() { rex.TailnetCertificate = was })
}

// TestTailscaleSignIn checks Settings → Server's Tailscale rows against
// the tests' Headscale: Sign In… signs the server's device in through
// the browser with the sheet's choices, the rows then show the account,
// the control server and the device's address, and a device that loses
// its sign-in raises Tailscale's sign-in notification.
func TestTailscaleSignIn(t *testing.T) {
	goRexTailscale(t)
	// given
	// ... the app, its Settings at the Server page, Tailscale off
	keepPrefs(t)
	testCertificates(t)
	inBackground(t, true)
	a, tt := newTestApp(t)
	st := serverSettings(t, a)
	off := st.HasText("Not serving over Tailscale.")

	// when
	// ... it signs in through the sheet and the browser, serves, and Headscale then expires the device
	signInTailscale(t, a, tt, st)
	waitLong(t, st, "the device to serve", func() bool { return a.tailnetNow().HTTPS.URL != "" })
	address := a.tailnetNow().HTTPS.URL
	st.Frame()
	signedIn, control, served := st.HasText("Signed in to Tailscale as gorex-test"), st.HasText(tailnettest.ControlURL), st.HasText(address)
	tailnettest.Expire(t, strings.TrimPrefix(address, "https://"))
	waitLong(t, st, "the sign-in to end", func() bool { return a.tailnetNow().State == "needs_login" })

	// then
	// ... Settings showed it off, then signed in as Headscale's user, its control server and its address, and the lost sign-in notified
	if !off || !signedIn || !control || !served || !prefs.TailnetOn {
		t.Errorf("off %v, signed in %v, control %v, address %s %v, on %v; texts %q", off, signedIn, control, address, served, prefs.TailnetOn, st.Texts())
	}
	if shown := shownNow(); !slices.ContainsFunc(shown, func(s string) bool { return strings.HasPrefix(s, "tailscale-sign-in ") }) {
		t.Errorf("notifications %q", shown)
	}
}

// TestTailscaleFailure checks that built-in Tailscale stopping with an
// error raises Tailscale's failure notification, and that Settings shows
// the error with Retry: Headscale issues no certificate, so the device
// cannot serve HTTPS.
func TestTailscaleFailure(t *testing.T) {
	goRexTailscale(t)
	// given
	// ... the app, its Settings at the Server page
	keepPrefs(t)
	inBackground(t, true)
	a, tt := newTestApp(t)
	st := serverSettings(t, a)

	// when
	// ... it signs in, and the device finds no certificate to serve with
	signInTailscale(t, a, tt, st)
	waitLong(t, st, "Tailscale to stop", func() bool { return a.tailnetNow().Error != "" })
	st.Frame()

	// then
	// ... the error notified, and shows with Retry
	failed := a.tailnetNow().Error
	if shown := shownNow(); !slices.Contains(shown, "tailscale-failures "+failed) || !st.HasText(failed) || !st.HasText("Retry") {
		t.Errorf("error %q; notifications %q; texts %q", failed, shown, st.Texts())
	}
}

// TestTailscaleNoticeRows checks that Tailscale's notification rows,
// turned off while a status arrives on the goroutine that follows
// Tailscale, are off for the next status, and that -race finds the two
// in step.
func TestTailscaleNoticeRows(t *testing.T) {
	// given
	// ... the app, and Settings' Tailscale notification rows
	keepPrefs(t)
	a, _ := newTestApp(t)
	_, notices, _ := tailscaleSettings()
	lost := func() { a.tailnetNotices(tsStatus{State: "running"}, tsStatus{State: "needs_login"}) }

	// when
	// ... the device loses its sign-in on another goroutine while the rows are turned off, then loses it again
	done := make(chan struct{})
	go func() { lost(); close(done) }()
	for _, st := range notices {
		a.change(st, false)
	}
	<-done
	before := len(shownNow())
	lost()

	// then
	// ... the second loss raised no notification
	if shown := shownNow(); len(shown) != before {
		t.Errorf("notifications %q, want none after the first %d", shown, before)
	}
}

// TestConnectThroughServerTailscale checks Rex 2304's outbound route:
// with Connect through this server's Tailscale on, the app reaches a
// saved host on the tailnet through dial tunnels of this machine's
// server, whose built-in Tailscale is the only way there, and closes
// them once Disconnect Host… lets the host go.
func TestConnectThroughServerTailscale(t *testing.T) {
	goRexTailscale(t)
	// given
	// ... the server signed in to the tests' tailnet, the route on, and a host whose server a device of the tailnet passes on at its port 7297
	keepPrefs(t)
	testCertificates(t)
	a, tt := newTestApp(t)
	st := serverSettings(t, a)
	signInTailscale(t, a, tt, st)
	waitLong(t, st, "the device to run", func() bool { return a.tailnetNow().State == "running" })
	prefs.TailnetRoute = true
	sock := remoteServer(t)
	device := tailnettest.Device(t, "gorex-test", testDir(t))
	ln, err := device.Listen("tcp", ":7297")
	if err != nil {
		t.Fatal(err)
	}
	go passOn(ln, sock)
	status, err := device.Up(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + strings.TrimSuffix(status.Self.DNSName, ".") + ":7297"
	putEndpoint(t, "tailbox", endpoint)
	here := instance(t, a)

	// when
	// ... Switch Host chooses the host, then Disconnect Host… lets it go
	pick(t, a, tt, "client.host.switch", "tailbox", func() bool { return len(a.hosts) == 1 })
	waitLong(t, tt, "the host's session", func() bool { return a.remote != nil && a.session != "" })
	there, through := instance(t, a), tunnels(t)
	pick(t, a, tt, "client.host.disconnect", "tailbox", func() bool { return true })
	waitFor(t, tt, "this machine's session", func() bool { return a.remote == nil })
	time.Sleep(200 * time.Millisecond)

	// then
	// ... the host's server answered through a tunnel of this machine's server to it, closed once the host was disconnected
	want := "fwd " + strings.TrimPrefix(endpoint, "http://")
	if there == here || !slices.Contains(through, want) || slices.Contains(tunnels(t), want) {
		t.Errorf("servers %s then %s; tunnels %q, then %q; want %q", here, there, through, tunnels(t), want)
	}
}

// passOn passes each connection ln takes on to the server at sock.
func passOn(ln net.Listener, sock string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			s, err := net.Dial("unix", sock)
			if err != nil {
				return
			}
			defer s.Close()
			go io.Copy(s, c)
			io.Copy(c, s)
		}()
	}
}

// putEndpoint adds a host at an endpoint to this machine's server's list.
func putEndpoint(t *testing.T, label, endpoint string) {
	t.Helper()
	h := hostEntry{ID: rex.NewHostID(), Label: label, Endpoints: []string{endpoint}}
	if err := ownServer(func(c *rex.Client) error { return c.Call("hosts.put", map[string]any{"host": h}, nil) }); err != nil {
		t.Fatal(err)
	}
}

// tunnels are the labels of this machine's server's dial tunnels.
func tunnels(t *testing.T) []string {
	t.Helper()
	var out []string
	err := ownServer(func(c *rex.Client) error {
		var list struct {
			Sessions []struct {
				ID string `json:"session_id"`
			} `json:"sessions"`
		}
		if err := c.Call("session.list", map[string]any{}, &list); err != nil {
			return err
		}
		for _, s := range list.Sessions {
			var blocks struct {
				Blocks []struct {
					Label  string `json:"label"`
					Flavor string `json:"flavor"`
				} `json:"blocks"`
			}
			if err := c.Call("session.attach", map[string]any{"session_id": s.ID}, nil); err != nil {
				return err
			}
			if err := c.Call("session.list_blocks", map[string]any{"session_id": s.ID}, &blocks); err != nil {
				return err
			}
			for _, b := range blocks.Blocks {
				if b.Flavor == rex.DialFlavor {
					out = append(out, b.Label)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPairFromAnotherDevice checks the Pair from Another Device sheet:
// it pages through this Mac, which shows the step Tailscale needs first,
// and each saved host another device can reach, whose code and URL it
// shows, with Copy URL; a host with only a socket of this machine's has
// no page.
func TestPairFromAnotherDevice(t *testing.T) {
	// given
	// ... Tailscale off, a host at an address and one at a socket
	keepPrefs(t)
	a, _ := newTestApp(t)
	putEndpoint(t, "studio", "https://studio.example.ts.net")
	putHost(t, "local", remoteServer(t))
	st := serverSettings(t, a)
	waitFor(t, st, "the hosts", func() bool { return len(a.settings.hosts) == 2 })

	// when
	// ... Show QR Code… opens the sheet, Next pages to the host, and Copy URL copies its address
	st.SetClipboard("")
	must := func(err error) {
		if err != nil {
			t.Fatalf("%v; texts %q", err, st.Texts())
		}
	}
	must(st.Click("Show QR Code…"))
	st.Frame()
	first := strings.Join(st.Texts(), "|")
	must(st.Click("Next"))
	st.Frame()
	second := strings.Join(st.Texts(), "|")
	must(st.Click("Copy URL"))
	st.Frame()

	// then
	// ... this Mac's page asks to sign in, the host's shows its URL and code, and two pages in all
	if !strings.Contains(first, "1 of 2") || !strings.Contains(first, "Sign In to Tailscale") ||
		!strings.Contains(second, "2 of 2") || !strings.Contains(second, "studio") || st.Clipboard() != "https://studio.example.ts.net" {
		t.Errorf("first %q; second %q; clipboard %q", first, second, st.Clipboard())
	}
	if _, ok := st.Find("QR code of https://studio.example.ts.net"); !ok {
		t.Errorf("no QR code; texts %q", st.Texts())
	}
}

// TestOnTailnet checks which endpoints the outbound route takes: those
// at a Tailscale address, under ts.net, or under the tailnet's own
// MagicDNS suffix.
func TestOnTailnet(t *testing.T) {
	// given
	// ... a device of a tailnet whose suffix is example.org's
	var st tsStatus
	json.Unmarshal([]byte(`{"state":"running","dns_name":"studio.tail.example.org"}`), &st)

	// when
	// ... endpoints are tested
	var got []string
	for _, e := range []string{"http://100.101.2.3:7297", "https://box.tail1234.ts.net", "box.tail.example.org:7297", "[fd7a:115c:a1e0::1]:7297",
		"http://192.168.1.2:7297", "https://example.org", "box.local:7297"} {
		if onTailnet(e, st) {
			got = append(got, e)
		}
	}

	// then
	// ... the Tailscale addresses and names are on it, the others not
	want := []string{"http://100.101.2.3:7297", "https://box.tail1234.ts.net", "box.tail.example.org:7297", "[fd7a:115c:a1e0::1]:7297"}
	if !slices.Equal(got, want) {
		t.Errorf("on the tailnet: %q", got)
	}
}
