package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/egoist/mygo/ui"
	"github.com/skip2/go-qrcode"

	"gorex/internal/rex"
)

// Built-in Tailscale, as Rex's app shows it: Settings → Server's
// Tailscale section turns this machine's server's Tailscale on and off,
// signs it in through the browser and out, and names it; Pair from
// Another Device shows the addresses other devices reach this machine and
// the saved hosts at, as QR codes; Tailscale's sign-in, approval and
// failures raise system notifications; and, with the developer setting
// Connect through this server's Tailscale, the app reaches the saved
// hosts on the tailnet through the server's own Tailscale (Rex 2304), so
// that the machine needs no Tailscale of its own. Rex's app keeps these
// choices and starts its server with them; GoRex's turns built-in
// Tailscale on as it finds its server with it off, as after a restart.
// The menu bar's icon and status menu show what Tailscale needs.

// tsStatus is built-in Tailscale's status, as server.status and
// tailscale_status_changed give it.
type tsStatus struct {
	Error   string `json:"error"`
	State   string `json:"state"`
	DNSName string `json:"dns_name"`
	AuthURL string `json:"auth_url"`
	Account struct {
		LoginName string `json:"login_name"`
	} `json:"account"`
	TailnetName         string   `json:"tailnet_name"`
	AllowTailnetMembers bool     `json:"allow_tailnet_members"`
	Tags                []string `json:"tags"`
	HTTPS               struct {
		State string `json:"state"`
		URL   string `json:"url"`
	} `json:"https"`
	ControlURL string `json:"control_url"`
}

// tailnetState is what the app knows of built-in Tailscale: its status,
// from own, a connection of the app's own to this machine's server that
// hears its changes whichever host the app shows, and the sign-in link
// the app opened last, when it asked to sign in.
type tailnetState struct {
	mu       sync.Mutex
	st       tsStatus
	own      *rex.Client
	signIn   bool
	opened   string
	starting chan struct{}
}

// tailnetNow is built-in Tailscale's status, as the app last heard it.
func (s *shared) tailnetNow() tsStatus {
	s.tailnet.mu.Lock()
	defer s.tailnet.mu.Unlock()
	return s.tailnet.st
}

// followTailnet connects to this machine's server to follow built-in
// Tailscale, unless the app does already, and returns the connection
// once made. The connection ends with the server; the next call makes
// another. The server's socket is read once: a server that goes is not
// looked for anywhere else.
func (s *shared) followTailnet() (*rex.Client, error) {
	t := &s.tailnet
	t.mu.Lock()
	if t.own != nil {
		defer t.mu.Unlock()
		return t.own, nil
	}
	if ch := t.starting; ch != nil {
		t.mu.Unlock()
		<-ch
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.own == nil {
			return nil, errors.New("this machine's server is not answering")
		}
		return t.own, nil
	}
	ch := make(chan struct{})
	t.starting = ch
	t.mu.Unlock()
	c, st, err := s.dialTailnet()
	t.mu.Lock()
	t.starting = nil
	if err == nil {
		t.own = c
	}
	t.mu.Unlock()
	close(ch)
	if err != nil {
		return nil, err
	}
	s.tailnetChanged(st)
	s.keepServing(st)
	go func() {
		<-c.Closed()
		t.mu.Lock()
		if t.own == c {
			t.own = nil
		}
		t.mu.Unlock()
	}()
	return c, nil
}

// dialTailnet connects to this machine's server, hears its
// tailscale_status_changed and reads built-in Tailscale's status.
func (s *shared) dialTailnet() (*rex.Client, tsStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := rex.DialCLIForApp(ctx, rex.SocketPath())
	if err != nil {
		return nil, tsStatus{}, err
	}
	c.OnEvent(func(e rex.Event) {
		var st tsStatus
		if e.Type == "tailscale_status_changed" && json.Unmarshal(e.Payload, &st) == nil {
			s.tailnetChanged(st)
		}
	})
	var status struct {
		Tailscale tsStatus `json:"tailscale"`
	}
	err = c.Call("session.attach_all", map[string]any{"event_scope": "session"}, nil)
	if err == nil {
		err = c.Call("server.status", map[string]any{}, &status)
	}
	if err != nil {
		c.Close()
		return nil, tsStatus{}, err
	}
	return c, status.Tailscale, nil
}

// keepServing turns built-in Tailscale on, as Settings has it, when the
// server has it off with no error: Rex's app starts its server with it.
func (s *shared) keepServing(st tsStatus) {
	if prefs.TailnetOn && st.State == "disabled" && st.Error == "" {
		s.tailnetCall("server.tailscale.enable", tailnetEnableArgs())
	}
}

// tailnetEnableArgs are server.tailscale.enable's arguments as Settings
// has them.
func tailnetEnableArgs() map[string]any {
	args := map[string]any{"allow_tailnet_members": prefs.TailnetMembers || len(prefs.TailnetTags) > 0}
	if prefs.TailnetHostname != "" {
		args["hostname"] = prefs.TailnetHostname
	}
	if len(prefs.TailnetTags) > 0 {
		args["advertise_tags"] = prefs.TailnetTags
	}
	if prefs.TailnetControl != "" {
		args["control_url"] = prefs.TailnetControl
	}
	return args
}

// tailnetCall calls a server.tailscale method on this machine's server,
// takes the status it answers, and says in Settings what failed.
func (s *shared) tailnetCall(method string, args map[string]any) (tsStatus, error) {
	var out struct {
		Tailscale tsStatus `json:"tailscale"`
	}
	c, err := s.followTailnet()
	if err == nil {
		err = c.Call(method, args, &out)
	}
	if err != nil {
		log.Printf("%s: %v", method, err)
		s.settingsError("Tailscale: " + err.Error())
		return tsStatus{}, err
	}
	s.tailnetChanged(out.Tailscale)
	return out.Tailscale, nil
}

// settingsError shows msg in Settings, when it is open.
func (s *shared) settingsError(msg string) {
	if a := s.front(); a != nil {
		a.update(func() {
			if w := s.settings; w != nil {
				w.err = msg
			}
		})
	}
}

// tailnetChanged takes built-in Tailscale's new status: the
// notifications its change raises, the sign-in link opened when the app
// asked to sign in, and Settings and the status menu drawn again.
func (s *shared) tailnetChanged(st tsStatus) {
	t := &s.tailnet
	t.mu.Lock()
	old := t.st
	t.st = st
	open := t.signIn && st.State == "needs_login" && st.AuthURL != "" && st.AuthURL != t.opened
	if open {
		t.opened = st.AuthURL
	}
	if st.State != "needs_login" && st.State != "starting" {
		t.signIn = false
	}
	t.mu.Unlock()
	if open {
		go func() {
			if err := openExternal(st.AuthURL); err != nil {
				s.settingsError("GoRex couldn't open your browser: " + err.Error())
			}
		}()
	}
	s.tailnetNotices(old, st)
	s.refreshStatusMenu()
	if a := s.front(); a != nil {
		a.update(func() {
			if w := s.settings; w != nil {
				w.update(func() {})
			}
		})
	}
}

// tailnetNotices raises the system notifications of Settings →
// Notifications' Tailscale rows, as Rex's: sign-in only when the device
// loses its sign-in while the app runs, approval when an administrator
// must approve it, and failure when Tailscale turns off with an error.
// It runs off the main thread, so it reads the rows under the tailnet's
// lock, which they are changed under.
func (s *shared) tailnetNotices(old, st tsStatus) {
	show := func(id, title, body string) { desktop.show(id, title, body, s.showServerSettings) }
	s.tailnet.mu.Lock()
	signIn, approval, failure := on(prefs.TailnetSignInNotices), on(prefs.TailnetApprovalNotices), on(prefs.TailnetFailureNotices)
	s.tailnet.mu.Unlock()
	switch {
	case st.State == "needs_login" && old.State == "running" && signIn:
		show("tailscale-sign-in", "GoRex needs you to sign in to Tailscale", "This Mac's Tailscale sign-in ended, so GoRex no longer serves over your tailnet.")
	case st.State == "needs_machine_approval" && old.State != st.State && approval:
		show("tailscale-approval", "Approve this Mac in Tailscale", "An administrator of your tailnet has to approve this device before GoRex serves on it.")
	case st.Error != "" && st.Error != old.Error && failure:
		show("tailscale-failures", "Tailscale stopped", st.Error)
	}
}

// showServerSettings opens Settings at Server, where Tailscale's rows are.
func (s *shared) showServerSettings() {
	if a := s.front(); a != nil {
		a.update(func() { openSettingsAt(a, "server") })
	}
}

// openSettingsAt opens Settings at a page; set in init, as Settings'
// rows lead here.
var openSettingsAt func(a *App, page string)

func init() {
	openSettingsAt = func(a *App, page string) {
		a.showSettings()
		if w := a.settings; w != nil {
			w.page = page
		}
	}
}

// serveTailnet turns built-in Tailscale on or off, as Serve over
// Tailscale does.
func (s *shared) serveTailnet(serve bool) {
	if serve {
		go s.tailnetCall("server.tailscale.enable", tailnetEnableArgs())
	} else {
		go s.tailnetCall("server.tailscale.disable", map[string]any{})
	}
}

// signInTailnet turns built-in Tailscale on as Settings has it and asks
// for a sign-in link, which opens in the browser once it comes.
func (s *shared) signInTailnet() {
	s.tailnet.mu.Lock()
	s.tailnet.signIn, s.tailnet.opened = true, ""
	s.tailnet.mu.Unlock()
	go func() {
		st, err := s.tailnetCall("server.tailscale.enable", tailnetEnableArgs())
		if err == nil && st.State != "running" {
			s.tailnetCall("server.tailscale.login", map[string]any{})
		}
	}()
}

// reopenSignIn opens the sign-in link again.
func (s *shared) reopenSignIn() {
	if u := s.tailnetNow().AuthURL; u != "" {
		go openExternal(u)
	}
}

// tailnetSuffix is the tailnet's MagicDNS suffix, from the device's name.
func (st tsStatus) tailnetSuffix() string {
	_, suffix, _ := strings.Cut(st.DNSName, ".")
	return suffix
}

// tailnetPrefixes are the addresses Tailscale gives devices.
var tailnetPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// onTailnet reports whether an endpoint's host is on the tailnet of
// built-in Tailscale whose status is st: a Tailscale address, or a name
// under Tailscale's ts.net or the tailnet's own MagicDNS suffix.
func onTailnet(endpoint string, st tsStatus) bool {
	host := endpoint
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return slices.ContainsFunc(tailnetPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	suffix := strings.ToLower(st.tailnetSuffix())
	return strings.HasSuffix(host, ".ts.net") || suffix != "" && strings.HasSuffix(host, "."+suffix)
}

// tailnetLink is the dial tunnels a host's connection goes through,
// closed when the host is disconnected or removed.
type tailnetLink struct{ *rex.TunnelDialer }

func (l tailnetLink) stop() { l.Close() }

// tailnetDialer is how the app reaches a host's TCP endpoint through
// this machine's server, as Connect through this server's Tailscale has
// it: dial tunnels of the server's, in its first session, or a session
// made for them when it has none, which reach the endpoint through its
// built-in Tailscale. Nil when the setting is off or the endpoint is not
// on the tailnet.
func (s *shared) tailnetDialer(endpoint string) (*rex.TunnelDialer, error) {
	if !prefs.TailnetRoute || strings.Contains(endpoint, "://") && !strings.HasPrefix(endpoint, "http") {
		return nil, nil
	}
	own, err := s.followTailnet()
	if err != nil || !onTailnet(endpoint, s.tailnetNow()) {
		return nil, err
	}
	var list struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := own.Call("session.list", map[string]any{}, &list); err != nil {
		return nil, err
	}
	if len(list.Sessions) == 0 {
		var made struct {
			ID string `json:"session_id"`
		}
		if err := own.Call("session.create", map[string]any{"label": "Tailscale"}, &made); err != nil {
			return nil, err
		}
		list.Sessions = append(list.Sessions, made)
	}
	session := list.Sessions[0].ID
	if err := own.Call("session.attach", map[string]any{"session_id": session}, nil); err != nil {
		return nil, err
	}
	return rex.NewTunnelDialer(own, session), nil
}

// tailscaleSettings are Settings → Server's Tailscale rows, in Rex's
// order, and the Tailscale rows of System Notifications and Developer.
func tailscaleSettings() (server, notices, developer []*setting) {
	server = []*setting{
		{page: "server", section: "Tailscale", title: "Serve over Tailscale", help: "Other devices of your tailnet reach GoRex's server through its own Tailscale device.",
			get: func() any { return prefs.TailnetOn }, set: func(s *shared, v any) error {
				prefs.TailnetOn = v.(bool)
				s.serveTailnet(prefs.TailnetOn)
				return nil
			}},
		{page: "server", section: "Tailscale", title: "Preferred Hostname", kind: rowSetting, help: "The device's name on the tailnet, which its address is made from; Tailscale may add to it to keep it unique.",
			row: (*settingsWindow).tailnetHostname},
		{page: "server", section: "Tailscale", title: "Limit access to your Tailscale account", help: "Only you, signed in to Tailscale, may connect; off, anyone your tailnet's rules let reach the device. A tagged device has no owner, so its tailnet's rules decide.",
			get: func() any { return !prefs.TailnetMembers && len(prefs.TailnetTags) == 0 }, set: func(s *shared, v any) error {
				if v.(bool) && len(prefs.TailnetTags) > 0 {
					return errors.New("a tagged device has no owner to limit access to; sign out and in again with no tags first")
				}
				prefs.TailnetMembers = !v.(bool)
				if st := s.tailnetNow(); st.State != "disabled" && st.State != "" {
					go s.tailnetCall("server.tailscale.enable", tailnetEnableArgs())
				}
				return nil
			}},
		{page: "server", section: "Tailscale", title: "Tags", kind: rowSetting, help: "The device's Tailscale tags, chosen as it signs in.", row: (*settingsWindow).tailnetTags},
		{page: "server", section: "Tailscale", title: "Control Server", kind: rowSetting, help: "The control server the device signs in with, chosen as it signs in.", row: (*settingsWindow).tailnetControl},
		{page: "server", section: "Tailscale", title: "Sign in to Tailscale", kind: rowSetting, help: "The account the device is signed in with, or the sign-in under way.", row: (*settingsWindow).tailnetSignIn},
	}
	notice := func(title, help string, p **bool) *setting {
		g, set := boolOf(p)
		// tailnetNotices reads the row on the goroutine that follows
		// Tailscale, under the tailnet's lock.
		locked := func(s *shared, v any) error {
			s.tailnet.mu.Lock()
			defer s.tailnet.mu.Unlock()
			return set(s, v)
		}
		return &setting{page: "notifications", section: "System Notifications", title: title, help: help, get: g, set: locked}
	}
	notices = []*setting{
		notice("Tailscale sign-in", "A system notification when this Mac's Tailscale sign-in ends while GoRex runs.", &prefs.TailnetSignInNotices),
		notice("Tailscale device approval", "A system notification when an administrator of your tailnet has to approve this Mac.", &prefs.TailnetApprovalNotices),
		notice("Tailscale failures", "A system notification when built-in Tailscale stops with an error.", &prefs.TailnetFailureNotices),
	}
	developer = developerOnly([]*setting{{page: "developer", section: "Experimental Features", title: "Connect through this server’s Tailscale",
		help: "Reaches the saved hosts on your tailnet through this Mac's server and its built-in Tailscale, with no Tailscale app needed here.",
		get:  func() any { return prefs.TailnetRoute }, set: func(_ *shared, v any) error { prefs.TailnetRoute = v.(bool); return nil }}})
	return server, notices, developer
}

// tailnetSheet is the sheet the Settings window shows over its pages for
// Tailscale: the sign-in's choices, the sign-out's question, or Pair from
// Another Device's codes.
type tailnetSheet struct {
	kind string // "signIn", "signOut" or "pair"
	open bool
	// The sign-in's choices, as typed, and why they were refused.
	hostname, tags, control, why string
	// page is the pair sheet's page: 0 this machine, then each host.
	page int
}

func (w *settingsWindow) openSheet(kind string) {
	w.sheet = &tailnetSheet{kind: kind, open: true, hostname: prefs.TailnetHostname, tags: strings.Join(prefs.TailnetTags, " "), control: prefs.TailnetControl}
}

func (w *settingsWindow) tailnetHostname(c *ui.Context, k *colors) {
	if w.tsHost == nil {
		h := prefs.TailnetHostname
		w.tsHost = &h
	}
	in := ui.TextInput(c, w.tsHost).Width(200).Placeholder("rex").Label("Preferred Hostname")
	if in.Submitted() {
		w.setHostname(*w.tsHost)
	}
}

// setHostname keeps the preferred hostname, and renames the device when
// built-in Tailscale is on.
func (w *settingsWindow) setHostname(name string) {
	name = strings.TrimSpace(name)
	if name != "" && !validHostname(name) {
		w.err = "Preferred Hostname: a hostname is 1 to 63 letters, digits or hyphens, with no hyphen first or last."
		return
	}
	w.err = ""
	prefs.TailnetHostname = name
	saveSettings()
	if st := w.s.tailnetNow(); name != "" && st.State != "disabled" && st.State != "" {
		go w.s.tailnetCall("server.tailscale.rename", map[string]any{"hostname": name})
	}
}

// validHostname reports whether name is one DNS label.
func validHostname(name string) bool {
	if len(name) == 0 || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return !(r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	})
}

func (w *settingsWindow) tailnetTags(c *ui.Context, k *colors) {
	tags := w.s.tailnetNow().Tags
	if len(tags) == 0 {
		tags = prefs.TailnetTags
	}
	shown := strings.Join(tags, ", ")
	if shown == "" {
		shown = "None"
	}
	ui.Text(c, shown).FontSize(12.5).TextColor(k.textMuted).Selectable()
}

func (w *settingsWindow) tailnetControl(c *ui.Context, k *colors) {
	u := firstNonEmpty(w.s.tailnetNow().ControlURL, prefs.TailnetControl, "Tailscale")
	ui.Text(c, u).FontSize(12.5).TextColor(k.textMuted).Selectable()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// tailnetSignIn shows where the sign-in is, and its buttons, as Rex's
// Sign in to Tailscale row.
func (w *settingsWindow) tailnetSignIn(c *ui.Context, k *colors) {
	st := w.s.tailnetNow()
	var text string
	var buttons []string
	switch {
	case st.State == "running":
		text = "Signed in to Tailscale"
		if st.Account.LoginName != "" {
			text += " as " + st.Account.LoginName
		}
		buttons = []string{"Sign Out…"}
	case st.State == "needs_machine_approval":
		text, buttons = "Approve this device in the Tailscale admin console.", []string{"Cancel"}
	case st.State == "needs_login" && st.AuthURL != "":
		text, buttons = "Finish the process in your browser.", []string{"Reopen", "Cancel"}
	case st.State == "needs_login" && prefs.TailnetOn && !w.s.tailnet.asking():
		text, buttons = "Serve over Tailscale is on, but this Mac isn't signed in.", []string{"Sign In…", "Turn Off"}
	case st.State == "needs_login", st.State == "starting":
		text, buttons = "Preparing to sign in…", []string{"Cancel"}
	case st.Error != "":
		text, buttons = st.Error, []string{"Copy Error", "Retry"}
	default:
		text, buttons = "Not serving over Tailscale.", []string{"Sign In…"}
	}
	ui.Column(c).Gap(6).AlignItems(ui.End).MaxWidth(360).Children(func() {
		ui.Text(c, text).FontSize(12.5).TextColor(k.textMuted).Selectable()
		ui.Row(c).Gap(8).Children(func() {
			for _, b := range buttons {
				if ui.Button(c, b).Clicked() {
					w.signInButton(c, b, st)
				}
			}
		})
	})
}

// asking reports whether the app asked to sign in and waits for the link.
func (t *tailnetState) asking() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.signIn
}

func (w *settingsWindow) signInButton(c *ui.Context, b string, st tsStatus) {
	s := w.s
	switch b {
	case "Sign In…":
		w.openSheet("signIn")
	case "Sign Out…":
		w.openSheet("signOut")
	case "Reopen":
		s.reopenSignIn()
	case "Cancel", "Turn Off":
		prefs.TailnetOn = false
		saveSettings()
		s.serveTailnet(false)
	case "Copy Error":
		c.Services().WriteClipboard(st.Error)
	case "Retry":
		prefs.TailnetOn = true
		saveSettings()
		s.serveTailnet(true)
	}
}

// remoteAddress is Pair from Another Device's row: the address other
// devices reach this machine at over the tailnet, or why there is none,
// and the button that shows the codes.
func (w *settingsWindow) remoteAddress(c *ui.Context, k *colors) {
	st := w.s.tailnetNow()
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		switch {
		case st.HTTPS.URL != "":
			ui.Text(c, st.HTTPS.URL).FontSize(12).Font(termFont.Family).TextColor(k.textMuted).Selectable()
			if ui.Button(c, "Copy").Clicked() {
				c.Services().WriteClipboard(st.HTTPS.URL)
			}
		case st.State == "running":
			ui.Text(c, "Waiting for an HTTPS certificate").FontSize(12.5).TextColor(k.textMuted)
		default:
			ui.Text(c, "Not serving over Tailscale.").FontSize(12.5).TextColor(k.textMuted)
		}
		if ui.Button(c, "Show QR Code…").Tooltip("Show QR code to pair a device").Clicked() {
			w.openSheet("pair")
		}
	})
}

// pairPage is a page of Pair from Another Device: a machine and the
// address another device reaches it at, or, for this machine before
// Tailscale serves, the step it needs first.
type pairPage struct {
	label, url, step string
}

// pairPages are this machine's page, then a page for each saved host
// with an address another device can reach: an http, https or ssh one,
// not a socket of this machine's.
func (w *settingsWindow) pairPages() []pairPage {
	st := w.s.tailnetNow()
	own := pairPage{label: thisMachine(), url: st.HTTPS.URL}
	switch {
	case own.url != "":
	case st.State == "running":
		own.step = "Waiting for an HTTPS certificate"
	case st.State == "disabled" && st.Account.LoginName == "" && !prefs.TailnetOn:
		own.step = "Sign In to Tailscale"
	default:
		own.step = "Turn On Tailscale"
	}
	pages := []pairPage{own}
	for _, h := range w.hosts {
		if i := slices.IndexFunc(h.Endpoints, func(e string) bool {
			return !strings.HasPrefix(e, "unix://") && !strings.HasPrefix(e, "npipe://")
		}); i >= 0 {
			pages = append(pages, pairPage{label: h.Label, url: h.Endpoints[i]})
		}
	}
	return pages
}

// tailnetSheets draws the open sheet.
func (w *settingsWindow) tailnetSheets(c *ui.Context, k *colors) {
	sh := w.sheet
	if sh == nil {
		return
	}
	ui.DialogBase(c, &sh.open, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop)
		panel.Width(440).Radius(14).Background(k.panel).Border(1, k.panelBorder).Padding(18, 20).Gap(12)
		switch sh.kind {
		case "signIn":
			w.signInSheet(c, k, sh)
		case "signOut":
			w.signOutSheet(c, k, sh)
		case "pair":
			w.pairSheet(c, k, sh)
		}
	})
	if !sh.open {
		w.sheet = nil
	}
}

func (w *settingsWindow) signInSheet(c *ui.Context, k *colors, sh *tailnetSheet) {
	ui.Text(c, "Sign In to Tailscale").FontSize(17).FontWeight(650).TextColor(k.text)
	ui.Text(c, "GoRex's server joins your tailnet as a device of its own, apart from any Tailscale app on this Mac.").FontSize(12).TextColor(k.textFaint)
	field := func(label, placeholder, help string, v *string) {
		ui.Column(c).Gap(4).Children(func() {
			ui.Text(c, label).FontSize(12.5).TextColor(k.text)
			ui.TextInput(c, v).Placeholder(placeholder).Label(label)
			ui.Text(c, help).FontSize(11.5).TextColor(k.textFaint)
		})
	}
	field("Tailscale hostname", "rex", "Optional. The device's name on the tailnet.", &sh.hostname)
	field("Tags", "tag:server", "Optional. A tagged device has no owner: your tailnet's rules decide who connects.", &sh.tags)
	field("Tailscale control server", "https://controlplane.tailscale.com", "Optional. A self-hosted control server's URL, as Headscale's; empty, Tailscale's own.", &sh.control)
	if sh.why != "" {
		ui.Text(c, sh.why).FontSize(12).TextColor(k.failed)
	}
	ui.Row(c).Gap(8).Children(func() {
		ui.Spacer(c)
		if ui.Button(c, "Cancel").Clicked() {
			sh.open = false
		}
		if ui.Button(c, "Continue").Clicked() {
			if why := w.signIn(sh); why != "" {
				sh.why = why
			} else {
				sh.open = false
			}
		}
	})
}

// signIn takes the sign-in sheet's choices, and signs in with them; or
// says why they cannot be.
func (w *settingsWindow) signIn(sh *tailnetSheet) string {
	host, control := strings.TrimSpace(sh.hostname), strings.TrimSpace(sh.control)
	tags := strings.FieldsFunc(sh.tags, func(r rune) bool { return r == ',' || r == ' ' })
	if host != "" && !validHostname(host) {
		return "A hostname is 1 to 63 letters, digits or hyphens, with no hyphen first or last."
	}
	for _, t := range tags {
		if name, ok := strings.CutPrefix(t, "tag:"); !ok || !validHostname(name) || !unicode.IsLetter(rune(name[0])) {
			return fmt.Sprintf("%s is not a tag: a tag is tag: and a name of letters, digits and hyphens, starting with a letter.", t)
		}
	}
	if u, err := url.Parse(control); control != "" && (err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
		return "The control server is an http or https URL."
	}
	prefs.TailnetOn, prefs.TailnetHostname, prefs.TailnetTags, prefs.TailnetControl = true, host, tags, control
	h := host
	w.tsHost = &h
	saveSettings()
	w.s.signInTailnet()
	return ""
}

func (w *settingsWindow) signOutSheet(c *ui.Context, k *colors, sh *tailnetSheet) {
	ui.Text(c, "Sign out of Tailscale?").FontSize(17).FontWeight(650).TextColor(k.text)
	ui.Text(c, "This Mac's server leaves your tailnet, and has to sign in again the next time Tailscale is turned on.").FontSize(12.5).TextColor(k.textMuted)
	ui.Row(c).Gap(8).Children(func() {
		ui.Spacer(c)
		if ui.Button(c, "Cancel").Clicked() {
			sh.open = false
		}
		if ui.Button(c, "Sign Out").Clicked() {
			sh.open = false
			prefs.TailnetOn = false
			saveSettings()
			go w.s.tailnetCall("server.tailscale.logout", map[string]any{})
		}
	})
}

// pairSheet pages through the codes of this machine and the saved hosts,
// as Rex 2304's Pair from Another Device: each a QR code of the address
// another device reaches it at, and Copy URL.
func (w *settingsWindow) pairSheet(c *ui.Context, k *colors, sh *tailnetSheet) {
	pages := w.pairPages()
	sh.page = min(sh.page, len(pages)-1)
	p := pages[sh.page]
	ui.Row(c).AlignItems(ui.Center).Children(func() {
		ui.Text(c, "Pair from Another Device").FontSize(17).FontWeight(650).TextColor(k.text)
		ui.Spacer(c)
		ui.Text(c, fmt.Sprintf("%d of %d", sh.page+1, len(pages))).FontSize(12).TextColor(k.textFaint)
	})
	ui.Column(c).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Text(c, p.label).FontSize(14).FontWeight(600).TextColor(k.text)
		if p.url == "" {
			ui.Text(c, p.step).FontSize(12.5).TextColor(k.textMuted)
			if p.step != "Waiting for an HTTPS certificate" && ui.Button(c, p.step).Clicked() {
				if p.step == "Sign In to Tailscale" {
					sh.kind = "signIn"
				} else {
					prefs.TailnetOn = true
					saveSettings()
					w.s.serveTailnet(true)
				}
			}
			return
		}
		if bm := qrBitmap(p.url); bm != nil {
			ui.Image(c, bm).Size(200, 200).Label("QR code of " + p.url)
		}
		ui.Text(c, p.url).FontSize(12).Font(termFont.Family).TextColor(k.textMuted).Selectable()
		ui.Text(c, "Scan it with the other device's camera, or open the address there. The device must reach this address, as on the same tailnet.").FontSize(11.5).TextColor(k.textFaint)
		if ui.Button(c, "Copy URL").Clicked() {
			c.Services().WriteClipboard(p.url)
		}
	})
	ui.Row(c).Gap(8).Children(func() {
		if ui.Button(c, "Previous").Disabled(sh.page == 0).Clicked() {
			sh.page--
		}
		if ui.Button(c, "Next").Disabled(sh.page == len(pages)-1).Clicked() {
			sh.page++
		}
		ui.Spacer(c)
		if ui.Button(c, "Done").Clicked() {
			sh.open = false
		}
	})
}

// qrCodes are the QR codes drawn, by URL.
var qrCodes = map[string]*ui.Bitmap{}

// qrBitmap is a QR code of u, dark on light as scanners read best.
func qrBitmap(u string) *ui.Bitmap {
	if bm, ok := qrCodes[u]; ok {
		return bm
	}
	q, err := qrcode.New(u, qrcode.Medium)
	if err != nil {
		log.Printf("QR code: %v", err)
		return nil
	}
	bm := ui.NewBitmap(q.Image(400))
	qrCodes[u] = bm
	return bm
}
