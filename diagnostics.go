package main

import (
	"encoding/json"
	"fmt"
	"log"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// serverReport is what the server says of itself, for Copy Version Info,
// Copy Debug Info and Rex Diagnostics.
type serverReport struct {
	Version struct {
		RexVersion  string `json:"rex_version"`
		Platform    string `json:"platform"`
		Commit      string `json:"commit"`
		Dirty       bool   `json:"dirty"`
		APIRevision uint32 `json:"api_revision"`
	}
	Status struct {
		PID          int       `json:"pid"`
		StartedAt    time.Time `json:"started_at"`
		SessionCount int       `json:"session_count"`
		ExitEmpty    bool      `json:"exit_empty"`
		Config       struct {
			Generation uint64 `json:"generation"`
			Hash       string `json:"hash"`
		} `json:"config"`
		Listeners []struct {
			Endpoint string `json:"endpoint"`
		} `json:"listeners"`
	}
	Clients []struct {
		ClientID string `json:"client_id"`
		Info     struct {
			Kind, Platform, Name, Version string
		} `json:"info"`
		ConnectedAt time.Time `json:"connected_at"`
		SessionIDs  []string  `json:"session_ids"`
	}
	err error
}

// report asks the server for its report.
func (s *shared) report() serverReport {
	var r serverReport
	var clients struct {
		Clients json.RawMessage `json:"clients"`
	}
	for _, call := range []struct {
		method string
		out    any
	}{{"server.version", &r.Version}, {"server.status", &r.Status}, {"client.list", &clients}} {
		if err := s.local().client.Call(call.method, map[string]any{}, call.out); err != nil {
			r.err = fmt.Errorf("%s: %w", call.method, err)
			return r
		}
	}
	json.Unmarshal(clients.Clients, &r.Clients)
	return r
}

// appBuild is the app's version, platform and commit, as the server's
// are spelt.
func appBuild() string {
	return build(rex.Version, runtime.GOOS+"_"+runtime.GOARCH, appCommit())
}

func appCommit() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	commit, dirty := "", false
	for _, kv := range bi.Settings {
		switch kv.Key {
		case "vcs.revision":
			commit = kv.Value
		case "vcs.modified":
			dirty = kv.Value == "true"
		}
	}
	if dirty && commit != "" {
		commit += "+"
	}
	return commit
}

// build is a version spelt with what it was built for and from.
func build(version, platform, commit string) string {
	s := version + " (" + platform
	if commit != "" {
		s += ", commit " + commit[:min(len(commit), 12)]
	}
	return s + ")"
}

// versionInfo is Copy Version Info's text: the app's version and the
// server's, as Rex's copies both.
func (r serverReport) versionInfo() string {
	server := "unknown: " + fmt.Sprint(r.err)
	if r.err == nil {
		commit := r.Version.Commit
		if r.Version.Dirty && commit != "" {
			commit += "+"
		}
		server = build(r.Version.RexVersion, r.Version.Platform, commit) + fmt.Sprintf(", API revision %d", r.Version.APIRevision)
	}
	return "GoRex " + appBuild() + "\nGoRex Server " + server + "\n"
}

// debugInfo is Copy Debug Info's report of the app, the system, the
// server and the clients.
func (s *shared) debugInfo(r serverReport) string {
	var b strings.Builder
	b.WriteString(r.versionInfo())
	h := s.host
	fmt.Fprintf(&b, "\nSystem\n  %s, %s, %d GB\n  %s\n", h.Model, h.Chip, h.Memory>>30, h.OS)
	if r.err == nil {
		st := r.Status
		fmt.Fprintf(&b, "\nServer\n  PID %d, started %s\n  %d sessions, exits when empty: %v\n  configuration loaded %d times",
			st.PID, st.StartedAt.Format(time.RFC3339), st.SessionCount, st.ExitEmpty, st.Config.Generation)
		if st.Config.Hash != "" {
			b.WriteString(", SHA-256 " + st.Config.Hash[:min(len(st.Config.Hash), 12)])
		}
		b.WriteString("\n")
		for _, l := range st.Listeners {
			b.WriteString("  listening on " + l.Endpoint + "\n")
		}
		fmt.Fprintf(&b, "\nClients\n")
		for _, c := range r.Clients {
			fmt.Fprintf(&b, "  %s: %s %s %s on %s, since %s, %d sessions\n", c.ClientID, c.Info.Kind, c.Info.Name, c.Info.Version, c.Info.Platform,
				c.ConnectedAt.Format(time.RFC3339), len(c.SessionIDs))
		}
	}
	b.WriteString("\nWindows\n")
	s.winMu.Lock()
	for _, w := range s.windows {
		fmt.Fprintf(&b, "  %s: %d tabs\n", w.session, len(w.tabs))
	}
	s.winMu.Unlock()
	return b.String()
}

// copyVersionInfo copies the app's and the server's versions, as Copy
// Version Info does.
func (a *App) copyVersionInfo() {
	a.services.WriteClipboard(a.report().versionInfo())
	a.say("Copied version info", "")
}

// copyDebugInfo copies the debug report, as Copy Debug Info does.
func (a *App) copyDebugInfo() {
	a.services.WriteClipboard(a.debugInfo(a.report()))
	a.say("Copied debug info", "")
}

// askRestartServer asks before restarting the server, as Restart
// Server… does.
func (a *App) askRestartServer() {
	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{Parent: a.win, Type: mygo.MessageWarning,
			Message: "Restart GoRex's server?",
			Detail:  "The programs running in GoRex's terminals stop, and the server starts again with their sessions.",
			Buttons: []string{"Restart Server", "Cancel"}})
		if err == nil && res.Button == 0 {
			a.restartServer()
		}
	}()
}

// restartServer stops the server and starts it again, then shows each
// window's session again on the new connection, off the main thread.
func (a *App) restartServer() {
	s := a.shared
	restart := s.restart
	if restart == nil {
		restart = (*rex.Client).Restart
	}
	h := s.local()
	c, err := restart(h.client, h.server.PID)
	a.update(func() {
		if err != nil {
			a.err = "Restart Server: " + err.Error()
			return
		}
		s.reconnect(h, c)
	})
}

// reconnect takes a new connection to a host's server for the old one,
// on the main thread: the app hears it all again, and each window
// showing the host shows its session again, or another when the server
// has it no more.
func (s *shared) reconnect(h *hostConn, c *rex.Client) {
	s.reconnected(h, h.client, c)
	h.client, h.attached = c, nil
	s.world.forgetHost(h)
	if err := c.Call("server.status", map[string]any{}, &h.server); err != nil {
		log.Printf("server.status: %v", err)
	}
	s.hear(h)
	if h.remote == nil {
		// A server started again turns built-in Tailscale on again.
		go s.followTailnet()
	}
	s.winMu.Lock()
	ws := slices.DeleteFunc(slices.Clone(s.windows), func(w *App) bool { return w.hostConn != h })
	s.winMu.Unlock()
	was := map[*App]string{}
	for _, w := range ws {
		was[w] = w.session
		w.forget()
		w.err = ""
	}
	for _, w := range ws {
		w.showSession(w.freeSession([]string{was[w]}))
	}
	if w := s.front(); w != nil && h.remote == nil {
		go w.loadKeymap(w.keymapArgs())
	}
}

// diagnostics is Rex Diagnostics' window: the server's report, and a
// call of any of its methods.
type diagnostics struct {
	s      *shared
	win    *mygo.Window
	report serverReport
	// method and params are the call to make, result its answer.
	method, params, result string
	// posted are the goroutines' changes waiting, without a window, for
	// the next frame (update), under postMu.
	postMu sync.Mutex
	posted []func()
}

// showDiagnostics opens Rex Diagnostics, or brings it to the front.
func (a *App) showDiagnostics() {
	s := a.shared
	if s.diag != nil {
		if s.diag.win != nil {
			s.diag.win.Focus()
		}
		return
	}
	d := &diagnostics{s: s, method: "server.status", params: "{}"}
	s.diag = d
	if s.makeWindow != nil {
		d.win = mygo.NewWindow(mygo.WindowOptions{Title: "GoRex Diagnostics", Width: 720, Height: 640, MinWidth: 480, MinHeight: 360,
			StateKey: "diagnostics", Content: ui.View(d.view)})
		d.win.OnClosed(func() { s.diag = nil })
	}
	d.refresh()
}

// refresh asks the server for its report again.
func (d *diagnostics) refresh() {
	go func() {
		r := d.s.report()
		d.update(func() { d.report = r })
	}()
}

// update runs a goroutine's change on the main thread: in the window, or
// without one in the next frame, as Settings' post does.
func (d *diagnostics) update(fn func()) {
	if d.win != nil {
		d.win.Update(fn)
		return
	}
	d.postMu.Lock()
	d.posted = append(d.posted, fn)
	d.postMu.Unlock()
}

// call makes the call typed, and shows its answer.
func (d *diagnostics) call() {
	method, params := strings.TrimSpace(d.method), strings.TrimSpace(d.params)
	go func() {
		// Blank sends no parameters at all, which differs from {}.
		var args any
		var out json.RawMessage
		var result string
		if params != "" {
			args = json.RawMessage(params)
		}
		if params != "" && !json.Valid([]byte(params)) {
			result = "The parameters are not JSON."
		} else if err := d.s.local().client.Call(method, args, &out); err != nil {
			result = err.Error()
		} else {
			b, _ := json.MarshalIndent(out, "", "  ")
			result = string(b)
		}
		d.update(func() { d.result = result })
	}()
}

func (d *diagnostics) view(c *ui.Context) {
	d.postMu.Lock()
	fns := d.posted
	d.posted = nil
	d.postMu.Unlock()
	for _, fn := range fns {
		fn()
	}
	k := colorsOf(c)
	c.Root().Background(k.bgBottom)
	ui.Scroll(c).Fill().Padding(20).Children(func() {
		ui.Column(c).Gap(14).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "GoRex Diagnostics").FontSize(17).FontWeight(600).TextColor(k.text).Grow(1)
				if ui.Button(c, "Refresh").Clicked() {
					d.refresh()
				}
				if ui.Button(c, "Copy Version Info").Clicked() {
					c.Services().WriteClipboard(d.report.versionInfo())
				}
				if ui.Button(c, "Copy Debug Info").Clicked() {
					c.Services().WriteClipboard(d.s.debugInfo(d.report))
				}
				if ui.Button(c, "Restart Server…").Clicked() {
					if w := d.s.front(); w != nil {
						w.askRestartServer()
					}
				}
			})
			ui.Text(c, d.s.debugInfo(d.report)).Font(termFont.Family).FontSize(12).TextColor(k.textMuted).Selectable()
			ui.Text(c, "Call a method").FontSize(14).FontWeight(600).TextColor(k.text)
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.TextInput(c, &d.method).Grow(1).Placeholder("session.list")
				if ui.Button(c, "Send").Clicked() {
					d.call()
				}
			})
			ui.TextArea(c, &d.params).Height(90).Font(termFont.Family).FontSize(12).Placeholder("{} — left empty, no parameters")
			if d.result != "" {
				ui.Text(c, d.result).Font(termFont.Family).FontSize(12).TextColor(k.text).Selectable()
			}
		})
	})
}
