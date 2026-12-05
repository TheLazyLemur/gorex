package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// Settings › Remote Hosts, as Rex's RemoteHostsSettingsView: a box with
// a row a saved host (RemoteHostSettingsRow), Add Remote Host… under it,
// and Edit Host (RemoteHostSheet in its edit mode), the sheet a row's ⓘ
// opens over the window, which changes the host in this machine's list,
// and lists the host's forwards (HostPortForwardsSection). A forward is
// not saved with the host: it lives with a tunnel block of one of the
// host's sessions, as Rex's PortForward does, and goes with the app's
// connection to the host.

// hostIcon is an icon a host can have, as Rex's RemoteHostIcon: its name
// in the host's icon field (Rex's raw value, an SF Symbol's name), the
// title its popup shows, and GoRex's glyph for it.
//
// shortcut: Rex's titles are inline Swift strings the binary's text does not give; all but Globe (the user's shot) are GoRex's guess.
type hostIcon struct{ id, title, glyph string }

var hostIcons = []hostIcon{
	{"globe", "Globe", "globe"},
	{"server.rack", "Server Rack", "server"},
	{"cloud", "Cloud", "cloud"},
	{"macbook", "MacBook", "laptop"},
	{"macmini", "Mac mini", "mac-mini"},
	{"macstudio", "Mac Studio", "mac-studio"},
	{"desktopcomputer", "Desktop Computer", "monitor"},
}

// hostIconOf is a host's icon, the globe when it has none or one GoRex
// does not know, as Rex's default.
func hostIconOf(id string) hostIcon {
	if i := slices.IndexFunc(hostIcons, func(h hostIcon) bool { return h.id == id }); i >= 0 {
		return hostIcons[i]
	}
	return hostIcons[0]
}

// hostRows are the saved hosts, each its icon, its name over its
// address, Connect and ⓘ; Rex's help when there are none.
//
// shortcut: Rex's rows have a drag handle that orders the list; GoRex's server lists hosts by label, so the rows have none.
func (w *settingsWindow) hostRows(c *ui.Context, k *colors) {
	if len(w.s.hosts) == 0 {
		ui.Text(c, "Add a Rex HTTP, HTTPS, or SSH address to use its sessions in every window.").FontSize(12).TextColor(k.textFaint).Margin(14, 0)
		return
	}
	for i, h := range w.s.hosts {
		if i > 0 {
			ui.Divider(c)
		}
		ui.Row(c.Key("host " + h.ID)).Height(52).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon(hostIconOf(h.Icon).glyph)).Size(18, 18).TextColor(k.textMuted)
			ui.Column(c).Grow(1).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, h.Label).FontSize(13).TextColor(k.text).SingleLine().Ellipsis("…")
				ui.Text(c, strings.Join(h.Endpoints, ", ")).FontSize(11).TextColor(k.textFaint).SingleLine().Ellipsis("…")
			})
			// Connect connects the host as the sidebar's does; dim while
			// it is connected.
			on := w.s.connected(h)
			b := ui.ButtonBase(c).Padding(2, 9).Radius(9).Background(k.hover).Label("Connect " + h.Label).Disabled(on || w.app() == nil)
			if b.Clicked() {
				w.app().connectHost(h, nil)
			}
			b.Children(func() {
				ui.Text(c, "Connect").FontSize(10.5).TextColor(map[bool]ui.Color{true: k.textFaint, false: k.text}[on])
			})
			if iconButton(c, k, "info", "Edit "+h.Label, 24, 17).Clicked() {
				w.editHost(h)
			}
		})
	}
}

// addHostButton is Add Remote Host… under the list, at its right, which
// opens the palette's Add Remote Host page in the front window.
func (w *settingsWindow) addHostButton(c *ui.Context, k *colors) {
	ui.Row(c).Margin(6, 0, 0, 0).Children(func() {
		ui.Spacer(c)
		if ui.Button(c, "Add Remote Host…").Disabled(w.app() == nil).Clicked() {
			a := w.app()
			a.run(actionNamed("client.host.add"), nil)
			a.do(func() { a.win.Focus() })
		}
	})
}

// hostSheet is Edit Host's state: the host, its fields as typed, why
// Save was refused, and whether Remove Host… asks first.
type hostSheet struct {
	host            hostEntry
	url, name, icon string
	open, removing  bool
	saving          bool
	why             string
	// port is the Forwards field's text, adding whether its Add is being
	// made, and portWhy why it could not be.
	port, portWhy string
	adding        bool
}

func (w *settingsWindow) editHost(h hostEntry) {
	url := ""
	if len(h.Endpoints) > 0 {
		url = h.Endpoints[0]
	}
	w.hostSheet = &hostSheet{host: h, url: url, name: h.Label, icon: hostIconOf(h.Icon).title, open: true}
}

// editHostSheet draws Edit Host, as Rex's HostSheetLayout: a header of
// the host's icon, the title and what Save does; Host Details, each
// field a row of a label and its control; and a footer of Remove Host…
// at the left, Cancel and Save at the right.
func (w *settingsWindow) editHostSheet(c *ui.Context, k *colors) {
	sh := w.hostSheet
	if sh == nil {
		return
	}
	ui.DialogBase(c, &sh.open, func(backdrop, panel ui.Element) {
		backdrop.Background(k.backdrop)
		panel.Width(478).Radius(18).Background(k.panel).Border(1, k.panelBorder).Gap(0)
		ui.Row(c).Padding(16, 20).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon(hostIconOf(sh.host.Icon).glyph)).Size(28, 28).TextColor(k.text)
			ui.Column(c).Gap(2).Children(func() {
				ui.Text(c, "Edit Host").FontSize(16).FontWeight(700).TextColor(k.text)
				ui.Text(c, "Changes are saved locally on this Mac.").FontSize(12).TextColor(k.textMuted)
			})
		})
		ui.Divider(c)
		ui.Column(c).Padding(14, 20, 16, 20).Gap(8).Children(func() {
			ui.Text(c, "Host Details").FontSize(13).FontWeight(600).TextColor(k.text).Margin(0, 0, 0, 10)
			ui.Column(c).Radius(10).Background(k.box).Padding(0, 10).Children(func() {
				sheetRow(c, k, "URL", func() { ui.TextInput(c, &sh.url).Grow(1).Label("URL").Font(termFont.Family) })
				ui.Divider(c)
				sheetRow(c, k, "Name", func() { ui.TextInput(c, &sh.name).Grow(1).Label("Name") })
				ui.Divider(c)
				sheetRow(c, k, "Icon", func() {
					ui.Spacer(c)
					titles := make([]string, len(hostIcons))
					for i, ic := range hostIcons {
						titles[i] = ic.title
					}
					ui.Select(c, &sh.icon, titles).Width(170).Label("Icon")
				})
			})
			if sh.why != "" {
				ui.Text(c, sh.why).FontSize(12).TextColor(k.failed).Margin(4, 0, 0, 10).Selectable()
			}
			w.hostForwards(c, k, sh)
		})
		ui.Divider(c)
		ui.Row(c).Padding(14, 16).Gap(8).AlignItems(ui.Center).Children(func() {
			if sh.removing {
				ui.Text(c, "Removing a host leaves its sessions running on the remote server.").FontSize(12).TextColor(k.textMuted).Grow(1).MinWidth(0)
				if ui.Button(c, "Cancel").Clicked() {
					sh.removing = false
				}
				if ui.Button(c, "Remove").TextColor(k.failed).Disabled(w.app() == nil).Clicked() {
					w.app().removeHost(sh.host)
					sh.open = false
				}
				return
			}
			rm := ui.ButtonBase(c).Padding(5, 12).Radius(9).Background(k.hover).Gap(6).Label("Remove Host…")
			if rm.Clicked() {
				sh.removing = true
			}
			rm.Children(func() {
				ui.Icon(c, icon("trash-2")).Size(14, 14).TextColor(k.failed)
				ui.Text(c, "Remove Host…").FontSize(13).TextColor(k.failed)
			})
			ui.Spacer(c)
			if ui.Button(c, "Cancel").Clicked() {
				sh.open = false
			}
			save := ui.ButtonBase(c).Padding(5, 14).Radius(9).Background(k.rowSel).Label("Save").Disabled(sh.saving)
			if save.Clicked() {
				w.saveHost(sh)
			}
			save.Children(func() { ui.Text(c, "Save").FontSize(13).FontWeight(600).TextColor(ui.Hex("#ffffff")) })
		})
	})
	if !sh.open {
		w.hostSheet = nil
	}
}

// sheetRow is a row of a sheet's box, as Rex's HostSheetRow: its label
// in a column of its own, then its control.
func sheetRow(c *ui.Context, k *colors, label string, control func()) {
	ui.Row(c).Height(38).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Text(c, label).FontSize(13).TextColor(k.text).Width(58).Shrink(0)
		control()
	})
}

// saveHost keeps the sheet's host in this machine's list, with its new
// name, address and icon, every other field as the server keeps it; the
// app's connection to it takes them, connecting again at a new address.
func (w *settingsWindow) saveHost(sh *hostSheet) {
	name := strings.TrimSpace(sh.name)
	if name == "" {
		sh.why = "Enter a host name."
		return
	}
	h := sh.host
	if u := strings.TrimSpace(sh.url); len(h.Endpoints) == 0 || u != h.Endpoints[0] {
		endpoint, err := hostAddress(u)
		if err != nil {
			sh.why = err.Error()
			return
		}
		h.Endpoints = []string{endpoint}
	}
	h.Label = name
	h.Icon = hostIcons[slices.IndexFunc(hostIcons, func(i hostIcon) bool { return i.title == sh.icon })].id
	sh.why, sh.saving = "", true
	go func() {
		err := ownServer(func(c *rex.Client) error {
			var out struct {
				Hosts []map[string]any `json:"hosts"`
			}
			if err := c.Call("hosts.list", map[string]any{}, &out); err != nil {
				return err
			}
			i := slices.IndexFunc(out.Hosts, func(r map[string]any) bool { return r["id"] == h.ID })
			if i < 0 {
				return fmt.Errorf("%s is no longer in the list", sh.host.Label)
			}
			put := out.Hosts[i]
			put["label"], put["endpoints"], put["icon"] = h.Label, h.Endpoints, h.Icon
			return c.Call("hosts.put", map[string]any{"host": put}, nil)
		})
		w.update(func() {
			sh.saving = false
			if err != nil {
				sh.why = "The remote host couldn't be updated. " + err.Error()
				return
			}
			sh.open = false
			w.s.hostChanged(sh.host, h)
		})
	}()
}

// hostChanged takes a host's new name, address and icon into the app:
// its list, and its connection, made again when the address changed.
func (s *shared) hostChanged(was, h hostEntry) {
	if i := slices.IndexFunc(s.hosts, func(o hostEntry) bool { return o.ID == h.ID }); i >= 0 {
		s.hosts[i] = h
	}
	c := s.connOf(h.ID)
	if c == nil {
		return
	}
	if !slices.Equal(was.Endpoints, h.Endpoints) {
		s.dropHost(c)
		if a := s.front(); a != nil {
			a.connectHost(h, nil)
		}
		return
	}
	*c.remote = h
}

// hostForwards is Edit Host's Forwards, as Rex's: a row a forward of the
// host's, with its close, then one that adds a forward of the port typed
// to the same port here, through the forward path Forward Port… takes;
// under them why it cannot when no session of the host's is open.
func (w *settingsWindow) hostForwards(c *ui.Context, k *colors, sh *hostSheet) {
	h, session := w.s.connOf(sh.host.ID), ""
	if h != nil && h.client != nil {
		session = w.s.hostSession(h)
	}
	mono := func(s string, col ui.Color) {
		ui.Text(c, s).FontSize(12).Font(termFont.Family).TextColor(col).SingleLine()
	}
	ui.Text(c, "Forwards").FontSize(13).FontWeight(600).TextColor(k.text).Margin(12, 0, 0, 10)
	ui.Column(c).Radius(10).Background(k.box).Padding(0, 10).Children(func() {
		if h != nil {
			for _, f := range h.forwards {
				ui.Row(c.Key("forward " + f.url)).Height(36).Gap(6).AlignItems(ui.Center).Children(func() {
					mono(fmt.Sprintf("%s:%d", sh.host.Label, f.target.Port), k.text)
					mono("→ "+f.url, k.textMuted)
					ui.Spacer(c)
					if iconButton(c, k, "x", "Close Forward "+f.url, 22, 13).Clicked() {
						h.closeForward(f)
					}
				})
				ui.Divider(c)
			}
		}
		ui.Row(c).Height(38).Gap(6).AlignItems(ui.Center).Children(func() {
			mono(sh.host.Label+":", k.textMuted)
			ui.TextInput(c, &sh.port).Width(64).Placeholder("port").Label("Port to forward").Font(termFont.Family).Disabled(session == "")
			here := "port"
			if _, err := strconv.Atoi(strings.TrimSpace(sh.port)); err == nil {
				here = strings.TrimSpace(sh.port)
			}
			mono("→ localhost:"+here, k.textMuted)
			ui.Spacer(c)
			add := ui.Button(c, "Add").Disabled(session == "" || strings.TrimSpace(sh.port) == "" || sh.adding || w.app() == nil)
			if add.Clicked() {
				sh.adding, sh.portWhy = true, ""
				w.app().forwardOn(h, session, strings.TrimSpace(sh.port), func(_ *portForward, err error) {
					w.update(func() {
						sh.adding = false
						if err != nil {
							sh.portWhy = err.Error()
							return
						}
						sh.port = ""
					})
				})
			}
		})
	})
	note := "Links to localhost in this host's terminals open through a forward on their own."
	if session == "" {
		note = "Open a session on " + sh.host.Label + " to add a forward."
	}
	ui.Text(c, note).FontSize(11).TextColor(k.textFaint).Margin(0, 0, 0, 10)
	if sh.portWhy != "" {
		ui.Text(c, sh.portWhy).FontSize(12).TextColor(k.failed).Margin(0, 0, 0, 10).Selectable()
	}
}

// hostSession is the session of a host's a forward's tunnel block goes
// in: one a window shows, or else one the app attached to; "" when the
// app has none open.
func (s *shared) hostSession(h *hostConn) string {
	id := ""
	s.eachWindow(func(a *App) {
		if id == "" && a.hostConn == h {
			id = a.session
		}
	})
	for sid, on := range h.attached {
		if id == "" && on {
			id = sid
		}
	}
	return id
}

// installGuide is where Installation Guide goes: GoRex's own build and
// install steps, as Rex's goes to its installation docs.
const installGuide = "https://github.com/TheLazyLemur/gorex#develop-and-build"

// newServerCard is Rex's Set up a new server: the platforms' glyphs over
// its title, and Installation Guide.
func (w *settingsWindow) newServerCard(c *ui.Context, k *colors) {
	ui.Column(c).Padding(16, 0).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Row(c).Gap(12).Children(func() {
			for _, g := range []string{"tux", "windows"} {
				ui.Icon(c, icon(g)).Size(24, 24).TextColor(k.textMuted)
			}
		})
		ui.Text(c, "Set up a new server").FontSize(13).TextColor(k.text)
		if ui.Button(c, "Installation Guide").Clicked() {
			go openExternal(installGuide)
		}
	})
}
