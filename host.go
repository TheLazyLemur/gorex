package main

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// hostChip draws the chip naming the machine the window's sessions run on,
// which opens a popover about the machine and its session server.
func (a *App) hostChip(c *ui.Context, k *colors) {
	name, model, glyph := a.host.Name, a.host.Model, machineGlyph(a.host)
	if name == "" {
		h, _ := os.Hostname()
		name = strings.TrimSuffix(h, ".local")
	}
	if a.remote != nil {
		name, model, glyph = a.remote.Label, strings.Join(a.remote.Endpoints, ", "), "server"
	}
	chip := ui.Row(c).Gap(9).Padding(3, 8, 3, 6).Radius(9).AlignItems(ui.Center).Cursor(ui.CursorPointer).
		Role(ui.RoleButton).Label("Host " + name).MaxWidth(190).Shrink(0)
	if chip.Hovered() || a.hostOpen {
		chip.Background(k.hover)
	}
	if chip.Clicked() {
		a.hostOpen = !a.hostOpen
	}
	chip.Children(func() {
		ui.Icon(c, icon(glyph)).Size(19, 19).TextColor(k.textMuted)
		ui.Column(c).MinWidth(0).Children(func() {
			ui.Text(c, name).FontSize(13.5).FontWeight(700).TextColor(k.text.Alpha(0.85)).SingleLine().Ellipsis("…")
			ui.Text(c, model).FontSize(11.5).TextColor(k.textFaint).SingleLine().Ellipsis("…")
		})
	})
	ui.PopoverBase(c, chip, &a.hostOpen, func(panel ui.Element) {
		panel.Margin(8, 0, 0, 0).Width(300).Padding(14).Radius(14).Background(k.panel).Border(1, k.panelBorder).
			Shadow(0, 12, 32, 0, k.shadowFocused).Gap(12).Children(func() { a.hostPanel(c, k, name, glyph) })
	})
}

// machineGlyph is the symbol of the machine the app runs on, by its
// model.
func machineGlyph(h rex.HostInfo) string {
	switch {
	case strings.Contains(h.Model, "MacBook"), h.Portable:
		return "laptop"
	case strings.Contains(h.Model, "iMac"), runtime.GOOS == "windows":
		return "monitor"
	case h.Model == "Linux":
		return "server"
	}
	return "mac-studio"
}

// hostPanel fills the host chip's popover: the machine, its details, and
// the session server's.
func (a *App) hostPanel(c *ui.Context, k *colors, name, glyph string) {
	ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(38, 38).Radius(10).Background(k.hover).Center().Children(func() {
			ui.Icon(c, icon(glyph)).Size(24, 24).TextColor(k.text)
		})
		ui.Column(c).Grow(1).MinWidth(0).Children(func() {
			ui.Text(c, name).FontSize(14).FontWeight(700).TextColor(k.text).SingleLine().Ellipsis("…")
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Size(7, 7).Radius(4).Background(k.busy)
				ui.Text(c, a.hostName()+" · connected").FontSize(12).TextColor(k.textFaint)
			})
		})
	})
	row := func(label, value string) {
		if value == "" {
			return
		}
		ui.Row(c).Gap(12).Children(func() {
			ui.Text(c, label).FontSize(12.5).TextColor(k.textFaint).Width(78)
			ui.Text(c, value).FontSize(12.5).TextColor(k.text).Grow(1).MinWidth(0).SingleLine().Ellipsis("…")
		})
	}
	// This machine's details say nothing of a remote host.
	h := a.host
	if a.remote != nil {
		h = rex.HostInfo{}
	}
	ui.Divider(c)
	ui.Column(c).Gap(7).Children(func() {
		row("Model", h.Model)
		row("Chip", h.Chip)
		if h.Memory > 0 {
			row("Memory", fmt.Sprintf("%d GB", h.Memory>>30))
		}
		row("System", h.OS)
		row("User", h.User)
	})
	ui.Divider(c)
	open, running := 0, 0
	for _, t := range a.tabs {
		for _, p := range t.panes() {
			open++
			if !p.info.Idle && p.info.Program != "" {
				running++
			}
		}
	}
	ui.Column(c).Gap(7).Children(func() {
		row("Server", fmt.Sprintf("pid %d · up %s", a.server.PID, roundDur(time.Since(a.server.StartedAt))))
		row("Sessions", fmt.Sprintf("%d open, %d running a program", open, running))
	})
	ui.Text(c, "Sessions live in the server: quit GoRex and they keep running, and come back as they were when it opens again.").
		FontSize(11.5).TextColor(k.textFaint).LineHeight(1.35)
}

// roundDur is an uptime in its largest sensible unit, truncated.
func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

// thisMachine is what the system calls the machine the app runs on.
func thisMachine() string {
	switch runtime.GOOS {
	case "darwin":
		return "This Mac"
	case "windows":
		return "This PC"
	}
	return "This computer"
}

// hostKey is the key a host's fold is kept under, with the sessions'.
func hostKey(h *hostConn) string {
	if id := h.hostID(); id != "" {
		return id
	}
	return localHost
}

// disconnectedHosts are the hosts of the list the app is not connected
// to, nor connecting to.
func (a *App) disconnectedHosts() []hostEntry {
	return slices.DeleteFunc(slices.Clone(a.hosts), func(h hostEntry) bool { return a.connOf(h.ID) != nil })
}

// hostHeader draws a host's heading above its sessions, as Rex's (seen):
// its symbol, this machine's by its model and a remote's a globe, and
// its name, 20 tall with a gap above it after the first; how its
// connection goes when it is not made; and under the pointer, its fold
// and New Session (Rex's HostHeaderView has both; where they sit is
// inferred). A click folds it; its menu makes a session on it, or lets
// it go.
func (a *App) hostHeader(c *ui.Context, k *colors, h *hostConn, folded, first bool) {
	r := ui.Row(c.Key("host "+hostKey(h))).Height(20).Padding(0, 8, 0, 10).Gap(12).AlignItems(ui.Center).Cursor(ui.CursorPointer).
		Role(ui.RoleButton).Label("Host " + h.hostName())
	if !first {
		r.Margin(21.5, 0, 0, 0)
	}
	hovered := r.Hovered()
	if r.Clicked() {
		a.setCollapsed(hostKey(h), !folded)
	}
	r.ContextMenu(func(m *ui.Menu) {
		if m.Item("New Session on Host").Disabled(h.client == nil).Chosen() {
			a.laterService(func() { a.newSessionHere(h) })
		}
		if h.remote != nil && m.Item("Disconnect Host").Chosen() {
			a.laterService(func() { a.disconnectHost(h) })
		}
	})
	r.Children(func() {
		ui.Icon(c, icon(a.hostGlyph(h))).Size(16, 16).TextColor(k.textMuted)
		ui.Text(c, h.hostName()).FontSize(sideName()).TextColor(k.textMuted).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
		switch {
		case h.failed != "":
			ui.Icon(c, icon("circle-x")).Size(13, 13).TextColor(k.attention).Tooltip(h.hostName() + " couldn't connect: " + h.failed)
			if iconButton(c, k, "rotate-ccw", "Retry", 20, 13).Tooltip("Retry").Clicked() {
				a.later(c, func() { a.connectHost(*h.remote, nil) })
			}
		case h.client == nil:
			ui.Text(c, "Connecting…").FontSize(11.5).TextColor(k.textFaint)
		case hovered:
			if iconButton(c, k, "plus", "New Session", 20, 13).Tooltip("New Session on " + h.hostName()).Clicked() {
				a.later(c, func() { a.newSessionHere(h) })
			}
		}
		if hovered || folded {
			ui.Icon(c, icon(map[bool]string{true: "chevron-right", false: "chevron-down"}[folded])).Size(12, 12).TextColor(k.textFaint)
		}
	})
}

// hostGlyph is a host's symbol: this machine's by its model, a remote's
// a globe; nil is this machine.
func (a *App) hostGlyph(h *hostConn) string {
	if h != nil && h.remote != nil {
		return "globe"
	}
	return machineGlyph(a.host)
}

// newSessionRow is the row a connected host without sessions shows, which
// makes one on it.
func (a *App) newSessionRow(c *ui.Context, k *colors, h *hostConn) {
	r := ui.Row(c.Key("new session "+hostKey(h))).Height(rowH).Margin(1, 0).Padding(0, 8, 0, 10).Gap(7).Radius(rowH / 2).AlignItems(ui.Center).
		Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("New Session on " + h.hostName())
	if r.Hovered() {
		r.Background(k.hover)
	}
	if r.Clicked() {
		a.later(c, func() { a.newSessionHere(h) })
	}
	r.Children(func() {
		ui.Box(c).Size(20, 20).Center().Children(func() { ui.Icon(c, icon("plus")).Size(13, 13).TextColor(k.textFaint) })
		ui.Text(c, "New Session").FontSize(sideName()).TextColor(k.textMuted)
	})
}

// disconnectedList draws the hosts the app is not connected to, under a
// heading that folds them, each with Connect.
func (a *App) disconnectedList(c *ui.Context, k *colors, off []hostEntry) {
	heading := fmt.Sprintf("%d Disconnected Hosts", len(off))
	if len(off) == 1 {
		heading = "1 Disconnected Host"
	}
	folded := a.collapsed[disconnectedKey]
	r := ui.Row(c.Key(disconnectedKey)).Height(32).Margin(21.5, 0, 0, 0).Padding(3, 8, 0, 10).Gap(4).AlignItems(ui.Center).Cursor(ui.CursorPointer)
	if r.Clicked() {
		a.setCollapsed(disconnectedKey, !folded)
	}
	r.Children(func() {
		ui.Text(c, heading).FontSize(sideName() - 2).FontWeight(600).TextColor(k.textFaint).Grow(1)
		ui.Icon(c, icon(map[bool]string{true: "chevron-right", false: "chevron-down"}[folded])).Size(12, 12).TextColor(k.textFaint)
	})
	if folded {
		return
	}
	for _, h := range off {
		ui.Row(c.Key("disconnected "+h.ID)).Height(rowH).Margin(1, 0).Padding(0, 4, 0, 10).Gap(12).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon("globe")).Size(16, 16).TextColor(k.textFaint)
			ui.Text(c, h.Label).FontSize(sideName()).TextColor(k.textFaint).SingleLine().Ellipsis("…").Grow(1).MinWidth(0)
			b := ui.Box(c).Padding(2, 8).Radius(6).Background(k.hover).Cursor(ui.CursorPointer).Role(ui.RoleButton).Label("Connect " + h.Label)
			if b.Clicked() {
				a.later(c, func() { a.connectHost(h, nil) })
			}
			b.Children(func() { ui.Text(c, "Connect").FontSize(11.5).TextColor(k.text) })
		})
	}
}

// disconnectedKey is the key the Disconnected Hosts fold is kept under.
const disconnectedKey = "disconnected-hosts"
