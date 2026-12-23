package main

import (
	"fmt"
	"log"
	"slices"
	"strings"

	"gorex/internal/keys"
	"gorex/internal/rex"
)

// The tab and pane actions that rearrange a window's tabs and panes,
// move them between windows and sessions, and act on the focused pane.

// moveTabBy moves the selected tab d places along, stopping at the ends,
// as client.tab.move.backward and client.tab.move.forward do.
func (a *App) moveTabBy(d int) {
	if t := a.tab(); t != nil && a.active+d >= 0 && a.active+d < len(a.tabs) {
		a.moveTab(t, a.active+d)
	}
}

// moveTabTo moves the selected tab as client.tab.move's direction says.
func (a *App) moveTabTo(args map[string]any) {
	switch d := args["direction"]; d {
	case "backward":
		a.moveTabBy(-1)
	case "forward":
		a.moveTabBy(1)
	default:
		log.Printf("client.tab.move: no direction %q", d)
	}
}

// closeOtherTabs closes every tab but t, so that each can be undone,
// asking first as closeTab does.
func (a *App) closeOtherTabs(t *Tab) {
	others := slices.DeleteFunc(slices.Clone(a.tabs), func(o *Tab) bool { return o == t })
	var panes []*Pane
	for _, o := range others {
		panes = append(panes, o.panes()...)
	}
	if len(others) == 0 {
		return
	}
	a.confirmClose("the other tabs", panes, func() {
		for _, o := range others {
			a.endTab(o)
		}
	})
}

// transferTab moves the selected tab, its programs running on, to the
// end of another session, as its active tab, reporting whether it went.
func (a *App) transferTab(to string) bool {
	t := a.tab()
	if t == nil {
		return false
	}
	return a.call("session.transfer_window", map[string]any{"window_id": t.WID, "to_session_id": to, "focus": true}, nil) == nil
}

// moveTabToNewWindow moves the selected tab into a window of the app's
// of its own, on a new session, as a session shows in one window at a
// time. A window's only tab stays.
func (a *App) moveTabToNewWindow() {
	if len(a.tabs) < 2 {
		return
	}
	to := a.createSession()
	if to == "" || !a.transferTab(to) {
		return
	}
	a.sync()
	a.shared.newWindow(to)
}

// moveTabToSession moves the selected tab to the session after the
// window's, or before it, in the server's order, coming round at the
// ends. A window whose last tab left shows that session, or closes when
// another window shows it.
func (a *App) moveTabToSession(d int) {
	list := a.sessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == a.session })
	n := len(list)
	if n < 2 || i < 0 {
		return
	}
	to := list[((i+d)%n+n)%n].ID
	last := len(a.tabs) == 1
	if !a.transferTab(to) {
		return
	}
	if last && a.shownIn(to) == nil {
		a.showSession(to)
		return
	}
	a.sync()
}

// splitAuto splits the focused pane along its longer side, as Split Pane
// Best Fit does.
func (a *App) splitAuto() { a.splitPane(map[string]any{"direction": "auto"}) }

// neighbour is the pane beside the shown tab's focused one toward (dx,
// dy), where the window last drew them: of those it overlaps across that
// direction, the nearest, then the best lined up; nil when there is none
// or a pane is zoomed.
func (a *App) neighbour(dx, dy int) *Pane {
	t := a.tab()
	if t == nil || t.Focus == nil || t.Zoom != nil {
		return nil
	}
	f := t.Focus.bounds
	var best *Pane
	bestScore := float32(1e9)
	for _, p := range t.panes() {
		if p == t.Focus || (p.Float != nil && p.Float.Minimized) {
			continue
		}
		r := p.bounds
		var gap, overlap, offset float32
		switch {
		case dx > 0:
			gap = r.X - (f.X + f.W)
		case dx < 0:
			gap = f.X - (r.X + r.W)
		case dy > 0:
			gap = r.Y - (f.Y + f.H)
		default:
			gap = f.Y - (r.Y + r.H)
		}
		if dx != 0 {
			overlap = min(f.Y+f.H, r.Y+r.H) - max(f.Y, r.Y)
			offset = (r.Y + r.H/2) - (f.Y + f.H/2)
		} else {
			overlap = min(f.X+f.W, r.X+r.W) - max(f.X, r.X)
			offset = (r.X + r.W/2) - (f.X + f.W/2)
		}
		// Panes drawn a few points into each other still count as beside.
		if gap < -4 || overlap <= 0 {
			continue
		}
		// Nearness counts for more than lining up.
		if score := 4*gap + abs(offset); score < bestScore {
			best, bestScore = p, score
		}
	}
	return best
}

// steps are the directions panes go, as steps across the window.
var steps = map[string][2]int{"left": {-1, 0}, "right": {1, 0}, "up": {0, -1}, "down": {0, 1}}

// movePane swaps the focused pane with the one next to it toward
// direction, the focus going with it, as pane.move does.
// shortcut: Rex's Move Pane is taken as a swap with the neighbour, which
// its palette's keywords (move, swap, rearrange) suggest; its app cannot
// be driven here to see whether it splits the neighbour instead.
func (a *App) movePane(args map[string]any) {
	d, ok := steps[fmt.Sprint(args["direction"])]
	if !ok {
		log.Printf("pane.move: no direction %q", args["direction"])
		return
	}
	t := a.tab()
	other := a.neighbour(d[0], d[1])
	if other == nil {
		return
	}
	a.call("session.swap_blocks", map[string]any{"block_id": t.Focus.Block, "other_block_id": other.Block}, nil)
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// closeOtherPanes closes every pane of the selected tab but the focused
// one, so that each can be undone, asking first as closePane does.
func (a *App) closeOtherPanes() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	others := slices.DeleteFunc(t.panes(), func(p *Pane) bool { return p == t.Focus })
	if len(others) == 0 {
		return
	}
	a.confirmClose("the other panes", others, func() {
		for _, p := range others {
			a.endPane(p)
		}
	})
}

// movePaneToNewTab moves the focused pane, its program running on, into a
// tab of its own after the selected one. A tab's only pane stays.
func (a *App) movePaneToNewTab() {
	if t := a.tab(); t != nil && t.Focus != nil {
		a.paneToNewTab(t.Focus, a.active+1)
	}
}

// paneToNewTab moves a pane into a tab of its own at the place of the
// at'th tab. A tab's only pane stays.
//
// shortcut: the server opens a window only on new blocks, so a shell opens
// the tab and closes once the pane is beside it; upgrade if Rex's API gains
// a window made of a block it has.
func (a *App) paneToNewTab(p *Pane, at int) {
	if p.Tab == nil || len(p.Tab.panes()) < 2 {
		return
	}
	var w struct {
		WindowID string   `json:"window_id"`
		BlockIDs []string `json:"block_ids"`
	}
	if a.call("session.new_window", map[string]any{"layout": shell(a.currentDir(), 0, 0)}, &w) != nil {
		return
	}
	if len(w.BlockIDs) != 1 {
		panic(fmt.Sprintf("session.new_window of one block started %d", len(w.BlockIDs)))
	}
	if at < len(a.tabs) {
		a.call("session.move_window", map[string]any{"window_id": w.WindowID, "before_window_id": a.tabs[at].WID}, nil)
	}
	a.call("session.move_block", map[string]any{"block_id": p.Block, "anchor_block_id": w.BlockIDs[0]}, nil)
	a.call("block.close", map[string]any{"block_id": w.BlockIDs[0]}, nil)
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// movePaneToTab moves the focused pane beside the focused pane of
// another tab, which it shows.
func (a *App) movePaneToTab(to *Tab) {
	t := a.tab()
	if t == nil || t.Focus == nil || to == t || to.Focus == nil {
		return
	}
	a.call("session.move_block", map[string]any{"block_id": t.Focus.Block, "anchor_block_id": to.Focus.Block}, nil)
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// renamePane labels the focused pane; an empty name gives it back the
// label made from its ID, which the pane does not show.
func (a *App) renamePane(name string) {
	if t := a.tab(); t != nil && t.Focus != nil {
		a.call("session.set_block_label", map[string]any{"block_id": t.Focus.Block, "label": name}, nil)
		a.sync()
	}
}

// copyPaneID puts the focused pane's block ID on the clipboard.
func (a *App) copyPaneID() {
	if t := a.tab(); t != nil && t.Focus != nil {
		a.services.WriteClipboard(t.Focus.Block)
	}
}

// pastePane pastes the clipboard into the focused pane's terminal,
// bracketed when its program asks, its files or image as their paths.
func (a *App) pastePane() {
	if t := a.tab(); t != nil && t.Focus != nil && t.Focus.term != nil && !a.pasteFiles(t.Focus) {
		if text := a.services.ReadClipboard(); text != "" {
			t.Focus.term.Paste(text)
		}
	}
}

// paneCommand has the focused pane's terminal perform an edit command,
// "copy" or "selectAll", once it has the keyboard focus again: the palette
// that ran the action may hold it until the next frame.
func (a *App) paneCommand(name string) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	a.focusReq = t.Focus
	a.laterService(func() { a.laterService(func() { a.services.Command(name) }) })
}

// sendKey presses a key, as a key binding writes it, in the focused
// pane's terminal, its bindings aside, as pane.send_key does.
// shortcut: a selection the pane shows stays, as mygo's terminal clears it
// only for keys it reads itself; upgrade when it can be told to.
func (a *App) sendKey(args map[string]any) {
	t := a.tab()
	k, err := keys.ParseEvent(fmt.Sprint(args["key"]))
	if err != nil || t == nil || t.Focus == nil {
		log.Printf("pane.send_key: %v", err)
		return
	}
	for _, action := range []string{"press", "release"} {
		k.Action = action
		if action == "release" {
			k.Text, k.ConsumedMods = "", ""
		}
		a.call("block.event", map[string]any{"block_id": t.Focus.Block, "event": map[string]any{"type": "key", "payload": k}}, nil)
	}
}

// userLabel is a block's label when someone gave it one: not the one a
// block starts with, its flavor's name after its creator's, nor the one
// an empty label gives it.
func userLabel(b rex.ViewBlock) string {
	if b.Label == rex.DefaultBlockLabel(string(b.BlockID)) || b.Label == strings.TrimPrefix(b.Flavor, b.CreatorName+".") {
		return ""
	}
	return b.Label
}
