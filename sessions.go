package main

import (
	"log"
	"maps"
	"slices"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// newSession makes a session and shows it in the window, with a tab in
// home, as session.new does.
func (a *App) newSession() {
	if id := a.createSession(); id != "" {
		a.showSession(id)
	}
}

// stepSession shows the session after the window's, or before it, in the
// server's order, coming round at the ends, as session.next and
// session.previous do; a session another window shows brings that window
// to the front.
func (a *App) stepSession(d int) {
	list := a.sessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == a.session })
	if n := len(list); n > 1 && i >= 0 {
		a.goToSession(list[((i+d)%n+n)%n].ID)
	}
}

// selectSession shows the session session.select names, and the tab of
// its window_id when it names one.
func (a *App) selectSession(args map[string]any) {
	id, _ := args["session_id"].(string)
	wid, _ := args["window_id"].(string)
	if a.sessionHost(id) == nil && !slices.ContainsFunc(a.sessions(), func(s sessionInfo) bool { return s.ID == id }) {
		log.Printf("session.select: no session %q", id)
		return
	}
	a.goToSession(id)
	if wid == "" {
		return
	}
	show := func(w *App) {
		if w.call("session.focus_window", map[string]any{"window_id": wid}, nil) == nil {
			w.sync()
		}
	}
	if w := a.shownIn(id); w != nil {
		w.update(func() { show(w) })
		return
	}
	show(a)
}

// renameSession names the window's session; an empty name gives it back
// the one the server picked.
func (a *App) renameSession(name string) {
	a.call("session.set_label", map[string]any{"label": name}, nil)
}

// closeSession destroys the window's session, so that Undo Close can
// bring it back, and shows the session after it, else the one before,
// that no other window shows, else a new one, as session.close does. It
// asks first as closeTab does.
func (a *App) closeSession() {
	var panes []*Pane
	for _, t := range a.tabs {
		panes = append(panes, t.panes()...)
	}
	a.confirmClose("this session", panes, a.endSession)
}

// lastTabClosed follows a session's last tab closing, by a person or as
// its program ended: as Closing Last Tab says, the session closes, the
// window showing the session nearest it or, with none, closing, or the
// window keeps showing the session, without tabs. The quick terminal's
// window hides.
func (a *App) lastTabClosed() {
	if len(a.tabs) > 0 || a.quick || prefs.LastTab == "keep_session" {
		if a.quick && len(a.tabs) == 0 && a.closeWindow != nil {
			a.closeWindow()
		}
		return
	}
	others := slices.ContainsFunc(a.sessions(), func(s sessionInfo) bool { return s.ID != a.session && a.shownIn(s.ID) == nil })
	if !others {
		a.call("session.destroy", map[string]any{}, nil)
		if a.closeWindow != nil {
			a.closeWindow()
		}
		return
	}
	a.endSession()
}

// emptySession is what a session kept without tabs shows: a New Tab
// button, as Rex's build 2304 has it.
func (a *App) emptySession(c *ui.Context, k *colors) {
	ui.Column(c).Grow(1).Center().Gap(10).Children(func() {
		ui.Text(c, "This session has no tabs.").FontSize(13).TextColor(k.textMuted)
		if ui.Button(c, "New Tab").Label("New Tab in This Session").Clicked() {
			a.newTab(a.currentDir())
		}
	})
}

func (a *App) endSession() {
	id := a.session
	list := a.sessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == id })
	if i < 0 {
		return
	}
	var near []string
	for _, s := range list[i+1:] {
		near = append(near, s.ID)
	}
	for _, s := range slices.Backward(list[:i]) {
		near = append(near, s.ID)
	}
	if a.call("session.destroy", a.closing(slices.Collect(maps.Values(a.panes)), map[string]any{}), nil) != nil {
		return
	}
	delete(a.attached, id)
	a.forget()
	a.showSession(a.freeSession(near))
}

// undoLimit is how long a close can be undone, as Undo Close's Time
// limit says: none when Off.
func undoLimit() time.Duration {
	return time.Duration(num(prefs.UndoLimit, defaultUndoLimit)) * time.Second
}

// defaultUndoLimit is the Time limit's default, in seconds: the minute
// the server keeps a close, "about a minute" as the guide says.
const defaultUndoLimit = 60

// closing adds to a close's request how long it can be undone for, as
// Undo Close's Time limit says, noting when it was: undoable_for_secs,
// and undoable for a server below revision 33, which reads only that and
// ignores what it does not know. With the limit Off, a close of another
// creator's block among panes can still be undone for a second: the server
// answers a close for good only once a plugin let go of its block, up to 3
// seconds later, and holds up the connection's keys and clicks until then.
func (a *App) closing(panes []*Pane, in map[string]any) map[string]any {
	secs := int(undoLimit() / time.Second)
	if secs > 0 {
		a.closedAt = append(a.closedAt, time.Now())
	} else if slices.ContainsFunc(panes, func(p *Pane) bool { return p.Creator != rex.TerminalCreator }) {
		secs = 1
	}
	in["undoable_for_secs"], in["undoable"] = secs, secs > 0
	return in
}

// undoClose reopens what the app closed last, a pane, a tab or a session,
// and shows it in the window, as session.undo_close does.
func (a *App) undoClose() {
	var out struct {
		SessionID string `json:"session_id"`
	}
	if n := len(a.closedAt); n > 0 && time.Since(a.closedAt[n-1]) > undoLimit() {
		return // past Undo Close's Time limit
	}
	if err := a.client.Call("client.undo_close", map[string]any{}, &out); err != nil {
		log.Printf("client.undo_close: %v", err)
		return
	}
	if n := len(a.closedAt); n > 0 {
		a.closedAt = a.closedAt[:n-1]
	}
	if out.SessionID != a.session {
		a.goToSession(out.SessionID)
		return
	}
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// newAppWindow opens another window of the app's, as client.window.new
// does, on a new session: a session shows in one window at a time.
// shortcut: Rex's app cannot be driven here to see which session its New
// Window shows; its binary names creating a session in a new window.
func (a *App) newAppWindow() { a.shared.newWindow(a.createSession()) }
