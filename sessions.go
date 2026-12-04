package main

import (
	"log"
	"slices"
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
// session.previous do.
func (a *App) stepSession(d int) {
	list := a.sessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == a.session })
	if n := len(list); n > 1 && i >= 0 {
		a.showSession(list[((i+d)%n+n)%n].ID)
	}
}

// selectSession shows the session session.select names.
func (a *App) selectSession(args map[string]any) {
	id, _ := args["session_id"].(string)
	if slices.ContainsFunc(a.sessions(), func(s sessionInfo) bool { return s.ID == id }) {
		a.showSession(id)
	} else {
		log.Printf("session.select: no session %q", id)
	}
}

// renameSession names the window's session; an empty name gives it back
// the one the server picked.
func (a *App) renameSession(name string) {
	a.call("session.set_label", map[string]any{"label": name}, nil)
}

// closeSession destroys the window's session, so that Undo Close can
// bring it back, and shows the session after it, else the one before, else
// a new one, as session.close does.
func (a *App) closeSession() {
	id := a.session
	list := a.sessions()
	i := slices.IndexFunc(list, func(s sessionInfo) bool { return s.ID == id })
	if i < 0 {
		return
	}
	next := ""
	switch {
	case i+1 < len(list):
		next = list[i+1].ID
	case i > 0:
		next = list[i-1].ID
	}
	if a.call("session.destroy", map[string]any{"undoable": true}, nil) != nil {
		return
	}
	delete(a.attached, id)
	a.forget()
	if next == "" {
		next = a.createSession()
	}
	a.showSession(next)
}

// undoClose reopens what the app closed last, a pane, a tab or a session,
// and shows it in the window, as session.undo_close does.
func (a *App) undoClose() {
	var out struct {
		SessionID string `json:"session_id"`
	}
	if err := a.client.Call("client.undo_close", map[string]any{}, &out); err != nil {
		log.Printf("client.undo_close: %v", err)
		return
	}
	if out.SessionID != a.session {
		a.showSession(out.SessionID)
		return
	}
	a.sync()
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// newAppWindow opens another window of the app's on the window's session,
// as client.window.new does.
func (a *App) newAppWindow() { a.shared.newWindow(a.session) }
