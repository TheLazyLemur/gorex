package main

import (
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// question is what the window asks before closing work the user may
// still want, or before opening a link that could start another app or
// run code: its title, message and buttons, the last the default, and
// what a button does, given its index.
type question struct {
	title, message string
	buttons        []string
	answer         func(i int)
	open           bool
	// closes marks confirmClose's question, which the close shortcut
	// pressed again answers with its last button: again is set by it. The
	// question is about session's, and came on screen at seen.
	closes, again bool
	session       string
	seen          time.Time
}

// readTime is how long a close's question is on screen before anything
// confirms it, so that a second ⌘W meant for the next pane, or what is typed
// for it, closes nothing the user was not asked about. Rex has no such wait.
const readTime = 400 * time.Millisecond

func (q *question) read() bool { return !q.seen.IsZero() && time.Since(q.seen) >= readTime }

// ask asks a question over the window, unless one shows already.
func (a *App) ask(title, message string, buttons []string, answer func(i int)) {
	if a.asking == nil {
		a.asking = &question{title: title, message: message, buttons: buttons, answer: answer, open: true}
	}
}

// confirmClose closes what panes are the panes of, after asking first, in
// Rex's words, as Confirm before closing says: Automatic asks when any of
// them is working, blocked, has a response not seen, is marked unread or
// has output not seen, Always each time, Never not at all; what names it in
// the question, as "this tab". While a question shows, another close does
// nothing, but for the close shortcut (closeAgain).
func (a *App) confirmClose(what string, panes []*Pane, close func()) {
	if a.asking != nil {
		return
	}
	var reasons []string
	for _, p := range panes {
		reasons = append(reasons, a.closeReasons(p)...)
	}
	if prefs.CloseConfirm == "never" || len(reasons) == 0 && prefs.CloseConfirm != "always" {
		close()
		return
	}
	a.ask("Did you mean to close "+what+"?", strings.Join(reasons, "\n"), []string{"Cancel", "Close"}, func(i int) {
		if i == 1 {
			close()
		}
	})
	a.asking.closes, a.asking.session = true, a.session
}

// closeAgain has the close shortcut, pressed while confirmClose's question
// shows, confirm it, as in Rex. The key's auto-repeat does not, as in Rex,
// nor does a press before the question could be read.
func (a *App) closeAgain(repeats bool) {
	if q := a.asking; q != nil && q.closes && q.read() && !repeats {
		q.again = true
	}
}

// closeReasons are the lines of the question a pane gives, Rex's words
// for its program's state, its unread mark and its output not seen.
// Programs that report no state ask nothing, as Rex's question names only
// those that do.
func (a *App) closeReasons(p *Pane) []string {
	var out []string
	name, _ := p.label()
	if r, ok := a.world.blockStatus(p.Block); ok {
		if r.App != "" && p.name == "" {
			name = r.App
		}
		switch r.State {
		case "working":
			out = append(out, name+" is still working")
		case "blocked":
			out = append(out, name+" is waiting on a response")
		case "done", "error":
			out = append(out, name+" has a response you haven’t seen")
		}
	}
	if unread(p.Block) {
		out = append(out, "You marked this as unread to come back to")
	}
	if p.attention {
		out = append(out, "This tab has new output you haven’t seen")
	}
	return out
}

// closeAlert shows the question the window asks, over it: confirmClose's
// Close closes, as does the close shortcut where the menus do not take it,
// Cancel or Escape keeps everything, as does the window showing another
// session: what the question calls this pane, tab or session is not there.
// shortcut: Rex's close question is a card listing the programs, each row
// going to its pane; this is mygo's alert with the lines as its message,
// until the card is worth drawing.
func (a *App) closeAlert(c *ui.Context) {
	q := a.asking
	if q == nil {
		return
	}
	if q.closes && q.session != a.session {
		a.asking = nil
		a.refocus()
		return
	}
	i := ui.AlertDialog(c, &q.open, q.title, q.message, q.buttons...)
	if q.closes {
		if i == len(q.buttons)-1 && !q.read() {
			i, q.open = -1, true
		}
		// The dialog holds back the window's own shortcuts.
		ui.Overlay(c, func() {
			keys := ui.Box(c).Size(0, 0)
			for _, k := range a.keysOf("client.close", nil) {
				if mods, key, ok := uiKeyOf(k); ok && keys.OverlayShortcut(mods, key) {
					a.closeAgain(a.services.KeyRepeats() || mygo.MenuKeyRepeats())
				}
			}
		})
	}
	if i < 0 && q.again {
		i, q.open = len(q.buttons)-1, false
	}
	if q.seen.IsZero() {
		q.seen = time.Now()
	}
	if i >= 0 {
		a.later(c, func() { q.answer(i) })
	}
	if !q.open {
		// The alert's buttons took the keyboard: the pane gets it back.
		a.asking = nil
		a.refocus()
	}
}

// pasteQuestion is what the window asks before a paste that could run
// commands: the paste it holds back.
type pasteQuestion struct {
	paste func()
	open  bool
}

// confirmPaste holds back a paste that could run commands before the user
// sees it, a terminal's Options.UnsafePaste, until the user answers the
// question pasteAlert asks, as Rex asks. Pastes while it asks are dropped.
func (a *App) confirmPaste(_ string, paste func()) {
	if a.pasting == nil {
		a.pasting = &pasteQuestion{paste: paste, open: true}
		a.services.Invalidate()
	}
}

// pasteAlert shows the question confirmPaste asks, in Rex's words: Paste
// pastes, Cancel or Escape drops the paste.
func (a *App) pasteAlert(c *ui.Context) {
	q := a.pasting
	if q == nil {
		return
	}
	if ui.AlertDialog(c, &q.open, "Paste Unsafe Text?", "This paste could run commands before you can review them. Paste it anyway?", "Cancel", "Paste") == 1 {
		a.later(c, q.paste)
	}
	if !q.open {
		a.pasting = nil
	}
}
