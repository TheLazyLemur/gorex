package main

import (
	"strings"

	"github.com/egoist/mygo/ui"
)

// closeQuestion is what the window asks before closing work the user may
// still want: its title, the reasons, a line for each, and the close it
// holds back.
type closeQuestion struct {
	title   string
	reasons []string
	close   func()
	open    bool
}

// confirmClose closes what panes are the panes of, after asking first,
// in Rex's words, when any of them is working, blocked, has a response
// not seen, is marked unread or has output not seen; what names it in
// the question, as "this tab". While a question shows, another close does
// nothing, as a close shortcut pressed during Rex's question closes
// nothing.
func (a *App) confirmClose(what string, panes []*Pane, close func()) {
	if a.asking != nil {
		return
	}
	var reasons []string
	for _, p := range panes {
		reasons = append(reasons, a.closeReasons(p)...)
	}
	if len(reasons) == 0 {
		close()
		return
	}
	a.asking = &closeQuestion{title: "Did you mean to close " + what + "?", reasons: reasons, close: close, open: true}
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

// closeAlert shows the question confirmClose asks, over the window:
// Close closes, Cancel or Escape keeps everything.
// shortcut: Rex's is a card listing the programs, each row going to its
// pane; this is mygo's alert with the lines as its message, until the
// card is worth drawing.
func (a *App) closeAlert(c *ui.Context) {
	q := a.asking
	if q == nil {
		return
	}
	if ui.AlertDialog(c, &q.open, q.title, strings.Join(q.reasons, "\n"), "Cancel", "Close") == 1 {
		a.later(c, q.close)
	}
	if !q.open {
		a.asking = nil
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
