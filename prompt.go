package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// A question an action's rex.ui asks comes as client_prompt_requested:
// the front window shows it in the palette, a line of text to type or
// items to choose, and answers with client.reply; closing the palette
// cancels it, and client_prompt_ended or its timeout closes it unanswered.

// shownPrompt is the question a window's palette shows: from the action
// titled action, with chosen the items picked so far when several may
// be.
type shownPrompt struct {
	callID, action string
	p              rexlua.Prompt
	chosen         map[string]bool
	// message is said under the title, secret hides what is typed, and
	// answer takes the answer: client.reply's to the server that asked,
	// or one of ssh's (remote_ssh.go).
	message string
	secret  bool
	answer  func(result map[string]any)
}

// promptEvent is client_prompt_requested's payload, and
// client_prompt_ended's call_id.
type promptEvent struct {
	CallID    string        `json:"call_id"`
	Action    string        `json:"action"`
	Prompt    rexlua.Prompt `json:"prompt"`
	TimeoutMS int64         `json:"timeout_ms"`
}

// prompted shows a question in the front window, or closes one that
// ended; a question of a kind GoRex does not know, or with no window to
// show it, is answered not_supported.
func (s *shared) prompted(h *hostConn, e rex.Event) {
	var ev promptEvent
	json.Unmarshal(e.Payload, &ev)
	if e.Type == "client_prompt_ended" {
		s.eachWindow(func(w *App) { w.update(func() { w.closePrompt(ev.CallID) }) })
		return
	}
	w := s.front()
	if w == nil || ev.Prompt.Kind != "input" && ev.Prompt.Kind != "pick" {
		go reply(h, ev.CallID, "error", map[string]any{"code": "not_supported", "message": fmt.Sprintf("GoRex cannot show a %q prompt here", ev.Prompt.Kind)})
		return
	}
	w.update(func() { w.showPrompt(h, ev) })
	time.AfterFunc(time.Duration(ev.TimeoutMS)*time.Millisecond, func() { w.update(func() { w.closePrompt(ev.CallID) }) })
}

// reply answers a host's server's call with a result or an error.
func reply(h *hostConn, callID, kind string, v any) {
	if err := h.client.Call("client.reply", map[string]any{"call_id": callID, kind: v}, nil); err != nil {
		log.Printf("client.reply: %v", err)
	}
}

// showPrompt opens the palette on a question of a host's server, which
// takes the answer.
func (a *App) showPrompt(h *hostConn, ev promptEvent) {
	sp := &shownPrompt{callID: ev.CallID, action: ev.Action, p: ev.Prompt, chosen: map[string]bool{}}
	sp.answer = func(result map[string]any) { go reply(h, ev.CallID, "result", result) }
	if sa := a.serverAction(ev.Action); sa != nil && sa.Title != "" {
		sp.action = sa.Title
	}
	for _, it := range ev.Prompt.Items {
		sp.chosen[it.ID] = it.Selected && ev.Prompt.Multiple
	}
	a.openPrompt(sp)
}

// openPrompt opens the palette on a question.
func (a *App) openPrompt(sp *shownPrompt) {
	a.prompt = sp
	a.paletteOpen, a.paletteFor, a.paletteQuery, a.paletteSel = true, palettePrompt, sp.p.Value, 0
	a.focusReq = nil
}

// closePrompt closes the question of callID, unanswered, if the palette
// still shows it.
func (a *App) closePrompt(callID string) {
	if a.prompt == nil || a.prompt.callID != callID {
		return
	}
	a.prompt = nil
	if a.paletteOpen && a.paletteFor == palettePrompt {
		a.paletteOpen = false
		if t := a.tab(); t != nil {
			a.focusReq = t.Focus
		}
	}
}

// answerPrompt answers the question the palette shows with result, and
// forgets it.
func (a *App) answerPrompt(result map[string]any) {
	if a.prompt == nil {
		return
	}
	sp := a.prompt
	a.prompt = nil
	sp.answer(result)
}

// cancelPrompt cancels the question the palette shows, as it closes or
// turns to something else.
func (a *App) cancelPrompt() {
	if a.paletteFor == palettePrompt {
		a.answerPrompt(map[string]any{"cancelled": true})
	}
}

// promptHeader is what the palette says it asks, empty for no question.
func (a *App) promptHeader() string {
	if a.paletteFor != palettePrompt || a.prompt == nil {
		return ""
	}
	if a.prompt.action != "" {
		return a.prompt.p.Title + " · " + a.prompt.action
	}
	return a.prompt.p.Title
}

// promptIsText reports whether the palette asks for a line of text
// alone, which Return answers with.
func (a *App) promptIsText() bool {
	return a.paletteFor == palettePrompt && a.prompt != nil && a.prompt.p.Kind == "input"
}

// promptItems are a pick question's items that match, each answering
// with its id when chosen, or, when several may be, picked or put back,
// after a row that answers with those picked.
func (a *App) promptItems(match func(string) bool) []paletteItem {
	sp := a.prompt
	if sp == nil || sp.p.Kind != "pick" {
		return nil
	}
	var items []paletteItem
	if sp.p.Multiple {
		label := sp.p.Confirm
		if label == "" {
			label = "Done"
		}
		var ids []string
		for _, it := range sp.p.Items {
			if sp.chosen[it.ID] {
				ids = append(ids, it.ID)
			}
		}
		items = append(items, paletteItem{title: label, detail: fmt.Sprintf("%d chosen", len(ids)), glyph: "check",
			run: func() { a.answerPrompt(map[string]any{"ids": append([]string{}, ids...)}) }})
	}
	for _, it := range sp.p.Items {
		if !match(it.Title + " " + it.Subtitle + " " + it.ID) {
			continue
		}
		row := paletteItem{title: it.Title, detail: it.Subtitle, keys: it.Detail, glyph: promptGlyph(it.Icon),
			run: func() { a.answerPrompt(map[string]any{"ids": []string{it.ID}}) }}
		if sp.p.Multiple {
			if sp.chosen[it.ID] {
				row.glyph = "circle-check"
			}
			row.run = func() {
				sp.chosen[it.ID] = !sp.chosen[it.ID]
				a.paletteOpen = true // picking keeps the palette open
			}
		}
		items = append(items, row)
	}
	if q := strings.TrimSpace(a.paletteQuery); sp.p.AllowOther && q != "" && len(items) == 0 {
		items = append(items, paletteItem{title: fmt.Sprintf("Use “%s”", a.paletteQuery), glyph: "pencil",
			run: func() { a.answerPrompt(map[string]any{"text": a.paletteQuery}) }})
	}
	return items
}

// promptGlyphs are the pictures of an item's icon names.
// shortcut: link, person, tag and clock share the generic picture; draw
// them their own if scripts use them.
var promptGlyphs = map[string]string{
	"document": "file-code", "folder": "folder-open", "branch": "git-branch", "terminal": "terminal", "code": "file-code",
	"server": "server", "database": "database", "package": "hexagon", "globe": "globe", "star": "sparkles",
	"gear": "settings-2", "plus": "plus",
}

// promptGlyph is an item's picture: its icon's, else a generic one.
func promptGlyph(name string) string {
	if g, ok := promptGlyphs[name]; ok {
		return g
	}
	return "circle-dot"
}
