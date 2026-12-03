package main

import (
	"encoding/json"
	"fmt"
	"log"
	"slices"
)

// rexActions are the actions of Rex's app that GoRex's does as one of
// its commands, by Rex's names, titles and groups. The app declares them
// with client.keymap, so the server refuses any other client.perform as
// not_supported before the app is asked, as Rex's server does for an
// action Rex's app lacks. Phase 3 names every command so.
var rexActions = []rexAction{
	{"client.tab.new", "New Tab", "Tab", false, &cmdNewTab},
	{"client.tab.close", "Close Tab", "Tab", false, &cmdCloseTab},
	{"client.tab.rename", "Rename Tab", "Tab", false, &cmdRenameTab},
	{"client.tab.next", "Show Next Tab", "Tab", true, &cmdNextTab},
	{"client.tab.previous", "Show Previous Tab", "Tab", true, &cmdPrevTab},
	{"pane.split.right", "Split Pane Right", "Pane", false, &cmdSplitRight},
	{"pane.split.down", "Split Pane Down", "Pane", false, &cmdSplitDown},
	{"pane.focus.left", "Focus Pane Left", "Pane", true, &cmdFocusLeft},
	{"pane.focus.right", "Focus Pane Right", "Pane", true, &cmdFocusRight},
	{"pane.focus.up", "Focus Pane Up", "Pane", true, &cmdFocusUp},
	{"pane.focus.down", "Focus Pane Down", "Pane", true, &cmdFocusDown},
	{"pane.zoom", "Zoom Pane", "Pane", false, &cmdZoom},
	{"pane.close", "Close Pane", "Pane", false, &cmdClosePane},
	{"pane.balance", "Balance Splits", "Pane", false, &cmdEqualize},
	{"client.font.increase", "Increase Font Size", "View", true, &cmdBigger},
	{"client.font.decrease", "Decrease Font Size", "View", true, &cmdSmaller},
	{"client.font.reset", "Reset Font Size", "View", false, &cmdActualSize},
}

// rexAction is an action of Rex's app and the command that does it.
type rexAction struct {
	name, title, category string
	repeats               bool
	cmd                   *command
}

// declareActions tells the server the actions the app performs, which
// client.inspect lists and client.perform checks.
func (a *App) declareActions() {
	actions := make([]map[string]any, len(rexActions))
	for i, ra := range rexActions {
		actions[i] = map[string]any{"name": ra.name, "kind": "client", "title": ra.title, "category": ra.category, "repeats": ra.repeats}
	}
	if err := a.client.Call("client.keymap", map[string]any{"actions": actions}, nil); err != nil {
		log.Printf("client.keymap: %v", err)
	}
}

// perform answers a client_perform_requested, on the client's goroutine:
// an action the app has runs its command on the main thread, then the
// reply goes; the app refuses any other with not_supported, as Rex's app
// refuses an action it lacks.
func (a *App) perform(payload json.RawMessage) {
	var req struct {
		CallID string `json:"call_id"`
		Action string `json:"action"`
	}
	json.Unmarshal(payload, &req)
	reply := func(result map[string]any) {
		result["call_id"] = req.CallID
		if err := a.client.Call("client.reply", result, nil); err != nil {
			log.Printf("client.reply: %v", err)
		}
	}
	i := slices.IndexFunc(rexActions, func(ra rexAction) bool { return ra.name == req.Action })
	if i < 0 {
		go reply(map[string]any{"error": map[string]any{"code": "not_supported", "message": fmt.Sprintf("GoRex has no action %q", req.Action)}})
		return
	}
	a.update(func() {
		rexActions[i].cmd.Run(a)
		go reply(map[string]any{"result": nil})
	})
}
