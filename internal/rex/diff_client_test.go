//go:build darwin || freebsd || linux || windows

package rex

import "fmt"

// clientScenarios are the differential test's scenarios of the client.*
// methods, the stranger playing an app that answers.
var clientScenarios = []scenario{
	{"client.perform", performSteps},
	{"client.perform refusals", performRefusals},
	{"client.keymap", keymapSteps},
	{"client.keymap declared actions", declaredSteps},
	{"client.action", actionSteps},
	{"client.key", keySteps},
	{"client scripts", scriptSteps()},
	{"client.set_script and client.undo_close", []call{
		{actor, "client.set_script", `{"scripts":[]}`},
		{actor, "client.set_script", `{"scripts":[{"source":""}]}`},
		{actor, "client.set_script", `{"scripts":[{"name":"a.lua","source":""}]}`},
		{actor, "client.set_script", `{}`},
		{actor, "client.set_script", `{"scripts":null}`},
		{actor, "client.set_script", `{"scripts":[],"session_id":"session#1"}`},
		{actor, "client.set_script", `{"scripts":[],"client_id":"client#actor"}`},
		{actor, "client.set_script", `{"scripts":[{"name":"a.lua","source":"syntax error here"}]}`},
		{actor, "client.set_script", `{"scripts":[{"name":"a"}]}`},
		{actor, "client.undo_close", `{}`},
		{actor, "client.undo_close", `{"client_id":"client#actor"}`},
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "block.close", `{` + in1 + `}`},
		{actor, "client.undo_close", `{}`},
	}},
	{"the calling client's client_id", callerSteps},
	{"client.undo_close of blocks", undoBlockSteps},
	{"client.undo_close of windows", undoWindowSteps},
	{"client.undo_close of floating blocks", undoFloatSteps},
	{"client.undo_close of sessions", undoSessionSteps},
	{"client.undo_close for a time", undoForSecsSteps},
}

// callerSteps send the methods that always act as the calling client
// its own client_id, which they accept, and another's, which they refuse.
var callerSteps = []call{
	{actor, "client.set_label", `{"label":"x","client_id":"client#actor"}`},
	{actor, "client.set_label", `{"label":"x","client_id":"client#observer"}`},
	{actor, "client.set_label", `{"label":"x","client_id":null}`},
	{actor, "client.keymap", `{"client_id":"client#observer"}`},
	{actor, "client.set_script", `{"scripts":[],"client_id":"client#observer"}`},
	{actor, "client.undo_close", `{"client_id":"client#observer"}`},
	{actor, "client.key", `{"session_id":"session#1","key":{"key":"key_a","mods":"","unshifted_codepoint":97,"action":"press"},"client_id":"client#actor"}`},
	{actor, "client.key", `{"session_id":"session#1","key":{"key":"key_a","mods":"","unshifted_codepoint":97,"action":"press"},"client_id":"client#observer"}`},
	{actor, "client.action", `{"action":"nope","client_id":"client#actor"}`},
	{actor, "client.action", `{"action":"nope","client_id":"client#observer"}`},
	{actor, "client.reply", `{"call_id":"nope","result":null,"client_id":"client#actor"}`},
	{actor, "client.reply", `{"call_id":"nope","result":null,"client_id":"client#observer"}`},
}

// s1 is a request's session_id of session#1.
const s1 = `"session_id":"session#1"`

// undoBlockSteps close blocks of splits so that they can be undone, and
// undo them after the layout changed around them.
var undoBlockSteps = []call{
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#1","direction":"horizontal","side":"after","ratio":0.3,"layout":` + sh + `,"focus":true}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#1","undoable_for_secs":60}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#2","direction":"vertical","side":"after","layout":` + sh + `,"focus":true}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":60}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#3","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
	{stranger, "client.undo_close", `{}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#3","undoable_for_secs":60}`},
	{actor, "session.detach", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
}

// undoFloatSteps close blocks of floating layers so that they can be
// undone: one of a split, one alone in its layer, and the last of a
// tiled layout, which floating layers keep open.
var undoFloatSteps = []call{
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_layer", `{` + s1 + `,"bounds":[0.1,0.1,0.5,0.5],"focus":true,"layout":{"split":{"direction":"vertical","before":` + sh + `,"after":` + sh + `}}}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#3","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "session.new_layer", `{` + s1 + `,"bounds":[0.5,0.5,0.4,0.4],"layout":` + sh + `}`},
	{actor, "session.lower_layer", `{` + s1 + `,"layer_id":"layer#3"}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#4","undoable_for_secs":60}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#1","undoable_for_secs":60}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
}

// undoWindowSteps close windows so that they can be undone, one zoomed,
// one by closing its only block, and undo them in turn.
var undoWindowSteps = []call{
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.zoom_block", `{` + s1 + `,"block_id":"block#2"}`},
	{actor, "session.close_window", `{` + s1 + `,"window_id":"window#2","undoable_for_secs":60}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#3","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{stranger, "session.close_window", `{` + s1 + `,"window_id":"window#1","undoable_for_secs":60}`},
	{observer, "session.close_window", `{` + s1 + `,"window_id":"window#2","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{observer, "session.detach", `{` + s1 + `}`},
	{observer, "client.undo_close", `{}`},
}

// undoSessionSteps destroy sessions so that they can be undone, one with
// a close of its own to undo after it came back, one with no window.
var undoSessionSteps = []call{
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":60}`},
	{actor, "session.create", `{"label":"second"}`},
	{actor, "session.destroy", `{` + s1 + `,"undoable_for_secs":60}`},
	{actor, "session.list", `{}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.list", `{}`},
	{observer, "session.attach", `{` + s1 + `}`},
	{actor, "session.attach", `{` + s1 + `}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.view", `{` + s1 + `}`},
	{actor, "session.create", `{"label":"empty"}`},
	{actor, "session.attach", `{"session_id":"session#3"}`},
	{actor, "session.destroy", `{"session_id":"session#3","undoable_for_secs":60}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.detach", `{` + s1 + `}`},
	{actor, "client.undo_close", `{}`},
}

// undoForSecsSteps close blocks, a window and the session for the times
// undoable_for_secs gives, 600 at most, and with undoable, which a
// connection at revision 33 or later sends for nothing (one below sends
// it for 60 seconds, as TestDifferentialRevisions checks); a time that is
// not a whole number fails and closes nothing.
var undoForSecsSteps = []call{
	{actor, "session.new_window", `{` + s1 + `,"layout":` + sh + `}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":90}`},
	{actor, "client.undo_close", `{}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":601}`},
	{actor, "client.undo_close", `{}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable":true}`},
	{actor, "client.undo_close", `{}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable":false,"undoable_for_secs":5}`},
	{actor, "client.undo_close", `{}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":1.5}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":1e3}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":"5"}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable_for_secs":true}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#2","undoable":true,"undoable_for_secs":0}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#3","undoable_for_secs":-1}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#4","undoable":"yes","undoable_for_secs":null}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.new_split", `{` + s1 + `,"anchor_id":"block#1","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "block.close", `{` + s1 + `,"block_id":"block#5","undoable":true,"undoable_for_secs":null}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.close_window", `{` + s1 + `,"window_id":"window#1","undoable_for_secs":"5"}`},
	{actor, "session.close_window", `{` + s1 + `,"window_id":"window#1","undoable_for_secs":30}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.destroy", `{` + s1 + `,"undoable_for_secs":1.5}`},
	{actor, "session.destroy", `{` + s1 + `,"undoable_for_secs":30}`},
	{actor, "client.undo_close", `{}`},
	{actor, "session.list", `{}`},
}

// in1 is a request's session_id and block_id of block#1 in session#1.
const in1 = `"session_id":"session#1","block_id":"block#1"`

// actionSteps perform a block's actions and methods as the actor, and
// the requests client.action refuses. Steps that repeat until a
// program's output arrives are the observer's, so that the actor's
// request ids, which ordered_after gives, are the same on each server.
var actionSteps = []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("")...) + `}`},
	{observer, tm("format") + " until READY", `{` + in1 + `}`},
	{actor, "client.action", `{"action":"dev_layout"}`},
	{actor, "client.action", `{"action":"dev_layout","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","args":{}}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","args":null}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.clear",` + in1 + `}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.write","session_id":"session#1","args":{"data":"abc"}}`},
	// cat echoes it in its own time; the resets below must find it shown.
	{observer, tm("format") + " until abc", `{` + in1 + `}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.write","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.write","session_id":"session#1","args":[1]}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.write","session_id":"session#1","args":"x"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.size","session_id":"session#1","args":{}}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.nope","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"com.superlogical.fs.list","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"pane.split","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"client.tab.new"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","block_id":"block:` + noID + `"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","block_id":"block#1"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","origin":"script"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","origin":"weird"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","server":"x"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","server":"x","servers":[{"name":"x","id":"1"}]}`},
	{actor, "client.action", `{"action":"dev_layout","server":"x","servers":[{"name":"x","id":"1"}]}`},
	{actor, "client.action", `{"action":"dev_layout","servers":[{"name":"x","id":"1"},{"name":"x","id":"2"}]}`},
	{actor, "client.action", `{"action":"dev_layout","servers":[{"name":"","id":"1"}]}`},
	{actor, "client.action", `{"action":"dev_layout","servers":[{"name":"x","id":""}]}`},
	{actor, "client.action", `{"action":""}`},
	{actor, "client.action", `{}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session:` + noID + `"}`},
	{stranger, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1"}`},
	{stranger, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#1","server":"x","servers":[{"name":"x","id":"1"}]}`},
	{stranger, "client.action", `{"action":"dev_layout","session_id":"session#1","server":"x","servers":[{"name":"x","id":"1"}]}`},
	{actor, "session.create", `{"label":"empty"}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.reset","session_id":"session#2"}`},
	{actor, "client.action", `{"action":"com.superlogical.terminal.write",` + in1 + `,"args":{"data":"END"}}`},
	{observer, tm("format") + " until END", `{` + in1 + `}`},
}

// key is client.key's key of a name, modifiers, text and action.
func key(name, mods, text string, codepoint int, action string) string {
	return fmt.Sprintf(`{"key":%q,"mods":%q,"consumed_mods":"","text":%q,"unshifted_codepoint":%d,"composing":false,"action":%q}`, name, mods, text, codepoint, action)
}

// keySteps send keys with client.key, which go to block#1, running cat
// -v, as no Lua function is bound to them, and the requests it refuses.
var keySteps = []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", catV("")...) + `}`},
	{observer, tm("format") + " until READY", `{` + in1 + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_a", "", "a", 97, "press") + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("enter", "", "", 13, "press") + `}`},
	{actor, "client.key", `{` + in1 + `,"key":` + key("key_c", "ctrl", "", 99, "press") + `,"prefix":["ctrl+b"]}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_b", "", "b", 98, "press") + `,"prefix":["cmd+[KeyK]","alt+shift+x","f5","space","super+a"]}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_b", "", "b", 98, "press") + `,"prefix":["ctrl+hoem"]}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_b", "", "b", 98, "press") + `,"prefix":["ctrl+b>c"]}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("bogus", "hyper", "z", 122, "press") + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_a", "", "a", 97, "release") + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("arrow_up", "", "", 0, "repeat") + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":{"key":"key_q","text":"q"}}`},
	{actor, "client.key", `{"session_id":"session#1"}`},
	{actor, "client.key", `{"key":` + key("key_a", "", "a", 97, "press") + `}`},
	{actor, "client.key", `{"session_id":"session#1","block_id":"block:` + noID + `","key":` + key("key_a", "", "a", 97, "press") + `}`},
	{actor, "client.key", `{"session_id":"session:` + noID + `","key":` + key("key_a", "", "a", 97, "press") + `}`},
	{stranger, "client.key", `{"session_id":"session#1","key":` + key("key_a", "", "a", 97, "press") + `}`},
	{actor, "session.create", `{"label":"empty"}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "client.key", `{"session_id":"session#2","key":` + key("key_a", "", "a", 97, "press") + `}`},
	{actor, tm("write"), `{` + in1 + `,"args":{"data":"END"}}`},
	{observer, tm("format") + " until END", `{` + in1 + `}`},
}

// layers is a keymap's defaults and overrides: a removal of one binding
// of two on a key, a binding over one beneath, a sequence, spellings the
// server reads and one it cannot, and a mode with a blocked key.
const layers = `"defaults":[` +
	`{"name":"default","bindings":[{"keys":["cmd+d"],"action":"pane.split","args":{"direction":"right","b":1}},{"keys":["cmd+e"],"action":"a1"},{"keys":["cmd+d"],"action":"pane.zoom"},{"keys":["ctrl+b","c"],"action":"y"}],"removals":[{"keys":["cmd+z"]}]},` +
	`{"name":"more","bindings":[{"keys":["CMD+D"],"action":"z"},{"keys":["shift+cmd+k"],"action":"w"},{"keys":["cmd+[KeyK]"],"action":"v"},{"keys":["ctrl+hoem"],"action":"u"},{"keys":["ctrl+b"],"action":"t"},{"keys":["left"],"action":"x","mode":"resize"},{"keys":["f5"],"action":"x","mode":"resize"}],` +
	`"removals":[{"keys":["q"],"mode":"resize"}]}],` +
	`"overrides":[{"name":"settings","bindings":[{"keys":["cmd+e"],"action":"pane.split"},{"keys":["cmd+f"],"action":"nope"},{"keys":["ctrl+a"],"action":"com.superlogical.terminal.reset"}],` +
	`"removals":[{"keys":["cmd+d"],"action":"pane.split"},{"keys":["cmd+q"]},{"keys":["cmd+q"],"action":"a1"},{"keys":["ctrl+hoem"],"action":"zz"},{"keys":["f5"],"mode":"resize"},{"keys":["space"],"mode":"other","action":"q"}]}]`

// keymapSteps resolve layers without declared actions, list the server's
// actions or not, and refuse what client.keymap refuses.
var keymapSteps = []call{
	{actor, "client.keymap", `{}`},
	{actor, "client.keymap", `{` + layers + `}`},
	{actor, "client.keymap", `{"defaults":[{"name":"a","bindings":[{"keys":["x"],"action":"y","mode":"gone"}]}],"overrides":[{"name":"b","removals":[{"keys":[],"mode":"gone"}]},{"name":"c","bindings":[{"keys":["z"],"action":"y","mode":"back"}],"removals":[{"keys":["w"],"mode":"back"}]}]}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "client.keymap", `{"server_actions":"configured"}`},
	{actor, "client.keymap", `{"server_actions":"bogus"}`},
	{actor, "client.keymap", `{"defaults":[{"name":"a","bindings":[{"keys":["left"],"action":"x","mode":"Bad"}]}]}`},
	{actor, "client.keymap", `{"overrides":[{"name":"a","removals":[{"keys":["left"],"mode":"root"}]}]}`},
	{actor, "client.keymap", `{"defaults":[{"name":"a:b"}]}`},
	{actor, "client.keymap", `{"defaults":[{"name":""}]}`},
	{actor, "client.keymap", `{"defaults":[{"name":"a"}],"overrides":[{"name":"a"}]}`},
	{actor, "client.keymap", `{"client_id":"client#actor"}`},
	{actor, "client.keymap", `{"bindings":[]}`},
	{actor, "client.keymap", `{"defaults":[{"name":"a","removals":[{"keys":[],"mode":"m","action":"x"}]}]}`},
}

// declaredSteps declare the stranger's actions, which client.inspect
// lists, client.keymap checks bindings against, and client.perform
// checks requests against.
var declaredSteps = []call{
	{observer, "session.attach_all", `{"event_scope":"all"}`},
	{stranger, "app.answer", `{"result":null}`},
	{stranger, "client.keymap", `{"actions":[{"name":"pane.split","kind":"client","title":"Split Pane","category":"Pane","args":{"type":"object","properties":{"direction":{"type":"string","enum":["left","right"]}},"required":["direction"]}},{"name":"pane.zoom","repeats":true},{"name":"x"}],` + layers + `}`},
	{stranger, "client.keymap", `{"actions":[{"name":"pane.split","kind":"client","title":"Split Pane","category":"Pane","args":{"required":["direction"],"type":"object","properties":{"direction":{"enum":["left","right"],"type":"string"}}}},{"name":"pane.zoom","repeats":true},{"name":"x"}]}`},
	{stranger, "client.keymap", `{}`},
	{stranger, "client.keymap", `{"actions":[]}`},
	{actor, "client.inspect", `{"client_id":"client#stranger"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"nope"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"nope","args":[1]}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.split"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.split","args":{"direction":"up"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.split","args":{"direction":"left"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom","args":{"any":1}}`},
	{stranger, "app.heard", `{}`},
	{stranger, "client.keymap", `{"actions":[{"name":"only","title":"Only","args":5},{"name":""}]}`},
	{actor, "client.inspect", `{"client_id":"client#stranger"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"only","args":{"a":1}}`},
	{stranger, "app.heard", `{}`},
}

// performSteps ask the stranger to perform, as an app would, and answer
// each way a reply can: the observer, watching every client, hears how
// each request ends.
var performSteps = []call{
	{observer, "session.attach_all", `{"event_scope":"all"}`},
	{actor, "client.inspect", `{"client_id":"client#stranger"}`},
	{stranger, "app.answer", `{"result":{"x":1}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.split","args":{"direction":"right"},"origin":"cli","session_id":"session#1","block_id":"block:` + noID + `"}`},
	{stranger, "app.heard", `{}`},
	{stranger, "app.answer", `{"result":null}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom","args":null,"origin":""}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom","session_id":""}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom","session_id":"session:zzz"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"pane.zoom","session_id":"window#1"}`},
	{stranger, "app.answer", `{"error":{"code":"refused","message":"not now"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":{"code":"not_supported"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":{"message":"no code"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":{"code":"conflict","message":"busy"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":{"code":"timeout","message":"slow"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":{"code":"made_up","message":"what"}}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.answer", `{"error":null,"result":5}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x"}`},
	{stranger, "app.heard", `{}`},
	{stranger, "app.answer", `{}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"slow","timeout_ms":100}`},
	{stranger, "client.reply", `{"call_id":"10","result":null}`},
	{stranger, "client.reply", `{"call_id":"10"}`},
	{stranger, "client.reply", `{"call_id":"10","result":1,"error":{"code":"refused","message":"x"}}`},
	{stranger, "client.reply", `{"call_id":"","result":null}`},
	{stranger, "client.reply", `{"result":null}`},
	{actor, "client.perform", `{"client_id":"client#actor","action":"self","timeout_ms":100}`},
	{stranger, "app.heard", `{}`},
}

// performRefusals are the requests client.perform refuses, with
// client_performed and without, and an app that leaves before it answers.
var performRefusals = []call{
	{observer, "session.attach_all", `{"event_scope":"all"}`},
	{actor, "client.perform", `{"client_id":"client#stranger"}`},
	{actor, "client.perform", `{"action":"x"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":""}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"` + long257 + `"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x","timeout_ms":-1}`},
	{actor, "client.perform", `{"client_id":"bogus","action":"x"}`},
	{actor, "client.perform", `{"client_id":"block#1","action":"x"}`},
	{actor, "client.perform", `{"client_id":"client:` + noID + `","action":"x"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x","block_id":"b"}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x","block_id":""}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x","args":[1]}`},
	{actor, "client.perform", `{"client_id":"client#stranger","action":"x","args":"a"}`},
	{actor, "client.inspect", `{}`},
	{actor, "client.inspect", `{"client_id":"bogus"}`},
	{actor, "client.inspect", `{"client_id":"client:` + noID + `"}`},
	{actor, "client.inspect", `{"client_id":"block:` + noID + `"}`},
	{actor, "conn.open", `{}`},
	{extra, "client.set_label", `{"label":"tablet"}`},
	{extra, "app.answer", `{"leave":true}`},
	{actor, "client.perform", `{"client_id":"client#extra","action":"x"}`},
	{actor, "client.perform", `{"client_id":"client#extra","action":"x"}`},
	{actor, "client.inspect", `{"client_id":"client#extra"}`},
}

// long257 is an action name a byte too long.
const long257 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// scriptSteps are unit 3.4's client.set_script: a client's scripts, what
// Lua gives them as they load and later, their keymap layer above the
// configuration file's, their keys, handlers and mistakes, and those that
// fail to load, which leave the scripts before them.
func scriptSteps() []call {
	return []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "client.set_script words", `{"scripts": [{"name": "a.lua", "source": "rex.bind('ctrl+g', function(ctx, ev) rex.session.set_label{label='from script'} return true end)\nrex.bind('ctrl+hoem', 'pane.zoom')\nrex.bind('ctrl+b>x', function() return true end)\nrex.bind('ctrl+t', 'pane.zoom')\nrex.mode('m')\nrex.bind('m/x', 'pane.zoom')\nrex.unbind('cmd+d')\n"}]}`},
		{actor, "client.keymap words", `{"server_actions":"none"}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_g", "ctrl", "", 103, "press") + `}`},
		{stranger, "client.keymap words", `{"server_actions":"none"}`},
		{actor, "client.set_script", `{"scripts": [{"name": "b.lua", "source": "local t = {} for _, k in ipairs({'sleep','exec','args','session_id','ui'}) do t[#t+1] = type(rex[k]) end rex.bind('ctrl+q', function() rex.session.set_label{label=table.concat(t, ' ')} return true end)"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "client.set_script", `{"scripts": [{"name": "b.lua", "source": "local t = {} for _, k in ipairs({'print','require','io','os','dofile','load','coroutine','debug','package'}) do t[#t+1] = type(_G[k]) end rex.bind('ctrl+q', function() rex.session.set_label{label=table.concat(t, ' ')} return true end)"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "client.set_script", `{"scripts": [{"name": "b.lua", "source": "local t = {} for _, k in ipairs({'on','bind','action','invoke','call','log','mode'}) do t[#t+1] = type(rex[k]) end rex.bind('ctrl+q', function() rex.session.set_label{label=table.concat(t, ' ')} return true end)"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "client.set_script", `{"scripts": [{"name": "c.lua", "source": "local r = rex.call('session.list') rex.bind('ctrl+q', function(ctx, ev) rex.session.set_label{label=#r.sessions .. ' ' .. ev.keybinding .. ' ' .. tostring(ctx.block_id ~= nil)} return true end)"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "client.set_script", `{"scripts": [{"name": "f.lua", "source": "rex.bind('ctrl+q', function() local a = pcall(rex.mode, 'z') local b = pcall(rex.bind, 'ctrl+z', 'pane.zoom') local c = pcall(rex.bind, 'ctrl+z', function() end) local d = pcall(rex.on, 'x', function() end) local e = pcall(rex.action, {name='q', title='q', run=function() end}) rex.session.set_label{label=tostring(a) .. tostring(b) .. tostring(c) .. tostring(d) .. tostring(e)} return true end)"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "client.set_script", `{"scripts": [{"name": "g.lua", "source": "rex.on('session_label_changed', function(ctx, ev) if ev.label == 'ping' then rex.session.set_label{label='pong'} end end)\nrex.on('x', function() end)"}]}`},
		{actor, "session.set_label", `{"session_id":"session#1","label":"ping"}`},
		{observer, "session.view until pong", `{"session_id":"session#1"}`},
		{actor, "client.set_script", `{"scripts": [{"name": "d.lua", "source": "error('boom')"}]}`},
		{actor, "client.set_script", `{"scripts": [{"name": "e.lua", "source": "x = = 1"}]}`},
		{actor, "client.set_script", `{"scripts": [{"name": "e.lua", "source": "local m = require('x')"}]}`},
		{actor, "client.set_script", `{"scripts": [{"name": "e.lua", "source": "print('x')"}]}`},
		{actor, "client.set_script", `{"scripts": [{"name": "e.lua", "source": "rex.client.queue('pane.zoom')"}]}`},
		{actor, "client.keymap words", `{"server_actions":"none"}`},
		{actor, "client.set_script words", `{"scripts": [{"name": "c.lua", "source": "rex.on('block_closed', function() end)\nrex.action{name='sa', title='Script Action', run=function() return 1 end}\nrex.invoke('x')\n"}]}`},
		{actor, "client.action", `{"action":"sa"}`},
		{actor, "client.set_script", `{"scripts": [{"name": "g.lua", "source": "rex.bind('ctrl+g', function() return true end)"}, {"name": "h.lua", "source": "rex.bind('ctrl+g', 'pane.zoom') rex.bind('ctrl+e', function() rex.client.queue('pane.zoom') return true end) rex.bind('ctrl+r', function() error('in key') end)"}]}`},
		{actor, "client.keymap words", `{"server_actions":"none","defaults":[{"name":"default","bindings":[{"keys":["cmd+d"],"action":"pane.split"}]}],"overrides":[{"name":"settings","bindings":[{"keys":["ctrl+y"],"action":"x"}]}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_e", "ctrl", "", 101, "press") + `}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_r", "ctrl", "", 114, "press") + `}`},
		{actor, "config.use", `{"init.lua":"scriptcfg.lua"}`},
		{actor, "server.config_reload words", `{}`},
		{actor, "client.set_script", `{"scripts": [{"name": "i.lua", "source": "rex.bind('ctrl+t', 'pane.zoom')\nrex.unbind('ctrl+u')\nrex.bind('ctrl+o', function() return rex.invoke('labelled') ~= nil end)\nrex.bind('ctrl+p', 'labelled')\n"}]}`},
		{actor, "client.keymap words", `{"server_actions":"none","actions":[{"name":"pane.zoom","kind":"client","title":"Zoom"},{"name":"pane.split","kind":"client","title":"Split"}]}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_o", "ctrl", "", 111, "press") + `}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_u", "ctrl", "", 117, "press") + `}`},
		{actor, "client.set_script", `{"scripts":[]}`},
		{actor, "client.keymap words", `{"server_actions":"none"}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_o", "ctrl", "", 111, "press") + `}`},
	}
}
