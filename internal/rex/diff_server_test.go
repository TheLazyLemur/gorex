//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// serverScenarios are the differential test's scenarios of the server's
// own methods.
var serverScenarios = []scenario{
	{"whoami and config_reload", []call{
		{actor, "server.whoami", `{}`},
		{stranger, "server.whoami", `{}`},
		{actor, "server.config_reload", `{}`},
		{stranger, "server.config_reload", `{"extra":true}`},
	}},
	{"target.resolve", targetSteps},
	{"target.resolve corners", targetSteps2},
	{"target.resolve reasons", targetSteps3},
	{"target.complete", targetSteps4},
	{"configuration file", configSteps},
	{"key bindings", bindingSteps()},
	{"configuration actions", actionConfigSteps},
	{"where each function works", whereSteps()},
	{"configuration calls to any session", anySessionSteps()},
}

// whereSteps check Rex's "Where Each Function Works" table where a server
// runs Lua: testdata/config/whereprobe.lua tries each function while the
// configuration file loads, in its action, in a function bound to a key,
// and in a client's scripts as they load and in a key they bind, each
// reporting in the session's label where it can. rex do's two places are
// the CLI differential's.
func whereSteps() []call {
	probe, err := os.ReadFile(fixture("whereprobe.lua"))
	if err != nil {
		panic(err)
	}
	body, err := os.ReadFile(fixture("where.lua"))
	if err != nil {
		panic(err)
	}
	// The probe is inlined, not required: Rex's hash of a file that
	// requires a module is unmatched.
	inlined := "local probe = (function()\n" + string(probe) + "\nend)()\n"
	config, _ := json.Marshal(map[string]any{"init.lua": map[string]any{"text": inlined + string(body)}})
	// A client's scripts leave client.queue out: the actor performs
	// nothing; the client scripts scenario queues from them.
	script, _ := json.Marshal(inlined +
		"local loaded = probe({['client.queue'] = true})\n" +
		"rex.bind('ctrl+e', function() rex.session.set_label{label = loaded} return true end)\n" +
		"rex.bind('ctrl+r', function() rex.session.set_label{label = probe({['client.queue'] = true})} return true end)\n")
	press := func(name string, codepoint int) call {
		return call{actor, "client.key", `{"session_id":"session#1","key":` + key(name, "ctrl", "", codepoint, "press") + `}`}
	}
	list := call{actor, "session.list", `{}`}
	return []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		{actor, "config.use", string(config)},
		{actor, "server.config_reload words", `{}`},
		{actor, "client.action", `{"action":"where_load"}`},
		{actor, "client.action", `{"action":"where_action","session_id":"session#1","block_id":"block#1"}`},
		press("key_w", 119), list,
		{actor, "client.set_script words", `{"scripts":[{"name":"where.lua","source":` + string(script) + `}]}`},
		press("key_e", 101), list,
		press("key_r", 114), list,
		{actor, "client.set_script", `{"scripts":[]}`},
	}
}

// actionConfigSteps are unit 3.4's: the actions a configuration file
// defines, listed by the keymap and run with client.action, in a session
// and outside one, with what they return, queue and raise.
var actionConfigSteps = []call{
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "config.use", `{"init.lua":"actions.lua"}`},
	{actor, "server.config_reload words", `{}`},
	{actor, "client.keymap words", `{"server_actions":"configured"}`},
	{actor, "client.action", `{"action":"hello","args":{"name":"api"},"session_id":"session#1"}`},
	{actor, "client.action", `{"action":"hello","args":{"name":"b"},"session_id":"session#1","block_id":"block#1","origin":"key"}`},
	{actor, "client.action", `{"action":"hello","args":{"name":3},"origin":"palette"}`},
	{actor, "client.action", `{"action":"hello","origin":"cli"}`},
	{actor, "client.action", `{"action":"hello","origin":"script"}`},
	{actor, "client.action", `{"action":"hello","args":[1]}`},
	{actor, "client.action", `{"action":"queue","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"queuefail"}`},
	{actor, "client.action", `{"action":"fails"}`},
	{actor, "client.action", `{"action":"fails0"}`},
	{actor, "client.action", `{"action":"plain"}`},
	{actor, "client.action", `{"action":"nothing"}`},
	{actor, "client.action", `{"action":"rets"}`},
	{actor, "client.action", `{"action":"inv"}`},
	{actor, "client.action", `{"action":"invq","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"invbad"}`},
	{actor, "client.action", `{"action":"calls"}`},
	{actor, "client.action", `{"action":"calls","session_id":"session#1"}`},
	{actor, "client.action", `{"action":"exec"}`},
	{actor, "client.action", `{"action":"forwards"}`},
	{actor, "client.action", `{"action":"where"}`},
	{actor, "client.action", `{"action":"nosuch"}`},
	{actor, "client.action", `{"action":"bad"}`},
	{stranger, "client.action", `{"action":"hello","session_id":"session#1"}`},
	{stranger, "client.action", `{"action":"hello"}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
	{actor, "client.key", `{"session_id":"session#1","key":` + key("key_g", "ctrl", "", 103, "press") + `}`},
}

// anySessionSteps are Rex 1.1.0-preview.2's: an action and a key function of the
// configuration file call a session the actor is not attached to, as
// they do a session it is, and what they cannot call as it is.
func anySessionSteps() []call {
	return []call{
		{actor, "session.create", `{"label":"elsewhere"}`},
		{actor, "session.attach", `{"session_id":"session#2"}`},
		{actor, "session.new_window", `{"session_id":"session#2","layout":` + sh + `}`},
		{actor, "session.detach", `{"session_id":"session#2"}`},
		{actor, "config.use", `{"init.lua":"anysession.lua"}`},
		{actor, "server.config_reload words", `{}`},
		{actor, "client.action", `{"action":"anyview","session_id":"session#1","args":{"s":"session#2"}}`},
		{actor, "client.action", `{"action":"anyview","args":{"s":"session#2"}}`},
		{stranger, "client.action", `{"action":"anyview","args":{"s":"session#2"}}`},
		{actor, "client.action", `{"action":"anyview","args":{"s":"session:01a23af2-0000-7000-8000-000000000000"}}`},
		{actor, "client.action", `{"action":"anyneeds","session_id":"session#1","args":{"s":"session#2","missing":"session:01a23af2-0000-7000-8000-000000000000"}}`},
		{actor, "client.key", `{"session_id":"session#1","key":` + key("key_q", "ctrl", "", 113, "press") + `}`},
		{actor, "session.view", `{"session_id":"session#2"}`},
	}
}

// bindingSteps are unit 3.3's: each configuration file of keys loaded, and
// its keymap resolved for the request of its own, when it has one; the
// files whose loads stop with an error; then keys given to the functions
// a file binds, in session#1's focused block.
func bindingSteps() []call {
	var steps []call
	keymap := func(request string) call {
		args := `{"server_actions":"none"}`
		if request != "" {
			b, err := os.ReadFile(fixture(request + ".json"))
			if err != nil {
				panic(err)
			}
			args = string(b)
		}
		return call{actor, "client.keymap words", args}
	}
	for _, f := range keyFiles {
		steps = append(steps, call{actor, "config.use", `{"init.lua":"` + f.name + `.lua"}`}, call{actor, "server.config_reload words", `{}`}, keymap(f.request))
	}
	for _, name := range keptFiles {
		steps = append(steps, call{actor, "config.use", `{"init.lua":"` + name + `"}`}, call{actor, "server.config_reload words", `{}`}, keymap(""))
	}
	steps = append(steps, call{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
		call{actor, "config.use", `{"init.lua":"keyfns.lua"}`}, call{actor, "server.config_reload words", `{}`}, keymap(""))
	b, err := os.ReadFile(fixture("keyfns.json"))
	if err != nil {
		panic(err)
	}
	for _, key := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		steps = append(steps, call{actor, "client.key", key})
	}
	return steps
}

// configSteps load the configuration file at each server.config_reload:
// none, then files that stop with an error, one that runs to its end,
// and none again, each server's file init.lua in its directory. One
// requires modules, one of which requires another, each in the hash in
// the order they load.
var configSteps = []call{
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "server.status config", `{}`},
	{actor, "config.use", `{"init.lua":"runtime.lua"}`},
	{actor, "server.config_reload", `{}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "server.status config", `{}`},
	{actor, "config.use", `{"init.lua":"syntax.lua"}`},
	{actor, "server.config_reload", `{}`},
	{actor, "config.use", `{"init.lua":"syntaxline.lua"}`},
	{actor, "server.config_reload", `{}`},
	{actor, "config.use", `{"init.lua":"nested.lua"}`},
	{actor, "server.config_reload", `{}`},
	{actor, "config.use", `{"init.lua":"level0.lua"}`},
	{actor, "server.config_reload", `{}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "config.use", `{"init.lua":{"text":"require(\"mods.good\")\nrequire(\"b\")\n"},"mods/good.lua":"mods/good.lua","b.lua":{"text":"require(\"a\")\n"},"a.lua":{"text":"return 1\n"}}`},
	{actor, "server.config_reload", `{}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "server.status config", `{}`},
	{actor, "config.use", `{"init.lua":"ok.lua"}`},
	{stranger, "server.config_reload", `{}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "server.status config", `{}`},
	{actor, "config.use", `{"init.lua":null}`},
	{actor, "server.config_reload", `{}`},
	{actor, "client.keymap", `{"server_actions":"none"}`},
	{actor, "server.status config", `{}`},
}

// three is a layout of three blocks, more than a window of the limits
// scenario holds.
var three = `{"split":{"direction":"horizontal","before":` + sh + `,"after":{"split":{"direction":"vertical","before":` + sh + `,"after":` + sh + `}}}}`

// shellBlockArgs are session.new_block's arguments for a block like sh's.
const shellBlockArgs = `{"session_id":"session#1","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}`

// limitsScenario runs into each of Rex's limits, lowered to 2 sessions,
// 4 blocks, 2 windows a session and 2 blocks a window.
var limitsScenario = scenario{"limits", []call{
	{actor, "session.create", `{"label":"two"}`},
	{actor, "session.create", `{"label":"three"}`},
	// blocks 1 to 3 start, then close: a window holds 2
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + three + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#4","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#4","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_block", shellBlockArgs},
	{actor, "session.new_block", shellBlockArgs},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#7","direction":"horizontal","side":"after","layout":` + sh + `}`},
	{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#9","anchor_block_id":"block#4"}`},
	{actor, "session.move_block", `{"session_id":"session#1","block_id":"block#7","anchor_block_id":"block#4"}`},
	{actor, "session.view", `{"session_id":"session#1"}`},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "session.destroy", `{"session_id":"session#2"}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + sh + `},{"layout":` + sh + `},{"layout":` + sh + `}]}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + three + `}]}`},
	{actor, "session.create", `{"initial_windows":[{"layout":` + sh + `}]}`},
	{actor, "session.list", `{}`},
}}

// targetSetup makes, in session#1 (diff): window#1 (editor) with block#1
// and block#2 (logs), window#2 (2) with block#3, window#3 with block#4,
// and block#5 (bg) detached; session#2 (work) with window#4 (editor) and
// block#6; and labels the actor cli and the observer watcher.
var targetSetup = []call{
	{actor, "session.new_window", `{"session_id":"session#1","window_label":"editor","layout":` + sh + `}`},
	{actor, "session.new_split", `{"session_id":"session#1","anchor_id":"block#1","direction":"horizontal","side":"after","layout":{"block":{"flavor":"com.superlogical.terminal.shell","label":"logs","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}}}`},
	{actor, "session.new_window", `{"session_id":"session#1","window_label":"2","layout":` + sh + `}`},
	{actor, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.new_block", `{"session_id":"session#1","label":"bg","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}`},
	{actor, "session.create", `{"label":"work","initial_windows":[{"window_label":"editor","layout":` + sh + `}]}`},
	{actor, "client.set_label", `{"label":"cli"}`},
	{observer, "client.set_label", `{"label":"watcher"}`},
}

// tr is target.resolve's arguments.
func tr(kinds, queries, more string) string {
	return `{"kinds":` + kinds + `,"queries":` + queries + more + `}`
}

// targetSteps asks target.resolve for each step of matching, defaults with
// and without a context, scopes, and the arguments it refuses.
var targetSteps = append(slices.Clone(targetSetup), []call{
	{actor, "target.resolve", tr(`["block"]`, `["","shell","SHELL","logs","bg","1","2","block#2","window#1","block#6","nonexistent"," logs ","log","block:zzz","Block:x","foo:bar"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `["block#2~6","block#2~4","block#2~3","block#2~12","block#2~16","block#2~32","block#6~6","window#1~6"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell","logs"]`, `,"context":{"block_id":"block#2"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell"]`, `,"context":{"session_id":"session#2"}`)},
	{actor, "target.resolve", tr(`["window"]`, `["","editor","1","2","3","4","0","01","window#3~6","window#1","block#1"]`, ``)},
	{actor, "target.resolve", tr(`["window"]`, `["","editor","1","2","3"]`, `,"context":{"block_id":"block#2"}`)},
	{actor, "target.resolve", tr(`["window"]`, `["",""]`, `,"context":{"block_id":"block#5"}`)},
	{actor, "target.resolve", tr(`["session"]`, `["","diff","WORK","session#1","block#2","block#6","window#1","1","session#2~6","block#2~6"]`, ``)},
	{actor, "target.resolve", tr(`["session"]`, `["",""]`, `,"context":{"block_id":"block#6","session_id":"session#1"}`)},
	{actor, "target.resolve", tr(`["session","window","block"]`, `["","editor","2","work","diff","logs","block#6"]`, ``)},
	{actor, "target.resolve", tr(`["session","window"]`, `["","editor"]`, `,"context":{"block_id":"block#1"}`)},
	{actor, "target.resolve", tr(`["client"]`, `["","cli","WATCHER","client#actor","client#observer~6","client#stranger"]`, ``)},
	{actor, "target.resolve", tr(`["client"]`, `["","cli"]`, `,"context":{"client_id":"client#stranger"}`)},
	{actor, "target.resolve", tr(`["client"]`, `["","cli","watcher"]`, `,"scope":{"session":"diff"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell","bg"]`, `,"scope":{"session":"work"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell"]`, `,"scope":{"session":"block#6"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell"]`, `,"scope":{"session":"nope"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell"]`, `,"scope":{"window":"editor"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell","bg","logs"]`, `,"scope":{"session":"diff","window":"editor"}`)},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"scope":{"window":"editor"},"context":{"block_id":"block#3"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["shell"]`, `,"scope":{"session":"diff","window":"nope"}`)},
	{actor, "target.resolve", tr(`["window","block"]`, `["editor"]`, `,"scope":{"session":"diff"}`)},
	{actor, "target.resolve", tr(`[]`, `["x"]`, ``)},
	{actor, "target.resolve", tr(`["block","block"]`, `["x"]`, ``)},
	{actor, "target.resolve", tr(`["client","block"]`, `["x"]`, ``)},
	{actor, "target.resolve", tr(`["bogus"]`, `["x"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `[]`, ``)},
	{actor, "target.resolve", tr(`["session"]`, `["x"]`, `,"scope":{}`)},
	{actor, "target.resolve", tr(`["window"]`, `["x"]`, `,"scope":{"window":"1"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["a\tb"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `["x"]`, `,"scope":{"session":"a\nb"}`)},
	{actor, "target.resolve", `{"kinds":["block"]}`},
	{actor, "target.resolve", tr(`["block"]`, `["x"]`, `,"context":{"block_id":"nope","session_id":"nope"}`)},
}...)

// noID is an ID's UUID that nothing has.
const noID = "00000000-0000-7000-8000-000000000000"

// targetSteps2 asks for labels over positions, IDs of things gone and of
// the wrong kind, defaults without a window, and scopes of every form.
var targetSteps2 = append(slices.Clone(targetSetup), []call{
	{actor, "session.set_window_label", `{"session_id":"session#1","window_id":"window#3","label":"1"}`},
	{actor, "target.resolve", tr(`["window"]`, `["1","3","  "]`, `,"context":{"session_id":"session#1"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["block:`+noID+`","block#6","client#actor","session#1"]`, `,"context":{"session_id":"session#1"}`)},
	{actor, "target.resolve", tr(`["client"]`, `["block#1","client:`+noID+`"]`, ``)},
	{actor, "target.resolve", tr(`["session","window"]`, `["block#1","block#1~6","block:`+noID+`"]`, ``)},
	{actor, "target.resolve", tr(`["session","window","block"]`, `["window#1","client#actor"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"context":{"block_id":"block:`+noID+`","session_id":"session#2"}`)},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"context":{"session_id":"session:`+noID+`"}`)},
	{actor, "session.create", `{"label":"empty"}`},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"scope":{"session":"empty"}`)},
	{actor, "target.resolve", tr(`["window"]`, `[""]`, `,"scope":{"session":"empty"}`)},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"scope":{"session":"session#1~4"}`)},
	{actor, "target.resolve", tr(`["block"]`, `[""]`, `,"scope":{"session":"WORK","window":"1"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["bg"]`, `,"scope":{"session":"diff","window":""}`)},
	{actor, "target.resolve", tr(`["block"]`, `["bg"]`, `,"scope":{"session":""}`)},
	{actor, "target.resolve", tr(`["block"]`, `["x"]`, `,"scope":{"session":"diff","window":"block#1"}`)},
	{actor, "session.focus_window", `{"session_id":"session#1","window_id":"window#2"}`},
	{actor, "target.resolve", tr(`["window","block"]`, `["",""]`, `,"context":{"session_id":"session#1"}`)},
	{actor, "session.attach", `{"session_id":"session#2"}`},
	{actor, "session.destroy", `{"session_id":"session#2"}`},
	{actor, "target.resolve", tr(`["block","window","session"]`, `[""]`, ``)},
}...)

// targetSteps3 asks for the reasons of each kind of miss.
var targetSteps3 = append(slices.Clone(targetSetup), []call{
	{actor, "target.resolve", tr(`["session","window","block"]`, `["zzz","client#actor"]`, ``)},
	{actor, "target.resolve", tr(`["window","block"]`, `["zzz","client#actor","session#1"]`, ``)},
	{actor, "target.resolve", tr(`["session","block"]`, `["zzz","client#actor","window#1","block#1~6"]`, ``)},
	{actor, "target.resolve", tr(`["block","session"]`, `["zzz"]`, ``)},
	{actor, "target.resolve", tr(`["window","session"]`, `["zzz","block#1"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `["zzz","window#1"]`, ``)},
	{actor, "target.resolve", tr(`["client"]`, `["","zzz"]`, `,"scope":{"session":"work"}`)},
	{actor, "target.resolve", tr(`["session"]`, `["block#5","block#5~6"]`, ``)},
	{actor, "target.resolve", tr(`["block"]`, `["shell"]`, `,"scope":{"session":"session#1","window":"window#4"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["1"]`, `,"scope":{"session":"diff"}`)},
	{actor, "target.resolve", tr(`["window"]`, `["+1","1.0"," 2"]`, `,"scope":{"session":"diff"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["SHELL"]`, `,"scope":{"session":"Diff"}`)},
	{actor, "target.resolve", tr(`["window"]`, `["Window window#3~8"]`, `,"scope":{"session":"diff"}`)},
}...)

// tc is target.complete's arguments.
func tc(kinds, prefix, more string) string {
	return `{"kinds":` + kinds + `,"prefix":"` + prefix + `"` + more + `}`
}

// targetSteps4 asks target.complete for each form, and target.resolve for the
// end of an ID, a default label and a window scope across sessions.
var targetSteps4 = append(slices.Clone(targetSetup), []call{
	{actor, "target.resolve", tr(`["window"]`, `["Window window#3~8","window#3~8","WINDOW#3~6"]`, `,"scope":{"session":"diff"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["","shell"]`, `,"scope":{"window":"2"}`)},
	{actor, "target.resolve", tr(`["block"]`, `["block#1~6"]`, `,"scope":{"window":"window#4"}`)},
	{actor, "target.complete", tc(`["block"]`, ``, ``)},
	{actor, "target.complete", tc(`["block"]`, `s`, `,"context":{"block_id":"block#1"}`)},
	{actor, "target.complete", tc(`["window","block"]`, ``, `,"context":{"session_id":"session#1"}`)},
	{actor, "target.complete", tc(`["session"]`, ``, ``)},
	{actor, "target.complete", tc(`["session","window"]`, `EDI`, ``)},
	{actor, "target.complete", tc(`["client"]`, ``, ``)},
	{actor, "target.complete", tc(`["client"]`, `w`, `,"scope":{"session":"work"}`)},
	{actor, "target.complete", tc(`["block"]`, ` L `, `,"scope":{"session":"diff","window":"editor"}`)},
	{actor, "target.complete", tc(`["block"]`, `block#2~6`, ``)},
	{actor, "target.complete", tc(`["block"]`, `x`, `,"scope":{"session":"nope"}`)},
	{actor, "target.complete", tc(`["block"]`, `a\tb`, ``)},
	{actor, "target.complete", tc(`["session"]`, ``, `,"scope":{}`)},
	{actor, "target.complete", `{"kinds":["block"]}`},
	{actor, "target.complete", tc(`[]`, ``, ``)},
	{actor, "target.complete", tc(`["window"]`, ``, `,"scope":{"window":"1"}`)},
	{actor, "target.complete", tc(`["session"]`, `block#1~6`, ``)},
}...)

// TestConfigAtStart checks that a server loads its configuration file as
// it starts, as Rex's does: its first load, with what it found wrong.
func TestConfigAtStart(t *testing.T) {
	// given
	// ... a configuration file that stops with an error, and a throwaway
	// Rex and a GoRex server each started with it
	testHome(t)
	path := filepath.Join(testDir(t), "init.lua")
	writeFile(t, path, "print(\"started\")\nerror(\"at start\")\n")
	theirs, err := dialSocket(socketIn(startRex(t, "--config", path)))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	o := DefaultOptions(testDir(t))
	o.Config = path
	ours, _ := serveWith(t, o)
	defer ours.Shutdown()

	// when
	// ... each is asked for its keymap and status
	loaded := func(c *Client) any {
		var km, st map[string]any
		must(t, c, "client.keymap", map[string]any{"server_actions": "none"}, &km)
		must(t, c, "server.status", map[string]any{}, &st)
		return []any{normaliseKeymap(km), st["config"]}
	}
	rex, gorex := loaded(theirs), loaded(ours)

	// then
	// ... each loaded the file once and reports the same
	if d := differences("", rex, gorex); len(d) > 0 || !strings.Contains(fmt.Sprint(rex), "at start") {
		t.Errorf("Rex %v\nGoRex %v\n%s", rex, gorex, strings.Join(d, "\n"))
	}
}
