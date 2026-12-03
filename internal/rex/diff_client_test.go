//go:build darwin || linux

package rex

// clientScenarios are the differential test's scenarios of the client.*
// methods, the stranger playing an app that answers.
var clientScenarios = []scenario{
	{"client.perform", performSteps},
	{"client.perform refusals", performRefusals},
	{"client.keymap", keymapSteps},
	{"client.keymap declared actions", declaredSteps},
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
