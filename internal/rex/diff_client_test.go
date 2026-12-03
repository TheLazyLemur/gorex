//go:build darwin || linux

package rex

// clientScenarios are the differential test's scenarios of the client.*
// methods, the stranger playing an app that answers.
var clientScenarios = []scenario{
	{"client.perform", performSteps},
	{"client.perform refusals", performRefusals},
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
