//go:build darwin || freebsd || linux || windows

package rex

// reconnectScenario is story 85's server half: a client whose connection
// drops stays attached, lost, its blocks passing on, and comes back with
// its reconnect token, as Rex's does.
var reconnectScenario = scenario{"a dropped client reconnects", []call{
	{actor, "conn.open", `{}`},
	{extra, "session.attach", `{"session_id":"session#1"}`},
	{extra, "session.new_window", `{"session_id":"session#1","layout":` + sh + `}`},
	{actor, "session.own_block", `{"session_id":"session#1","block_ids":["block#1"],"mode":"request"}`},
	{actor, "conn.drop", `{}`},
	{actor, "session.list_clients", `{"session_id":"session#1"}`},
	{actor, "session.describe_block", `{"session_id":"session#1","block_id":"block#1"}`},
	{actor, "conn.resume", `{}`},
	{actor, "session.list_clients", `{"session_id":"session#1"}`},
	{extra, "session.describe_block", `{"session_id":"session#1","block_id":"block#1"}`},
}}

func init() { scenarios = append(scenarios, reconnectScenario) }
