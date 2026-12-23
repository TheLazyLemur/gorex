//go:build darwin || freebsd || linux || windows

package rex

import "testing"

// adminCases are unit 2.4's cases: api, actions, server status, start and
// logs where a server runs, config reload and keymap.
func adminCases() []cliCase {
	// acts has c take a label and offer actions, which actions -C lists.
	var me string
	acts := func(t *testing.T, c *Client) {
		me = c.ID
		must(t, c, "client.set_label", map[string]any{"label": "actor"}, nil)
		must(t, c, "client.keymap", map[string]any{"actions": []map[string]any{
			{"name": "pane.split", "kind": "client", "title": "Split Pane", "args": map[string]any{"type": "object", "properties": map[string]any{"n": map[string]any{"type": "integer"}, "dir": map[string]any{}}, "required": []string{"n"}}},
			{"name": "tab.new", "kind": "client", "title": "New Tab <&>"},
			{"name": "x", "args": map[string]any{"type": "string"}},
		}}, nil)
	}
	return []cliCase{
		// api
		{args: []string{"api", "list"}},
		{args: []string{"api", "list", "-q"}},
		{args: []string{"api", "ls", "--json"}},
		{args: []string{"api", "list", "--json", "--quiet"}},
		{args: []string{"api", "list", "x"}},
		{args: []string{"api", "describe", "session.list"}},
		{args: []string{"api", "describe", "session.create"}},
		{args: []string{"api", "describe", "help.all"}},
		{args: []string{"api", "describe", "com.superlogical.terminal.format"}},
		{args: []string{"api", "describe", "com.superlogical.terminal.write", "--json"}},
		{args: []string{"api", "describe", "--json", "session.list"}},
		{args: []string{"api", "describe", "--json", "server.stop"}},
		{args: []string{"api", "describe", "server.stop"}},
		{args: []string{"api", "describe", "write"}},
		{args: []string{"api", "describe", "nosuch"}},
		{args: []string{"api", "describe"}},
		{args: []string{"api", "describe", "a", "b"}},
		{args: []string{"api", "call", "server.version"}},
		{args: []string{"api", "call", "session.list"}},
		{args: []string{"api", "call", "session.list", "{}"}},
		{args: []string{"api", "call", "session.list", "-s", "abc"}},
		{args: []string{"api", "call", "session.view", "-s", "abc"}},
		{args: []string{"api", "call", "-s", "abc", "session.view", `{"session_id":"session:00000000-0000-0000-0000-000000000000"}`}},
		{args: []string{"api", "call", "session.view", "-s", "a"}},
		{args: []string{"api", "call", "session.view", "-s", "nosuch"}},
		{args: []string{"api", "call", "session.view"}},
		{args: []string{"api", "call", "session.view", `{"session_id":"session:00000000-0000-0000-0000-000000000000"}`}},
		{args: []string{"api", "call", "session.view", `{"session_id":5}`}},
		{args: []string{"api", "call", "session.view", `{"session_id":"x"}`}},
		{args: []string{"api", "call", "session.view", "-s", "abc", `{"session_id":"x"}`}},
		{args: []string{"api", "call", "nosuch.method"}},
		{args: []string{"api", "call", "session.list", "notjson"}},
		{args: []string{"api", "call", "session.list", "[1]"}},
		{args: []string{"api", "call", "session.list", ""}},
		{args: []string{"api", "call", "session.list", "-"}},
		{args: []string{"api", "call", "session.list", "-"}, stdin: `{}`},
		{args: []string{"api", "call", "session.list", "@/nonexistent"}},
		{args: []string{"api", "call"}},
		{args: []string{"api", "call", "a", "b", "c"}},
		{args: []string{"api"}, exitOnly: true},

		// actions
		{args: []string{"actions"}},
		{args: []string{"actions", "--json"}},
		{args: []string{"actions", "x"}},
		{args: []string{"-C", "actor", "actions"}, setup: acts},
		{args: []string{"-C", "actor", "actions", "--json"}},
		{args: []string{"actions"}, env: func() []string { return []string{"REX_CLIENT=" + me} }},
		{args: []string{"-C", "nosuch", "actions"}},

		// server status
		{args: []string{"server", "status"}},
		{args: []string{"server", "status", "--json"}},
		{args: []string{"server", "status", "x"}},
		{args: []string{"whoami"}},
		{args: []string{"whoami", "--json"}},
		// the device policy, as Rex 1.0.2-preview.2's reads it (#244):
		// none on a test machine
		{args: []string{"server", "device-policy"}},
		{args: []string{"server", "device-policy", "--json"}},
		{args: []string{"server", "device-policy", "x"}},
		{args: []string{"server", "start"}},
		{args: []string{"server", "start", "--json"}},
		{args: []string{"server", "start", "--env", "FOO=1"}},
		{args: []string{"server", "logs"}},

		// config reload, keymap
		{args: []string{"config", "reload"}},
		{args: []string{"config", "reload", "--json"}},
		{args: []string{"config", "reload", "x"}},
		{args: []string{"config"}, exitOnly: true},
		{args: []string{"keymap"}},
		{args: []string{"keymap", "--json"}},
		{args: []string{"keymap", "--request", "testdata/keymap-request.json"}},
		{args: []string{"keymap", "--request", "testdata/keymap-request.json", "--json"}},
		{args: []string{"keymap", "--request", "-"}, stdin: `{"defaults": [{"name": "d", "bindings": [{"keys": ["f1"], "action": "x", "args": [1, 2]}]}]}`},
		{args: []string{"keymap", "--request", "-"}},
		{args: []string{"keymap", "--request", "/nonexistent"}},
		{args: []string{"keymap", "--request", "testdata/not-json.txt"}},
		{args: []string{"keymap", "x"}},
	}
}

// noServerAdminCases are unit 2.4's commands where no server listens.
var noServerAdminCases = []cliCase{
	{args: []string{"api", "list"}},
	{args: []string{"api", "call", "server.version"}},
	{args: []string{"api", "call", "session.list", "notjson"}},
	{args: []string{"actions"}},
	{args: []string{"server", "status"}},
	{args: []string{"config", "reload"}},
	{args: []string{"keymap"}},
	{args: []string{"keymap", "--request", "/nonexistent"}},
}
