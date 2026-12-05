//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"gorex/internal/keys"
	"gorex/internal/rexlua"

	"go.mitchellh.com/libghostty"
)

// client.action performs an action as the calling client: a block's
// action or method, named after its creator, or one the configuration
// file defines. client.key gives a key to the Lua functions bound to it,
// then to a block.

type actionIn struct {
	Action    string          `json:"action" jsonschema:"The action's full name: one the configuration file defines, as dev_layout, or a block's action or method, as com.superlogical.terminal.reset."`
	Args      json.RawMessage `json:"args,omitempty" jsonschema:"The action's arguments, as an object; left out when there are none, and always for a block action."`
	Origin    string          `json:"origin,omitempty" jsonschema:"What caused the request: key, palette or api, the default."`
	SessionID string          `json:"session_id,omitempty" jsonschema:"The session the action is for; a block's action needs it."`
	BlockID   string          `json:"block_id,omitempty" jsonschema:"The block the action is for, the session's focused one when left out."`
	Servers   []actionServer  `json:"servers,omitempty" jsonschema:"The other servers this client is connected to, which a configuration file action may call."`
	Server    string          `json:"server,omitempty" jsonschema:"The server of servers that holds session_id and block_id; left out for this one."`
}

type actionServer struct {
	Name string `json:"name" jsonschema:"The name an action calls the server by, unique and not empty."`
	ID   string `json:"id" jsonschema:"What the client knows the server by, not empty, given back in client_call_requested."`
}

type actionOut struct {
	Result        json.RawMessage `json:"result,omitempty" jsonschema:"The block method's result, or what the configuration file action returned."`
	ClientActions []queuedAction  `json:"client_actions" jsonschema:"The client actions the configuration file action queued for this client, in order."`
	OrderedAfter  string          `json:"ordered_after,omitempty" jsonschema:"The id of the request in order this connection ran before this one, left out when there was none."`
}

type queuedAction struct {
	Action string          `json:"action" jsonschema:"The client action to perform; one the client does not know is ignored."`
	Args   json.RawMessage `json:"args,omitempty" jsonschema:"Its arguments, as an object; left out when there are none."`
}

type clientKeyIn struct {
	SessionID string   `json:"session_id" jsonschema:"The session the key is typed in."`
	Key       keyEvent `json:"key" jsonschema:"The key, as the keyboard gave it."`
	BlockID   string   `json:"block_id,omitempty" jsonschema:"The block the key goes to, the session's focused one when left out."`
	Prefix    []string `json:"prefix,omitempty" jsonschema:"The keys pressed before key, in order, when key ends a sequence."`
}

type clientKeyOut struct {
	Handled bool `json:"handled" jsonschema:"Whether a Lua function took the key, so that no block got it."`
}

// keyName is a key by its place on the keyboard, and keyAction what
// happened to it.
type (
	keyName   string
	keyAction string
)

// keyNames are the names of the keys libghostty knows.
func keyNames() []any {
	var out []any
	seen := map[string]bool{}
	for k := libghostty.Key(0); k < 1024; k++ {
		if name := k.String(); !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// ordered are the methods a connection runs in the order they came,
// whose last one before it a client.action names in ordered_after.
var ordered = map[string]bool{}

func init() {
	for _, m := range strings.Fields(`block.close block.event client.action client.key client.undo_close focus_history.reverse
		session.close_layer session.close_window session.detach_block session.disown_block session.float_block session.focus_block
		session.focus_direction session.focus_next_pane session.focus_next_window session.focus_previous_pane
		session.focus_previous_window session.focus_window session.move_block session.move_window session.new_layer
		session.new_split session.new_window session.own_block session.set_layer_state session.swap_blocks
		session.transfer_window session.zoom_block`) {
		ordered[m] = true
	}
}

func actionMethods() []*method {
	return []*method{
		def("client.action", "Perform a block's action or method, or one the configuration file defines, as this client.", (*Server).clientAction).
			example(actionIn{Action: "com.superlogical.terminal.reset", Origin: "key", SessionID: exSession}, actionOut{Result: json.RawMessage(`{}`), ClientActions: []queuedAction{}, OrderedAfter: "key-41"}).
			note("A name without a dot is an action the configuration file defines; one with a dot, a block's action or method under its creator's name. client.keymap lists them. The client's own actions, as pane.split, are not the server's: they and names the server does not know fail with not_found.",
				"A block action takes no arguments: a request for one with args fails with bad_request. A block method takes its arguments from args, none counting as {}; args that are not an object fail with bad_request.",
				"A block action or method needs session_id, else it fails with bad_request; it runs on block_id, or the session's focused block, failing with conflict when the session has none, with not_found for a block not in the session, and with conflict for a block of another creator.",
				"The connection must be attached to session_id, but when server is set.",
				"origin script fails with bad_request; another origin counts as api.",
				"Each of servers needs a unique, non-empty name and a non-empty id, and server must name one, else the call fails with bad_request. With server set, a name with a dot fails with bad_request: a block's action runs on the server of the block.",
				"client.action runs in order with client.key, block.event and the methods that change the focus or the layout; ordered_after names the request of those this connection ran before it.",
				"An action of the configuration file may leave out session_id, and then has none in ctx, nor do its calls; with session_id, ctx has block_id or the session's focused block. Its calls run as this client. It may run for 30 seconds, else the call fails with timeout; one that raises an error fails with internal and where it happened, as init.lua:4: and what. The client actions it queued with rex.client.queue come back in client_actions, in order."),
		def("client.key", "Send a key to a block, the Lua functions bound to it having the first chance at it.", (*Server).clientKey).
			example(clientKeyIn{SessionID: exSession, Key: keyEvent{Key: "key_g", Mods: "ctrl", UnshiftedCodepoint: 103, Action: "press"}}, clientKeyOut{}).
			note("The connection must be attached to session_id.",
				"The key goes to block_id, or to the session's focused block, read before any Lua function runs; with no focused block it goes nowhere, and the call succeeds.",
				"A key that ends a sequence comes with the keys before it in prefix, as [\"ctrl+b\"]; they never reach the block. One the server cannot read fails with bad_request.",
				"A block_id not in the session fails with not_found, unless a function takes the key.",
				"Only a key bound to a Lua function, pressed or repeating, reaches Lua: the functions the configuration file bound to it, the latest first, each called as fn(ctx, ev) until one returns true. A function that raises an error, or runs for more than 5 seconds, fails the call with internal, and the key goes nowhere.",
				"A key goes to the functions bound to it as the keyboard's layout spells it, as ctrl+a, and as bound by its place, as ctrl+[KeyA]; ev gives both, as keybinding and physical_keybinding."),
	}
}

// focused returns the session's focused block, empty when it has none,
// under the server's lock.
func (rs *rsession) focused() string {
	if w := rs.window(rs.model.Active); w != nil {
		return w.Focus
	}
	return ""
}

func (s *Server) clientAction(c *ctrl, in actionIn) (actionOut, error) {
	if in.Action == "" {
		return actionOut{}, apiErr(CodeBadRequest, "action is required")
	}
	names := map[string]bool{}
	for i, sv := range in.Servers {
		switch {
		case sv.Name == "":
			return actionOut{}, apiErr(CodeBadRequest, "servers[%d] has no name", i)
		case sv.ID == "":
			return actionOut{}, apiErr(CodeBadRequest, "servers[%d] has no id", i)
		case names[sv.Name]:
			return actionOut{}, apiErr(CodeBadRequest, "server %q is listed more than once", sv.Name)
		}
		names[sv.Name] = true
	}
	switch {
	case in.Server != "" && !names[in.Server]:
		return actionOut{}, apiErr(CodeBadRequest, "server %q is not in servers", in.Server)
	case in.Origin == "script":
		return actionOut{}, apiErr(CodeBadRequest, "origin script is for actions rex.invoke calls")
	}
	if string(in.Args) == "null" {
		in.Args = nil
	}
	if in.Args != nil && in.Args[0] != '{' {
		return actionOut{}, apiErr(CodeBadRequest, "args must be a JSON object")
	}
	dot := strings.LastIndexByte(in.Action, '.')
	switch {
	case dot < 0:
		return s.configAction(c, in)
	case in.Server != "":
		return actionOut{}, apiErr(CodeBadRequest, "block action %q runs on the server of its block, not for a session on server %q", in.Action, in.Server)
	}
	crName, short := in.Action[:dot], in.Action[dot+1:]
	var cr *blockCreator
	for _, x := range creators {
		if x.name == crName {
			cr = x
		}
	}
	if cr == nil {
		return actionOut{}, apiErr(CodeNotFound, "no block type is named %q, so the server cannot perform %q; a client performs its own actions", crName, in.Action)
	}
	_, isAction := cr.action(short)
	if cr.methods[short] == nil {
		return actionOut{}, apiErr(CodeNotFound, "block type %q has no action or method %q", crName, short)
	}
	if in.SessionID == "" {
		return actionOut{}, apiErr(CodeBadRequest, "session_id is required for block action %q", in.Action)
	}
	if isAction && in.Args != nil {
		return actionOut{}, apiErr(CodeBadRequest, "action %q takes no arguments: send no args", in.Action)
	}
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return actionOut{}, err
	}
	block := in.BlockID
	if block == "" {
		block = rs.focused()
	}
	b, has := s.blocks[block], rs.hasBlock(block)
	after := ""
	if c.conn != nil {
		after = c.conn.orderedAfter
	}
	s.mu.Unlock()
	switch {
	case block == "":
		return actionOut{}, apiErr(CodeConflict, "the session has no focused block")
	case b == nil || !has:
		return actionOut{}, apiErr(CodeNotFound, "block not found: %s", block)
	case b.creator != cr:
		return actionOut{}, apiErr(CodeConflict, "action %q is for %s blocks, but block %s is a %s block", in.Action, cr.name, block, b.creator.name)
	}
	out, err := s.callBlock(c, in.SessionID, block, cr, short, in.Args)
	if err != nil {
		return actionOut{}, err
	}
	return actionOut{Result: out, ClientActions: []queuedAction{}, OrderedAfter: after}, nil
}

// action returns a creator's block action of a short name.
func (c *blockCreator) action(name string) (clientAction, bool) {
	for _, a := range c.actions {
		if a.Name == name {
			return a, true
		}
	}
	return clientAction{}, false
}

func (s *Server) clientKey(c *ctrl, in clientKeyIn) (clientKeyOut, error) {
	prefix := make([]string, len(in.Prefix))
	for i, k := range in.Prefix {
		spelt, err := keys.Parse(k)
		if err != nil {
			return clientKeyOut{}, apiErr(CodeBadRequest, "prefix[%d] %q is not a key the server can read: %v", i, k, err)
		}
		prefix[i] = spelt
	}
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return clientKeyOut{}, err
	}
	block := in.BlockID
	if block == "" {
		block = rs.focused()
	}
	// A client's scripts, a layer above the configuration file, have the
	// key first.
	var fns []*rexlua.Runtime
	var hosts []rexlua.Host
	if c.scripts != nil && c.scripts.Lua != nil {
		fns, hosts = append(fns, c.scripts.Lua), append(hosts, clientHost{luaHost{s, c}})
	}
	if s.keyConfig != nil && s.keyConfig.Lua != nil {
		fns, hosts = append(fns, s.keyConfig.Lua), append(hosts, luaHost{s, c})
	}
	s.mu.Unlock()
	for i, rt := range fns {
		if in.Key.Action == "release" {
			break
		}
		handled, err := pressKey(rt, in, prefix, block, hosts[i])
		if err != nil || handled {
			return clientKeyOut{Handled: handled}, err
		}
	}
	if block == "" {
		return clientKeyOut{}, nil
	}
	key, _ := json.Marshal(in.Key)
	if _, err := s.blockEvent(c, blockEventIn{SessionID: in.SessionID, BlockID: block, Event: inputEvent{Type: "key", Payload: key}}); err != nil {
		return clientKeyOut{}, err
	}
	return clientKeyOut{}, nil
}

// pressKey gives a key, after prefix, to the functions the configuration
// file bound to it, for 5 seconds at most, and reports whether one took
// it. They are called as fn(ctx, ev): ctx names the session and the block
// the key goes to, and ev is the key, with how a binding spells it, as
// the keyboard's layout types it and by its place.
func pressKey(fns *rexlua.Runtime, in clientKeyIn, prefix []string, block string, host rexlua.Host) (bool, error) {
	var mods []string
	for _, m := range strings.Split(in.Key.Mods, "+") {
		if m == "super" {
			m = "cmd"
		}
		mods = append(mods, m)
	}
	layout, place := keys.Pressed(mods, string(in.Key.Key), rune(in.Key.UnshiftedCodepoint))
	var seqs [][]string
	for _, k := range []string{layout, place} {
		if k != "" {
			seqs = append(seqs, append(slices.Clone(prefix), k))
		}
	}
	payload, _ := json.Marshal(in.Key)
	ev := map[string]any{}
	json.Unmarshal(payload, &ev)
	ev["type"], ev["source"], ev["session_id"], ev["payload"] = "key", "input", in.SessionID, json.RawMessage(payload)
	ev["keybinding"], ev["physical_keybinding"] = layout, place
	ctx := map[string]any{"session_id": in.SessionID}
	if block != "" {
		ev["block_id"], ctx["block_id"] = block, block
	}
	if len(prefix) > 0 {
		ev["prefix"] = prefix
	}
	evJSON, _ := json.Marshal(ev)
	ctxJSON, _ := json.Marshal(ctx)
	deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	handled, err := fns.Press(deadline, seqs, ctxJSON, evJSON, host, rexlua.Scope{SessionID: in.SessionID, BlockID: block})
	if err != nil {
		return false, apiErr(CodeInternal, "a function bound to the key failed: %v", err)
	}
	return handled, nil
}
