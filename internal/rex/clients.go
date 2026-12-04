//go:build darwin || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"gorex/internal/rexlua"
	"slices"
	"strings"
	"time"
	"unicode"
)

type setClientLabelIn struct {
	Label string `json:"label" jsonschema:"The new label, trimmed of spaces; empty, it removes the label."`
	// raw is the request as sent, for the checks the decoder cannot make.
	raw json.RawMessage
}

func (in *setClientLabelIn) UnmarshalJSON(b []byte) error {
	type plain setClientLabelIn
	in.raw = b
	return json.Unmarshal(b, (*plain)(in))
}

type clientListIn struct {
	SessionID string   `json:"session_id,omitempty" jsonschema:"Only the clients attached to this session."`
	Kinds     []string `json:"kinds,omitempty" jsonschema:"Only the clients of these kinds."`
}

type clientListOut struct {
	Clients []listedClient `json:"clients" jsonschema:"The clients, in the order they connected."`
}

type listedClient struct {
	ClientID         string     `json:"client_id" jsonschema:"The client."`
	Info             clientInfo `json:"info,omitzero" jsonschema:"What the client says of itself, left out when it said nothing."`
	Principal        principal  `json:"principal" jsonschema:"Who the client is, as the server found when it connected."`
	ConnectedAt      time.Time  `json:"connected_at" jsonschema:"When the client connected first."`
	ConnectionState  string     `json:"connection_state,omitempty" jsonschema:"connected, or lost while a dropped client may still reconnect."`
	ConnectionLostAt *time.Time `json:"connection_lost_at,omitempty" jsonschema:"When the connection dropped, while connection_state is lost."`
	SessionIDs       []string   `json:"session_ids,omitempty" jsonschema:"The sessions the client attached to, sorted."`
}

type principal struct {
	Kind       string   `json:"kind" jsonschema:"How the server identified the client, such as peer for a Unix socket's credentials."`
	Transport  string   `json:"transport" jsonschema:"How the client reached the server, such as unix."`
	Display    string   `json:"display" jsonschema:"A name of the client for people to read."`
	RemoteAddr string   `json:"remote_addr,omitempty" jsonschema:"The client's network address, when it has one."`
	UID        *int     `json:"uid,omitempty" jsonschema:"The client's Unix user ID."`
	GID        *int     `json:"gid,omitempty" jsonschema:"The client's Unix group ID."`
	PID        *int     `json:"pid,omitempty" jsonschema:"The client's process ID as it connected."`
	SID        string   `json:"sid,omitempty" jsonschema:"The client's Windows security identifier."`
	UserID     string   `json:"user_id,omitempty" jsonschema:"The Tailscale user that owns the client's device."`
	LoginName  string   `json:"login_name,omitempty" jsonschema:"The client's Tailscale login name."`
	Node       string   `json:"node,omitempty" jsonschema:"The client's Tailscale device."`
	Tags       []string `json:"tags,omitempty" jsonschema:"The Tailscale tags of the client's device."`
	Path       []string `json:"path,omitempty" jsonschema:"The way the client came to the server."`
}

func clientMethods() []*method {
	return []*method{
		def("client.set_label", "Set the label of the connection's client.", (*Server).clientSetLabel).readsOnly().
			example(setClientLabelIn{Label: "studio"}, struct{}{}).
			note("The label is the caller's own: a request with a client_id fails with bad_request.",
				"It is trimmed of spaces; one of only spaces removes the label. Labels need not be unique.",
				"A label of more than 64 bytes, not UTF-8, or with a control character fails with bad_request, the message naming the rule."),
		def("client.list", "List the connected clients.", (*Server).clientList).readsOnly().
			example(clientListIn{}, clientListOut{Clients: []listedClient{{ClientID: "client:<uuid>", Principal: examplePrincipal(), ConnectionState: "connected"}}}).
			note("session_id keeps the clients attached to that session with session.attach.",
				"kinds keeps the clients that said they are of one of those kinds; a client that said none matches no kind."),
	}
}

func (s *Server) clientSetLabel(c *ctrl, in setClientLabelIn) (struct{}, error) {
	// The JSON decoder swaps a lone surrogate escape for U+FFFD, so the
	// check is of the request itself; bytes that are not UTF-8 close the
	// connection before they reach a method.
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
	if _, ok := fields["client_id"]; ok {
		return struct{}{}, apiErr(CodeBadRequest, "a client labels only itself: send no client_id")
	}
	// A U+FFFD the request did not spell, as bytes or as �, is the
	// decoder's swap for a lone surrogate escape.
	spelled := bytes.Count(in.raw, []byte("�")) + bytes.Count(bytes.ToLower(in.raw), []byte(`�`))
	if strings.Count(in.Label, "�") > spelled {
		return struct{}{}, apiErr(CodeBadRequest, "a label must be valid UTF-8")
	}
	label := strings.TrimSpace(in.Label)
	if err := checkClientLabel(label); err != nil {
		return struct{}{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.label != label {
		c.label = label
		s.clientChanged(c)
	}
	return struct{}{}, nil
}

// checkClientLabel checks a client's label, trimmed of spaces, against
// Rex's rules.
func checkClientLabel(label string) error {
	switch {
	case len(label) > 64:
		return apiErr(CodeBadRequest, "a client's label has at most 64 bytes")
	case strings.IndexFunc(label, unicode.IsControl) >= 0:
		return apiErr(CodeBadRequest, "a client's label has no control characters")
	}
	return nil
}

func (s *Server) clientList(_ *ctrl, in clientListIn) (clientListOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.SessionID != "" {
		if _, err := s.rsession(in.SessionID); err != nil {
			return clientListOut{}, err
		}
	}
	all := make([]*ctrl, 0, len(s.ctrls))
	for c := range s.ctrls {
		_, attached := c.sessions[in.SessionID]
		if (in.SessionID == "" || attached) && (len(in.Kinds) == 0 || c.info.Kind != "" && slices.Contains(in.Kinds, c.info.Kind)) {
			all = append(all, c)
		}
	}
	slices.SortFunc(all, func(a, b *ctrl) int { return a.seq - b.seq })
	out := clientListOut{Clients: make([]listedClient, len(all))}
	for i, c := range all {
		out.Clients[i] = c.listed()
	}
	return out, nil
}

// listed describes a client as client.list does, under the server's lock.
func (c *ctrl) listed() listedClient {
	var sessions []string
	for id := range c.sessions {
		sessions = append(sessions, id)
	}
	slices.Sort(sessions)
	info := c.info
	info.Label = c.label
	l := listedClient{ClientID: c.id, Info: info, Principal: c.principal, ConnectedAt: c.connected, ConnectionState: "connected", SessionIDs: sessions}
	if c.conn == nil {
		lost := c.lostAt
		l.ConnectionState, l.ConnectionLostAt = "lost", &lost
	}
	return l
}

// local reports whether the client reached the server over its local
// socket or pipe.
func (p principal) local() bool { return p.Transport == "unix" || p.Transport == "named_pipe" }

// examplePrincipal is a client of the local socket, for the examples.
func examplePrincipal() principal {
	uid, gid := 501, 20
	return principal{Kind: "peer", Transport: "unix", Display: "uid 501", UID: &uid, GID: &gid}
}

type setScriptIn struct {
	Scripts []luaScript `json:"scripts" jsonschema:"Every Lua source to load, run in order, in place of those loaded before; an empty list unloads them."`
	// raw is the request as sent, for the fields the decoder cannot
	// check.
	raw json.RawMessage
}

func (in *setScriptIn) UnmarshalJSON(b []byte) error {
	type plain setScriptIn
	in.raw = b
	return json.Unmarshal(b, (*plain)(in))
}

type luaScript struct {
	Name   string `json:"name,omitempty" jsonschema:"A file name for messages and diagnostics, as init.lua."`
	Source string `json:"source" jsonschema:"The Lua code."`
}

type setScriptOut struct {
	Bindings    []string     `json:"bindings,omitempty" jsonschema:"The single keys the scripts bind to Lua functions, which alone reach them through client.key."`
	AllKeys     bool         `json:"all_keys,omitempty" jsonschema:"Never sent: an older server sent true to have every key sent to client.key."`
	Diagnostics []diagnostic `json:"diagnostics,omitempty" jsonschema:"What is wrong in the scripts, for people to read; the server skips what it cannot do and loads the rest."`
}

type undoCloseOut struct {
	SessionID string `json:"session_id,omitempty" jsonschema:"The session of what came back, or the session that came back."`
	WindowID  string `json:"window_id,omitempty" jsonschema:"The window of the reopened block, or the reopened window: its session's active one."`
	BlockID   string `json:"block_id,omitempty" jsonschema:"The reopened block, or the focused block of what came back."`
}

// laterClientMethods are client.set_script, a client's Lua scripts, and
// client.undo_close, whose closes that can be undone come with phase 4:
// until then it takes Rex's arguments and refuses what Rex refuses.
func laterClientMethods() []*method {
	return []*method{
		def("client.set_script", "Load this client's Lua scripts, in place of those it loaded before.", (*Server).clientSetScript).readsOnly().
			example(setScriptIn{Scripts: []luaScript{{Name: "init.lua", Source: "rex.bind(\"ctrl+g\", function(ctx, ev)\n  return true\nend)"}}},
				setScriptOut{Bindings: []string{"ctrl+g"}}).
			note("The scripts are the client's own and apply in every session it attaches to: a request with session_id or client_id fails with bad_request, as does one without scripts or with a script without source.",
				"A script that does not parse, raises an error, or runs for more than 5 seconds as it loads fails the call with bad_request, and the scripts loaded before stay.",
				"Loading scripts changes the client's keymap without keymap_changed: call client.keymap again.",
				"The scripts run in the server, in one Lua state, without print, require, io, os or what else reaches files, programs or Lua itself; rex.exec, the timers and rex.args are not theirs. Their calls run as this client, in the session a key or an event is for.",
				"What they bind is a layer of this client's keymap above the configuration file's; a key sent to client.key reaches the functions they bound before the configuration file's. Their rex.on handlers run, in turn, for the events of the sessions the client attached to.",
				"The actions they define run nowhere: rex.invoke reaches none of them, nor the configuration file's."),
		undoClose(),
	}
}

// clientSetScript loads a client's scripts in place of those before, or
// leaves those when the new ones fail to load.
func (s *Server) clientSetScript(c *ctrl, in setScriptIn) (setScriptOut, error) {
	var fields map[string]json.RawMessage
	json.Unmarshal(in.raw, &fields)
	for _, f := range []string{"session_id", "client_id"} {
		if _, ok := fields[f]; ok {
			return setScriptOut{}, apiErr(CodeBadRequest, "%s is not accepted: a client's scripts apply in every session it attaches to", f)
		}
	}
	if in.Scripts == nil {
		return setScriptOut{}, apiErr(CodeBadRequest, "scripts is required, as a list")
	}
	var scripts []map[string]json.RawMessage
	json.Unmarshal(fields["scripts"], &scripts)
	for i, sc := range scripts {
		if _, ok := sc["source"]; !ok {
			return setScriptOut{}, apiErr(CodeBadRequest, "scripts[%d].source is required", i)
		}
	}
	var loaded *rexlua.Config
	if len(in.Scripts) > 0 {
		sources := make([]rexlua.Source, len(in.Scripts))
		for i, sc := range in.Scripts {
			sources[i] = rexlua.Source{Name: sc.Name, Source: sc.Source}
		}
		var err error
		if loaded, err = rexlua.LoadScripts(sources, clientHost{luaHost{s, c}}); err != nil {
			return setScriptOut{}, apiErr(CodeBadRequest, "the scripts did not load, so those loaded before stay: %v", err)
		}
	}
	s.mu.Lock()
	old := c.scripts
	c.scripts = loaded
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if loaded == nil {
		return setScriptOut{}, nil
	}
	out := setScriptOut{Bindings: loaded.Keys()}
	for _, d := range loaded.Diagnostics {
		out.Diagnostics = append(out.Diagnostics, diagnostic(d))
	}
	return out, nil
}

// undoClose is client.undo_close, which takes no arguments and refuses
// a client_id.
//
// shortcut: no close can be undone until phase 4 keeps what an undoable
// close takes away.
func undoClose() *method {
	m := def("client.undo_close", "Reopen the pane, window or session this client closed last, when it can still be undone.",
		func(*Server, *ctrl, struct{}) (undoCloseOut, error) {
			return undoCloseOut{}, apiErr(CodeNotFound, "nothing to undo")
		}).
		example(struct{}{}, undoCloseOut{SessionID: exSession, WindowID: exWindow, BlockID: exBlock}).
		note("Each call reopens the caller's newest close that can still be undone, in any session; there is no redo. Only a close that asked with undoable can be.",
			"With nothing left to reopen the call fails with not_found; a request with client_id with bad_request.",
			"GoRex keeps no close to undo until phase 4, so the call always fails with not_found.")
	run := m.run
	m.run = func(s *Server, c *ctrl, params json.RawMessage) (any, error) {
		var fields map[string]json.RawMessage
		json.Unmarshal(params, &fields)
		if _, ok := fields["client_id"]; ok {
			return nil, apiErr(CodeBadRequest, "client_id is not accepted: a client undoes only its own closes")
		}
		return run(s, c, params)
	}
	return m
}
