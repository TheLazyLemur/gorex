//go:build darwin || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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

type clientInfo struct {
	Kind     string `json:"kind,omitempty" jsonschema:"The kind of client, such as app or cli."`
	Platform string `json:"platform,omitempty" jsonschema:"The client's platform."`
	Name     string `json:"name,omitempty" jsonschema:"The client's name."`
	Version  string `json:"version,omitempty" jsonschema:"The client's version."`
	Label    string `json:"label,omitempty" jsonschema:"The client's label."`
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
			example(clientListIn{}, clientListOut{Clients: []listedClient{{ClientID: "client:<uuid>", Principal: localPrincipal(), ConnectionState: "connected"}}}).
			note("session_id keeps the clients attached to that session with session.attach.",
				"kinds keeps the clients that said they are of one of those kinds; a client that said none matches no kind."),
	}
}

func (s *Server) clientSetLabel(c *ctrl, in setClientLabelIn) (struct{}, error) {
	// The JSON decoder swaps bytes that are not UTF-8, and a lone
	// surrogate escape, for U+FFFD, so the check is of the request itself.
	if !utf8.Valid(in.raw) {
		return struct{}{}, apiErr(CodeBadRequest, "a label must be valid UTF-8")
	}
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
	switch {
	case len(label) > 64:
		return struct{}{}, apiErr(CodeBadRequest, "a client's label has at most 64 bytes")
	case strings.IndexFunc(label, unicode.IsControl) >= 0:
		return struct{}{}, apiErr(CodeBadRequest, "a client's label has no control characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c.label = label
	return struct{}{}, nil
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
		// GoRex's clients say no kind until Rex's hello, so a kinds filter
		// keeps none of them.
		if (in.SessionID == "" || c.sessions[in.SessionID]) && (len(in.Kinds) == 0 || c.kind != "" && slices.Contains(in.Kinds, c.kind)) {
			all = append(all, c)
		}
	}
	slices.SortFunc(all, func(a, b *ctrl) int { return a.seq - b.seq })
	out := clientListOut{Clients: make([]listedClient, len(all))}
	for i, c := range all {
		var sessions []string
		for id := range c.sessions {
			sessions = append(sessions, id)
		}
		slices.Sort(sessions)
		out.Clients[i] = listedClient{
			ClientID: c.id, Info: clientInfo{Kind: c.kind, Label: c.label}, Principal: localPrincipal(),
			ConnectedAt: c.connected, ConnectionState: "connected", SessionIDs: sessions,
		}
	}
	return out, nil
}

// localPrincipal is who a client of the local socket is. The socket admits
// only the server's own user, so the client is that user.
// shortcut: the server's IDs stand in for the peer's credentials, which
// would also give a pid and tell root apart; read them when Rex's wire
// lands.
func localPrincipal() principal {
	uid, gid := os.Getuid(), os.Getgid()
	if uid < 0 { // Windows has no Unix IDs
		return principal{Kind: "anonymous", Transport: "unix", Display: os.Getenv("USERNAME")}
	}
	return principal{Kind: "peer", Transport: "unix", Display: "uid " + strconv.Itoa(uid), UID: &uid, GID: &gid}
}
