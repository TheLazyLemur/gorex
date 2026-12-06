package rex

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// idKinds are the kinds of ID the fields of a request name, which Rex
// decodes as typed IDs.
var idKinds = map[string]string{
	"session_id": "session", "to_session_id": "session", "before_session_id": "session",
	"preferred_session_id": "session", "not_session_id": "session", "attach_session_ids": "session",
	"block_id": "block", "other_block_id": "block", "anchor_block_id": "block",
	"before_block_id": "block", "after_block_id": "block", "block_ids": "block",
	"window_id": "window", "before_window_id": "window", "not_window_id": "window",
	"layer_id": "layer", "relative_layer_id": "layer",
	"client_id": "client",
	"anchor_id": "anchor",
}

// wholeDecoded are the session methods Rex decodes in one piece, where
// the rest read their session_id first.
var wholeDecoded = map[string]bool{
	"session.attach": true, "session.detach": true, "session.destroy": true,
	"session.move": true, "session.transfer_window": true, "session.bootstrap": true,
}

// checkIDs refuses a request to method name that names a malformed ID,
// as Rex does in decoding it: the first in the order of the fields'
// names, a session method's session_id before the rest.
func checkIDs(name string, params json.RawMessage) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return nil // the method's decoding refuses it
	}
	scoped := strings.HasPrefix(name, "session.") && !wholeDecoded[name]
	order := slices.Sorted(maps.Keys(fields))
	if scoped {
		order = append([]string{"session_id"}, order...)
	}
	for _, f := range order {
		if idKinds[f] == "" {
			continue
		}
		var ids []string
		var id *string
		if json.Unmarshal(fields[f], &id) == nil && id != nil {
			ids = []string{*id}
		} else if json.Unmarshal(fields[f], &ids) != nil {
			ids = nil // null, or not strings, which decoding refuses
		}
		for _, id := range ids {
			msg := idError(idKinds[f], id)
			if msg == "" {
				continue
			}
			switch {
			case name == "client.action" || name == "client.key":
				msg = fmt.Sprintf("client %s request: decoding %s input: %s", strings.TrimPrefix(name, "client."), name, msg)
			case !scoped:
				msg = fmt.Sprintf("netapi: decoding args for %q: %s", name, msg)
			case f == "session_id":
				msg = fmt.Sprintf("netapi: decoding args for %q: session_id: %s", name, msg)
			default:
				msg = "decoding input: " + msg
			}
			return apiErr(CodeBadRequest, "%s", msg)
		}
	}
	return nil
}

// idError is why id is not an ID of a kind, as Rex words it, or "" when
// it is one; an anchor is a block's ID or a split's.
func idError(kind, id string) string {
	k, u, ok := strings.Cut(id, ":")
	if kind == "anchor" {
		if !ok || k != "block" && k != "split" {
			return fmt.Sprintf("anchor ID must start with \"block:\" or \"split:\": %q", id)
		}
		kind = k
	}
	if !ok || k != kind {
		return fmt.Sprintf("%s ID must start with %q: %q", kind, kind+":", id)
	}
	if err := uuidError(u); err != "" {
		return fmt.Sprintf("invalid %s ID UUID: %s", kind, err)
	}
	return ""
}

// uuidError is why google/uuid's Parse, which Rex's IDs use, refuses u,
// or "" when it takes it: hex digits in groups of 8, 4, 4, 4 and 12,
// braced or after urn:uuid: or not, or 32 hex digits alone.
func uuidError(u string) string {
	switch len(u) {
	case 32:
		if _, err := hex.DecodeString(u); err != nil {
			return "invalid UUID format"
		}
		return ""
	case 36:
	case 36 + 2:
		u = u[1:] // as Parse, which looks at neither brace
	case 36 + 9:
		if !strings.EqualFold(u[:9], "urn:uuid:") {
			return fmt.Sprintf("invalid urn prefix: %q", u[:9])
		}
		u = u[9:]
	default:
		return fmt.Sprintf("invalid UUID length: %d", len(u))
	}
	if u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
		return "invalid UUID format"
	}
	if _, err := hex.DecodeString(u[:8] + u[9:13] + u[14:18] + u[19:23] + u[24:36]); err != nil {
		return "invalid UUID format"
	}
	return ""
}
