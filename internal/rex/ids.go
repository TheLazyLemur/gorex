package rex

import (
	"bytes"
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
	"id":        "host", // hosts.remove's
}

// wholeDecoded are the session methods Rex decodes in one piece, where
// the rest read their session_id first.
var wholeDecoded = map[string]bool{
	"session.create": true, "session.attach": true, "session.detach": true, "session.destroy": true, "session.move": true,
	"session.transfer_window": true, "session.bootstrap": true, "session.attach_all": true, "session.list": true,
}

// scopedSession reports whether name is a session method that reads its
// session_id first, then decodes the rest.
func scopedSession(name string) bool {
	return strings.HasPrefix(name, "session.") && !wholeDecoded[name]
}

// canonicalIDs is a request's arguments with their IDs as Rex decodes
// them: each well-formed one spelled as Rex spells it, which it looks up
// and quotes; a null one left out, as Go leaves a field that JSON gives
// as null, but a null client_id of a method that acts as its caller,
// which Rex refuses as it refuses any other, and the null IDs but
// session_id of a session method that reads its session_id first, which
// checks them; and a null in a list the zero ID. Malformed IDs are kept,
// for checkIDs to refuse.
func canonicalIDs(m *method, params json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return params
	}
	changed := false
	for f, raw := range fields {
		kind := idKinds[f]
		if kind == "" {
			continue
		}
		var id *string
		var ids []*string
		err := json.Unmarshal(raw, &id)
		switch {
		case err == nil && id == nil:
			// A session method that reads its session_id first checks
			// the rest against its schema, where null is there.
			if m != nil && (f == "client_id" && m.caller || f != "session_id" && scopedSession(m.name)) {
				continue
			}
			delete(fields, f)
			changed = true
		case err == nil:
			if c := canonicalID(kind, *id); c != *id {
				fields[f], _ = json.Marshal(c)
				changed = true
			}
		case json.Unmarshal(raw, &ids) == nil:
			out := make([]string, len(ids))
			for i, id := range ids {
				if id == nil {
					out[i] = zeroID(kind)
				} else {
					out[i] = canonicalID(kind, *id)
				}
			}
			if b, _ := json.Marshal(out); !bytes.Equal(b, raw) {
				fields[f] = b
				changed = true
			}
		}
	}
	if !changed {
		return params
	}
	b, _ := json.Marshal(fields)
	return b
}

// canonicalID is id as Rex spells an ID of a kind it decodes, or id
// itself when it is not one.
func canonicalID(kind, id string) string {
	k, u, _ := strings.Cut(id, ":")
	if kind == "anchor" {
		kind = k
	}
	if idError(kind, id) != "" {
		return id
	}
	switch len(u) {
	case 36 + 2:
		u = u[1:37]
	case 36 + 9:
		u = u[9:]
	}
	u = strings.ToLower(strings.ReplaceAll(u, "-", ""))
	return k + ":" + u[:8] + "-" + u[8:12] + "-" + u[12:16] + "-" + u[16:20] + "-" + u[20:]
}

// zeroID is the ID of a kind Rex decodes an absent or null one as, and
// quotes when it looks one up: "" here.
func zeroID(kind string) string {
	return kind + ":00000000-0000-0000-0000-000000000000"
}

// quotedID is an ID as Rex quotes it in saying it is not found.
func quotedID(kind, id string) string {
	if id == "" {
		return zeroID(kind)
	}
	return id
}

// checkIDs refuses a request to method name, of m when it is one, that
// names a malformed ID, or an ID that is not a string, as Rex does in
// decoding it, before any other field of the wrong type: the first in
// the order of the fields' names, a session method's session_id before
// the rest, which it reads first and requires. A list of IDs that is not
// a list is left for the method's decoding to refuse.
func checkIDs(m *method, name string, params json.RawMessage) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(params, &fields) != nil {
		return nil // the method's decoding refuses it
	}
	scoped := scopedSession(name)
	if _, ok := fields["session_id"]; scoped && !ok && m != nil && slices.Contains(m.input.Required, "session_id") {
		return apiErr(CodeBadRequest, "netapi: decoding args for %q: session_id is required", name)
	}
	order := slices.Sorted(maps.Keys(fields))
	if scoped {
		order = append([]string{"session_id"}, order...)
	}
	for _, f := range order {
		if idKinds[f] == "" {
			continue
		}
		raw, ok := fields[f]
		ids := []json.RawMessage{raw}
		if !ok || strings.HasSuffix(f, "_ids") && json.Unmarshal(raw, &ids) != nil {
			continue
		}
		for _, raw := range ids {
			var id *string
			msg, malformed := "", false
			if err := json.Unmarshal(raw, &id); err != nil && f == "client_id" && m != nil && m.caller {
				continue // which the method refuses, as it refuses any
			} else if err != nil {
				msg = err.Error() // Go's, as Rex's typed ID gives it
			} else if id != nil {
				msg = idError(idKinds[f], *id)
				malformed = true
			}
			if msg == "" {
				continue
			}
			switch {
			case name == "client.action" || name == "client.key":
				msg = fmt.Sprintf("%s: decoding %s input: %s", callerRequest(name), name, msg)
			case !scoped || f == "session_id" && !malformed:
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

// uuidError is why Rex 1.0.2-preview.2 refuses u as an ID's UUID, or ""
// when it takes it: hex digits in groups of 8, 4, 4, 4 and 12, braced
// (it looks at neither brace) or after urn:uuid: or not, or 32 hex digits
// alone. It names only a missing urn:uuid: prefix; preview.1 said more.
func uuidError(u string) string {
	const invalid = "invalid uuid"
	switch len(u) {
	case 32:
		if _, err := hex.DecodeString(u); err != nil {
			return invalid
		}
		return ""
	case 36:
	case 36 + 2:
		u = u[1:]
	case 36 + 9:
		if !strings.EqualFold(u[:9], "urn:uuid:") {
			return "invalid UUID: missing urn:uuid: prefix"
		}
		u = u[9:]
	default:
		return invalid
	}
	if u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
		return invalid
	}
	if _, err := hex.DecodeString(u[:8] + u[9:13] + u[14:18] + u[19:23] + u[24:36]); err != nil {
		return invalid
	}
	return ""
}

// callerRequest is how Rex names the request of a method that acts as
// the calling client, which its errors start with: "client set label
// request" for client.set_label, and "client script request" for
// client.set_script.
func callerRequest(name string) string {
	if name == "client.set_script" {
		return "client script request"
	}
	return strings.ReplaceAll(strings.Replace(name, ".", " ", 1), "_", " ") + " request"
}
