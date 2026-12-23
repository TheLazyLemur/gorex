package rexlua

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// IDError is why id is not an ID of a kind, as Rex words it, or "" when
// it is one; an anchor is a block's ID or a split's.
func IDError(kind, id string) string {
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
	if err := uuIDError(u); err != "" {
		return fmt.Sprintf("invalid %s ID UUID: %s", kind, err)
	}
	return ""
}

// uuIDError is why Rex 1.0.2-preview.2 refuses u as an ID's UUID, or ""
// when it takes it: hex digits in groups of 8, 4, 4, 4 and 12, braced
// (it looks at neither brace) or after urn:uuid: or not, or 32 hex digits
// alone. It names only a missing urn:uuid: prefix; preview.1 said more.
func uuIDError(u string) string {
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

// CanonicalID is id as Rex spells an ID of a kind it decodes, or id
// itself when it is not one.
func CanonicalID(kind, id string) string {
	k, u, _ := strings.Cut(id, ":")
	if kind == "anchor" {
		kind = k
	}
	if IDError(kind, id) != "" {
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
