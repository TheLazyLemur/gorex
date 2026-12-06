package rexlua

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// DeclaredHost is a host rex.host declares, as hosts.list lists it.
type DeclaredHost struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
	Icon      string   `json:"icon,omitempty"`
	// Source is where it was declared, as init.lua:3.
	Source string `json:"source"`
}

func init() {
	bodies["rex.host"] = (*run).declareHost
}

// hostMembers are the members rex.host takes.
var hostMembers = []string{"endpoints", "icon", "id", "label"}

// declareHost is rex.host{ ... }: a host with a mistake in it is left out with
// a warning at its line, as Rex leaves it out. The checks the server
// makes of every host, of its label and endpoints, come as it lists them.
func (r *run) declareHost(L *lua.LState) int {
	source := r.where(L)
	t, ok := L.Get(1).(*lua.LTable)
	if !ok {
		r.warn(source, typeError("rex.host", "a table", L.Get(1))+", so no host was declared")
		return 0
	}
	ignored := func(format string, args ...any) int {
		r.warn(source, "rex.host: "+fmt.Sprintf(format, args...)+", so this host is ignored")
		return 0
	}
	var unknown []string
	t.ForEach(func(k, _ lua.LValue) {
		if name := lua.LVAsString(k); !slices.Contains(hostMembers, name) {
			unknown = append(unknown, name)
		}
	})
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return ignored("unknown member %q", unknown[0])
	}
	h := DeclaredHost{Source: source}
	for _, m := range []struct {
		name string
		dst  *string
	}{{"label", &h.Label}, {"icon", &h.Icon}, {"id", &h.ID}} {
		name, dst := m.name, m.dst
		switch v := t.RawGetString(name).(type) {
		case *lua.LNilType:
		case lua.LString:
			*dst = string(v)
		default:
			return ignored("member %q must be a string, got %s", name, v.Type())
		}
	}
	if h.ID != "" {
		if err := CheckHostID(h.ID); err != nil {
			return ignored("member \"id\": %v", err)
		}
	}
	switch v := t.RawGetString("endpoints").(type) {
	case *lua.LNilType:
	case *lua.LTable:
		for i := 1; i <= v.Len(); i++ {
			s, ok := v.RawGetInt(i).(lua.LString)
			if !ok {
				return ignored("member \"endpoints\" item %d must be a string, got %s", i, v.RawGetInt(i).Type())
			}
			h.Endpoints = append(h.Endpoints, string(s))
		}
		if len(h.Endpoints) == 0 {
			return ignored("member \"endpoints\" is empty, but a host needs at least one endpoint")
		}
	default:
		return ignored("member \"endpoints\" must be a list of strings, got %s", v.Type())
	}
	switch {
	case t.RawGetString("label") == lua.LNil:
		return ignored("member \"label\" is required")
	case h.Endpoints == nil:
		return ignored("member \"endpoints\" is required")
	case h.ID == "":
		h.ID = declaredID(h.Label)
	}
	r.hosts = append(r.hosts, h)
	return 0
}

// CheckHostID checks a host's ID: host: and a UUID.
func CheckHostID(id string) error {
	rest, ok := strings.CutPrefix(id, "host:")
	if !ok {
		return fmt.Errorf("host ID must start with \"host:\": %q", id)
	}
	if !isUUID(rest) {
		return fmt.Errorf("host ID %q is not host: and a UUID", id)
	}
	return nil
}

// isUUID reports whether s is a UUID, written with its four dashes.
func isUUID(s string) bool {
	if len(s) != 36 || strings.Count(s, "-") != 4 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil
}

// hostNamespace is the UUID namespace Rex names a declared host's ID in.
var hostNamespace = [16]byte{0xf0, 0x10, 0xab, 0x82, 0xb1, 0x88, 0x44, 0xa3, 0x9b, 0xfb, 0x05, 0xaf, 0x56, 0xce, 0x48, 0xd0}

// declaredID is the ID of a host declared without one, as Rex makes it:
// a UUID of version 5 of its label, ignoring case, so that it stays the
// same from load to load.
func declaredID(label string) string {
	h := sha1.New()
	h.Write(hostNamespace[:])
	h.Write([]byte(strings.ToLower(label)))
	b := h.Sum(nil)[:16]
	b[6] = 0x50 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	s := hex.EncodeToString(b)
	return "host:" + s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}
