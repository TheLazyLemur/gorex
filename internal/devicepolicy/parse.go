package devicepolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

// maxSize is the largest policy read, in bytes.
const maxSize = 1 << 20

// Document is a valid policy: the keys it sets that Rex knows.
type Document struct {
	// Allow holds each allow_ key it sets.
	Allow            map[string]bool
	MinimumVersion   *string
	WebsocketOrigins *[]string
}

// MarshalJSON is the policy's keys, sorted, as Rex reports them.
func (d *Document) MarshalJSON() ([]byte, error) {
	m := map[string]any{"version": 1}
	for k, v := range d.Allow {
		m[k] = v
	}
	if d.MinimumVersion != nil {
		m["minimum_version"] = *d.MinimumVersion
	}
	if d.WebsocketOrigins != nil {
		m["websocket_origins"] = *d.WebsocketOrigins
	}
	return json.Marshal(m)
}

// mismatchf is a key whose value this version cannot read, as a newer
// policy's may be.
func mismatchf(format string, args ...any) error {
	return fmt.Errorf(format+" (the policy may be written for a different version of Rex)", args...)
}

// parse reads a policy's JSONC as Rex's does: its keys in order, the
// first mistake deciding, and the names of keys it does not know.
func parse(b []byte) (*Document, []string, error) {
	v, err := hujson.Parse(b)
	if err != nil {
		return nil, nil, fmt.Errorf("the policy is not valid JSON: %v", err)
	}
	obj, ok := v.Value.(*hujson.Object)
	if !ok {
		return nil, nil, errors.New("the policy must be a JSON object")
	}
	doc := &Document{Allow: map[string]bool{}}
	var unknown []string
	seen := map[string]bool{}
	for _, m := range obj.Members {
		name := m.Name.Value.(hujson.Literal).String()
		if seen[name] {
			return nil, nil, fmt.Errorf("the key %q appears more than once", name)
		}
		seen[name] = true
		val := m.Value.Value
		lit, _ := val.(hujson.Literal)
		switch {
		case name == "version":
			if lit.Kind() != '0' {
				return nil, nil, mismatchf("version must be the number 1, not %s", describe(val))
			}
			if string(lit) != "1" {
				return nil, nil, mismatchf("version is %s, but this version of Rex reads only version 1", lit)
			}
		case name == "allow_remote_access" || name == "allow_tailscale" || name == "allow_anonymous" || name == "allow_pairing":
			if k := lit.Kind(); k != 't' && k != 'f' {
				return nil, nil, mismatchf("%s must be true or false, not %s", name, describe(val))
			}
			doc.Allow[name] = lit.Bool()
		case name == "minimum_version":
			if lit.Kind() != '"' {
				return nil, nil, mismatchf("minimum_version must be a string, not %s", describe(val))
			}
			s := lit.String()
			if !versionRE.MatchString(s) {
				return nil, nil, mismatchf(`minimum_version %q is not a version such as "1.1.0"`, s)
			}
			doc.MinimumVersion = &s
		case name == "websocket_origins":
			arr, ok := val.(*hujson.Array)
			if !ok {
				return nil, nil, mismatchf("websocket_origins must be a list of strings, not %s", describe(val))
			}
			origins := []string{}
			for i, e := range arr.Elements {
				if l, _ := e.Value.(hujson.Literal); l.Kind() != '"' {
					return nil, nil, mismatchf("websocket_origins[%d] must be a string, not %s", i, describe(e.Value))
				}
				origins = append(origins, e.Value.(hujson.Literal).String())
			}
			doc.WebsocketOrigins = &origins
		default:
			unknown = append(unknown, name)
		}
	}
	if !seen["version"] {
		return nil, nil, errors.New(`the policy has no "version" key (add "version": 1)`)
	}
	return doc, unknown, nil
}

// describe is what kind of JSON value v is, in Rex's words.
func describe(v hujson.ValueTrimmed) string {
	switch v := v.(type) {
	case *hujson.Object:
		return "an object"
	case *hujson.Array:
		return "a list"
	case hujson.Literal:
		switch v.Kind() {
		case 'n':
			return "null"
		case 't', 'f':
			return "true or false"
		case '"':
			return "a string"
		}
	}
	return "a number"
}

// versionRE is a version as Rex takes one: up to three numbers, a v
// before them allowed, then a semver prerelease and build.
var versionRE = regexp.MustCompile(`^v?\d+(\.\d+){0,2}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// compareVersions orders two versions as semver does, missing numbers
// 0 and the build ignored; one that is not a version comes first.
func compareVersions(a, b string) int {
	if !versionRE.MatchString(a) {
		return -1
	}
	split := func(v string) ([]string, []string) {
		v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "+")
		core, pre, hasPre := strings.Cut(v, "-")
		nums := strings.Split(core, ".")
		for len(nums) < 3 {
			nums = append(nums, "0")
		}
		if !hasPre {
			return nums, nil
		}
		return nums, strings.Split(pre, ".")
	}
	an, ap := split(a)
	bn, bp := split(b)
	for i := range an {
		if c := compareNumeric(an[i], bn[i]); c != 0 {
			return c
		}
	}
	switch {
	case ap == nil && bp == nil:
		return 0
	case ap == nil:
		return 1
	case bp == nil:
		return -1
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		_, errA := strconv.ParseUint(ap[i], 10, 64)
		_, errB := strconv.ParseUint(bp[i], 10, 64)
		var c int
		switch {
		case errA == nil && errB == nil:
			c = compareNumeric(ap[i], bp[i])
		case errA == nil:
			c = -1
		case errB == nil:
			c = 1
		default:
			c = strings.Compare(ap[i], bp[i])
		}
		if c != 0 {
			return c
		}
	}
	return len(ap) - len(bp)
}

// compareNumeric orders two strings of digits by their value.
func compareNumeric(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
