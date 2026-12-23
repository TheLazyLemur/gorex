// Package devicepolicy reads the device policy an administrator sets to
// turn off remote features on a machine they manage, as Rex
// 1.0.2-preview.2 reads it: a JSONC file only an administrator can
// write, on macOS a configuration profile too, on Windows the registry.
// A policy that exists but cannot be trusted locks every feature.
package devicepolicy

import (
	"fmt"
)

// State is what a store held: no policy, one, or one that cannot be
// trusted.
type State string

const (
	Absent    State = "absent"
	Valid     State = "valid"
	Untrusted State = "untrusted"
)

// store is one place a policy may be kept.
type store interface {
	kind() string
	location() string
	// read is the policy's text, nil when there is none, or why the
	// store cannot be trusted.
	read() ([]byte, error)
}

// StoreResult is what one store held.
type StoreResult struct {
	Kind, Location string
	State          State
	// Err is why an untrusted store cannot be trusted.
	Err error
	// Doc is a valid store's policy.
	Doc *Document
	// Scope is whom a configuration profile applies to, when known:
	// "whole Mac" or "this user only".
	Scope string
}

// Policy is the policy of this machine: what each store held, in the
// order they are read, and warnings about what they held.
type Policy struct {
	// Version is this program's, which minimum_version is held to.
	Version  string
	Stores   []StoreResult
	Warnings []string
	// remoteWarnings are Warnings worded for a caller that is not local,
	// without where each store is.
	remoteWarnings []string
}

// stores are where this machine's policy may be kept; tests point them
// elsewhere.
var stores = platformStores

// Read reads this machine's policy, for a program of version.
func Read(version string) *Policy { return read(stores(), version) }

// Parse is the policy of a file at location holding text, for a
// program of version, as tests give a server one.
func Parse(text []byte, location, version string) *Policy {
	return read([]store{textStore{text, location}}, version)
}

// textStore is a file's text, held.
type textStore struct {
	text []byte
	at   string
}

func (s textStore) kind() string          { return "file" }
func (s textStore) location() string      { return s.at }
func (s textStore) read() ([]byte, error) { return s.text, nil }

func read(ss []store, version string) *Policy {
	p := &Policy{Version: version}
	for _, s := range ss {
		r := StoreResult{Kind: s.kind(), Location: s.location()}
		if sc, ok := s.(interface{ scope() string }); ok {
			r.Scope = sc.scope()
		}
		b, err := s.read()
		switch {
		case err != nil:
			r.State, r.Err = Untrusted, err
		case b == nil:
			r.State = Absent
		default:
			doc, unknown, err := parse(b)
			if err != nil {
				r.State, r.Err = Untrusted, err
				break
			}
			r.State, r.Doc = Valid, doc
			for _, k := range unknown {
				const unknownKey = "the device policy %s has the key %q, which this version of Rex does not know and ignores (the policy may be written for a newer Rex)"
				p.Warnings = append(p.Warnings, fmt.Sprintf(unknownKey, "at "+r.Location, k))
				p.remoteWarnings = append(p.remoteWarnings, fmt.Sprintf(unknownKey, "in the "+r.Kind+" store", k))
			}
		}
		p.Stores = append(p.Stores, r)
	}
	return p
}

// Feature is a remote feature a policy can turn off.
type Feature int

const (
	RemoteAccess Feature = iota
	Tailscale
	Anonymous
	Pairing
)

// keys are each feature's key in a policy.
var keys = [...]string{"allow_remote_access", "allow_tailscale", "allow_anonymous", "allow_pairing"}

// Key is f's key in a policy.
func Key(f Feature) string { return keys[f] }

// Rule is whether the policy allows a feature, and if not, why.
type Rule struct {
	Allowed bool   `json:"allowed"`
	Cause   string `json:"cause,omitempty"`
	Key     string `json:"key,omitempty"`
	Store   string `json:"store,omitempty"`
	Reason  string `json:"reason,omitempty"`
	// remote is Reason worded for a caller that is not local, without
	// where the policy is kept, as Rex's server.status gives it.
	remote string
}

// Managed is whether any store holds a policy, trusted or not.
func (p *Policy) Managed() bool {
	for _, r := range p.Stores {
		if r.State != Absent {
			return true
		}
	}
	return false
}

// Untrusted is the first store whose policy cannot be trusted, if any:
// every feature is then locked.
func (p *Policy) Untrusted() *StoreResult {
	for i, r := range p.Stores {
		if r.State == Untrusted {
			return &p.Stores[i]
		}
	}
	return nil
}

// MinimumVersion is the first valid store's minimum_version, if any.
func (p *Policy) MinimumVersion() string {
	for _, r := range p.Stores {
		if r.State == Valid && r.Doc.MinimumVersion != nil {
			return *r.Doc.MinimumVersion
		}
	}
	return ""
}

// lock is how a store locks every feature it covers: as untrusted, or
// as asking for a newer version than this one.
func (p *Policy) lock(r StoreResult) (Rule, bool) {
	switch {
	case r.State == Untrusted:
		return Rule{Cause: "untrusted", Store: r.Location, Reason: fmt.Sprintf("the device policy at %s cannot be trusted: %v", r.Location, r.Err),
			remote: "the device policy on the server's machine cannot be trusted, so every remote feature is off"}, true
	case r.State == Valid && r.Doc.MinimumVersion != nil && compareVersions(p.Version, *r.Doc.MinimumVersion) < 0:
		return Rule{Cause: "minimum_version", Store: r.Location, Reason: fmt.Sprintf("the device policy at %s requires Rex %s or newer, but this is Rex %s (upgrade Rex to turn these features on)", r.Location, *r.Doc.MinimumVersion, p.Version),
			remote: fmt.Sprintf("the device policy requires Rex %s or newer, and the server's Rex is %s", *r.Doc.MinimumVersion, p.Version)}, true
	}
	return Rule{}, false
}

// Rule is whether the policy allows feature f: the first store that
// locks it decides, a feature's own key before allow_remote_access.
func (p *Policy) Rule(f Feature) Rule {
	for _, r := range p.Stores {
		if l, ok := p.lock(r); ok {
			return l
		}
		if r.State != Valid {
			continue
		}
		for _, k := range []string{keys[f], keys[RemoteAccess]} {
			if v, ok := r.Doc.Allow[k]; ok && !v {
				return Rule{Cause: "key", Key: k, Store: r.Location, Reason: fmt.Sprintf("%s is false in the device policy at %s", k, r.Location), remote: k + " is false in the device policy"}
			}
		}
	}
	return Rule{Allowed: true}
}

// Check is nil when the policy allows f, else a *BlockedError saying
// why.
func (p *Policy) Check(f Feature) error {
	if r := p.Rule(f); !r.Allowed {
		return &BlockedError{Feature: f, Rule: r}
	}
	return nil
}

// BlockedError is a feature the policy turns off.
type BlockedError struct {
	Feature Feature
	Rule    Rule
}

func (e *BlockedError) Error() string { return e.Rule.Reason }

// Origins is which browser origins the policy lets open a WebSocket.
type Origins struct {
	Any                  bool
	Patterns             []string
	Cause, Store, Reason string
	// remote is Reason as Rule's remote is.
	remote string
}

// Origins is the first store's limit on browser origins, if any.
func (p *Policy) Origins() Origins {
	for _, r := range p.Stores {
		if l, ok := p.lock(r); ok {
			return Origins{Patterns: []string{}, Cause: l.Cause, Store: l.Store, Reason: l.Reason, remote: l.remote}
		}
		if r.State == Valid && r.Doc.WebsocketOrigins != nil {
			return Origins{Patterns: *r.Doc.WebsocketOrigins, Cause: "key", Store: r.Location, Reason: "websocket_origins limits browser origins in the device policy at " + r.Location,
				remote: "websocket_origins limits browser origins in the device policy"}
		}
	}
	return Origins{Any: true}
}
