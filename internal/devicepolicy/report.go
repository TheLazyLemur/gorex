package devicepolicy

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteText writes the policy as rex server device-policy shows it.
func (p *Policy) WriteText(w io.Writer) {
	fmt.Fprintf(w, "policy: %s\n", map[bool]string{true: "managed", false: "none"}[p.Managed()])
	if m := p.MinimumVersion(); m != "" {
		fmt.Fprintf(w, "minimum version: %s (this is %s)\n", m, p.Version)
	}
	for _, f := range []struct {
		name string
		f    Feature
	}{{"remote access", RemoteAccess}, {"tailscale", Tailscale}, {"anonymous listeners", Anonymous}, {"pairing", Pairing}} {
		if r := p.Rule(f.f); r.Allowed {
			fmt.Fprintf(w, "%s: allowed\n", f.name)
		} else {
			fmt.Fprintf(w, "%s: locked: %s\n", f.name, r.Reason)
		}
	}
	o := p.Origins()
	fmt.Fprintf(w, "websocket origins: %s\n", originsText(o.Any, o.Patterns, o.Reason))
	for _, r := range p.Stores {
		where := r.Location
		if r.Scope != "" {
			where += " (" + r.Scope + ")"
		}
		if r.Err != nil {
			fmt.Fprintf(w, "store: %s %s: %s: %v\n", r.Kind, where, r.State, r.Err)
		} else {
			fmt.Fprintf(w, "store: %s %s: %s\n", r.Kind, where, r.State)
		}
	}
	for _, m := range p.Warnings {
		fmt.Fprintf(w, "warning: %s\n", m)
	}
}

// originsText is how the policy's websocket origins read after their
// label.
func originsText(any bool, patterns []string, reason string) string {
	switch {
	case any:
		return "any"
	case len(patterns) == 0:
		return "none: " + reason
	}
	return "only " + strings.Join(patterns, ", ") + ": " + reason
}

// WriteText writes the policy as rex server status and rex whoami show
// it: a line, then what it turns off, what it turned off as the server
// started, and what the server still serves that it turns off. A nil s
// is no policy.
func (s *Status) WriteText(w io.Writer) {
	if s == nil || !s.Managed {
		fmt.Fprintln(w, "policy: none")
		return
	}
	fmt.Fprintln(w, "policy: managed")
	for _, f := range []struct {
		name string
		r    Rule
	}{{"remote access", s.RemoteAccess}, {"tailscale", s.Tailscale}, {"anonymous listeners", s.Anonymous}, {"pairing", s.Pairing}} {
		if !f.r.Allowed {
			fmt.Fprintf(w, "  %s: locked: %s\n", f.name, f.r.Reason)
		}
	}
	if o := s.WebsocketOrigins; !o.Any {
		var patterns []string
		if o.Patterns != nil {
			patterns = *o.Patterns
		}
		fmt.Fprintf(w, "  websocket origins: %s\n", originsText(false, patterns, o.Reason))
	}
	what := func(it Item) string {
		if it.Source != it.Name {
			return it.Source + " " + it.Name
		}
		return it.Name
	}
	for _, it := range s.Disabled {
		fmt.Fprintf(w, "  turned off at start: %s\n", what(it))
	}
	for _, it := range s.RestartRequired {
		fmt.Fprintf(w, "  needs restart: %s: %s\n", what(it), it.Reason)
	}
}

type storeJSON struct {
	Kind     string    `json:"kind"`
	Location string    `json:"location"`
	State    State     `json:"state"`
	Error    string    `json:"error,omitempty"`
	Policy   *Document `json:"policy,omitempty"`
}

// originsJSON is Origins as Rex reports it: patterns only when limited.
type originsJSON struct {
	Any      bool      `json:"any"`
	Patterns *[]string `json:"patterns,omitempty"`
	Cause    string    `json:"cause,omitempty"`
	Store    string    `json:"store,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

// MarshalJSON is the policy as rex server device-policy --json prints it.
func (p *Policy) MarshalJSON() ([]byte, error) {
	o := p.Origins()
	oj := originsJSON{Any: o.Any, Cause: o.Cause, Store: o.Store, Reason: o.Reason}
	if !o.Any {
		oj.Patterns = &o.Patterns
	}
	stores := []storeJSON{}
	for _, r := range p.Stores {
		s := storeJSON{Kind: r.Kind, Location: r.Location, State: r.State, Policy: r.Doc}
		if r.Err != nil {
			s.Error = r.Err.Error()
		}
		stores = append(stores, s)
	}
	return json.Marshal(struct {
		Managed          bool        `json:"managed"`
		MinimumVersion   string      `json:"minimum_version,omitempty"`
		RexVersion       string      `json:"rex_version"`
		RemoteAccess     Rule        `json:"remote_access"`
		Tailscale        Rule        `json:"tailscale"`
		Anonymous        Rule        `json:"anonymous"`
		Pairing          Rule        `json:"pairing"`
		WebsocketOrigins originsJSON `json:"websocket_origins"`
		Stores           []storeJSON `json:"stores"`
		Warnings         []string    `json:"warnings"`
	}{p.Managed(), p.MinimumVersion(), p.Version, p.Rule(RemoteAccess), p.Rule(Tailscale), p.Rule(Anonymous), p.Rule(Pairing), oj, stores, append([]string{}, p.Warnings...)})
}
