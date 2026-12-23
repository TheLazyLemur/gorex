package devicepolicy

// Item is something the server was asked to serve that the policy turns
// off, as server.status lists it in disabled and restart_required.
type Item struct {
	Setting string `json:"setting"`
	Name    string `json:"name"`
	Source  string `json:"source,omitempty"`
	Cause   string `json:"cause,omitempty"`
	Key     string `json:"key,omitempty"`
	Store   string `json:"store,omitempty"`
	Reason  string `json:"reason,omitempty"`
	remote  string
}

// NewItem is name, asked for by source, which err, a *BlockedError,
// turned off.
func NewItem(name, source string, err error) Item {
	b := err.(*BlockedError)
	r := b.Rule
	return Item{Setting: Key(b.Feature), Name: name, Source: source, Cause: r.Cause, Key: r.Key, Store: r.Store, Reason: r.Reason, remote: r.remote}
}

// Status is the policy as Rex's server.status reports it, from API
// revision 39.
type Status struct {
	Managed          bool          `json:"managed"`
	MinimumVersion   string        `json:"minimum_version,omitempty"`
	Untrusted        bool          `json:"untrusted,omitempty"`
	RemoteAccess     Rule          `json:"remote_access"`
	Tailscale        Rule          `json:"tailscale"`
	Anonymous        Rule          `json:"anonymous"`
	Pairing          Rule          `json:"pairing"`
	WebsocketOrigins originsJSON   `json:"websocket_origins"`
	Stores           []statusStore `json:"stores"`
	Warnings         []string      `json:"warnings,omitempty"`
	Disabled         []Item        `json:"disabled,omitempty"`
	RestartRequired  []Item        `json:"restart_required,omitempty"`
}

type statusStore struct {
	Kind     string `json:"kind"`
	Location string `json:"location,omitempty"`
	State    State  `json:"state"`
	Scope    string `json:"scope,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Status is the policy as server.status reports it, with what the server
// turned off as it started and what it still serves that the policy now
// turns off: nil when there is no policy and nothing was turned off. A
// caller that is not local gets no store's location or error, and
// reasons and warnings worded without them, as Rex's.
func (p *Policy) Status(local bool, disabled, restart []Item) *Status {
	if !p.Managed() && len(disabled) == 0 {
		return nil
	}
	o := p.Origins()
	s := &Status{
		Managed: p.Managed(), MinimumVersion: p.MinimumVersion(), Untrusted: p.Untrusted() != nil,
		RemoteAccess: p.Rule(RemoteAccess), Tailscale: p.Rule(Tailscale), Anonymous: p.Rule(Anonymous), Pairing: p.Rule(Pairing),
		WebsocketOrigins: originsJSON{Any: o.Any, Cause: o.Cause, Store: o.Store, Reason: o.Reason},
		Stores:           []statusStore{}, Warnings: p.Warnings,
		Disabled: append([]Item(nil), disabled...), RestartRequired: append([]Item(nil), restart...),
	}
	if !o.Any {
		s.WebsocketOrigins.Patterns = &o.Patterns
	}
	for _, r := range p.Stores {
		st := statusStore{Kind: r.Kind, State: r.State, Scope: r.Scope}
		if local {
			st.Location = r.Location
			if r.Err != nil {
				st.Error = r.Err.Error()
			}
		}
		s.Stores = append(s.Stores, st)
	}
	if local {
		return s
	}
	s.Warnings = p.remoteWarnings
	for _, r := range []*Rule{&s.RemoteAccess, &s.Tailscale, &s.Anonymous, &s.Pairing} {
		r.Store, r.Reason = "", r.remote
	}
	s.WebsocketOrigins.Store, s.WebsocketOrigins.Reason = "", o.remote
	for _, items := range [][]Item{s.Disabled, s.RestartRequired} {
		for i := range items {
			items[i].Store, items[i].Reason = "", items[i].remote
		}
	}
	return s
}
