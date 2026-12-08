//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// target.resolve and target.complete find sessions, windows, blocks and
// clients as Rex does: by full ID, then label ignoring case, then a
// window's position, then the end of an ID, the first step that matches
// anything deciding.

// targetKinds are what a target may be.
var targetKinds = []string{"session", "window", "block", "client"}

type targetContext struct {
	SessionID string `json:"session_id,omitempty" jsonschema:"The caller's session, used when block_id is left out or names no open block."`
	BlockID   string `json:"block_id,omitempty" jsonschema:"The caller's block, such as the terminal a script runs in; its session is the caller's."`
	ClientID  string `json:"client_id,omitempty" jsonschema:"The caller's own client, which an empty client query selects."`
}

type targetScope struct {
	Session string `json:"session,omitempty" jsonschema:"The session to search, by ID, label or the end of its ID; a block's full ID names the session that holds it."`
	Window  string `json:"window,omitempty" jsonschema:"The window whose blocks to search, by ID, label, position or the end of its ID; only when kinds is just block."`
}

type resolveIn struct {
	Kinds   []string       `json:"kinds" jsonschema:"What a query may name: session, window, block or client, each once, client only alone." rex:"[]apitypes.TargetKind"`
	Queries []string       `json:"queries" jsonschema:"The names to look up: a full ID, a label, a window's position, the end of an ID, or empty for the default."`
	Context *targetContext `json:"context,omitempty" jsonschema:"Where the caller is; IDs of things gone are ignored." rex:"apitypes.TargetContext"`
	Scope   *targetScope   `json:"scope,omitempty" jsonschema:"One session to search, or one window for blocks; not with kind session." rex:"apitypes.TargetScope"`
}

type completeIn struct {
	Kinds   []string       `json:"kinds" jsonschema:"What to complete, as target.resolve takes them; the completions come in this order." rex:"[]apitypes.TargetKind"`
	Prefix  string         `json:"prefix" jsonschema:"What was typed so far; empty matches everything."`
	Context *targetContext `json:"context,omitempty" jsonschema:"Where the caller is; only its session is used." rex:"apitypes.TargetContext"`
	Scope   *targetScope   `json:"scope,omitempty" jsonschema:"One session to complete in, or one window for blocks, as target.resolve takes it." rex:"apitypes.TargetScope"`
}

// target is a session, window, block or client a query names.
type target struct {
	Kind      string `json:"kind" jsonschema:"session, window, block or client."`
	SessionID string `json:"session_id,omitempty" jsonschema:"The session, or the one holding the window or block; left out for a client."`
	WindowID  string `json:"window_id,omitempty" jsonschema:"The window, or the one holding the block; left out otherwise."`
	LayerID   string `json:"layer_id,omitempty" jsonschema:"The layer that holds the block, as session.view and session.set_layer_state name it. Left out for everything but blocks, and for detached blocks."`
	BlockID   string `json:"block_id,omitempty" jsonschema:"The block, for a block."`
	ClientID  string `json:"client_id,omitempty" jsonschema:"The client, for a client."`
	Label     string `json:"label" jsonschema:"Its label, empty when it has none."`
	Ordinal   int    `json:"ordinal,omitempty" jsonschema:"A window's position in its session, from 1."`
	Where     string `json:"where,omitempty" jsonschema:"Where it is, for people to read: window 2, detached, or a client's program."`
}

type resolved struct {
	Query      string   `json:"query" jsonschema:"The query, as sent."`
	Status     string   `json:"status" jsonschema:"resolved, not_found or ambiguous."`
	Target     *target  `json:"target,omitempty" jsonschema:"What it named, when resolved."`
	Reason     string   `json:"reason,omitempty" jsonschema:"Why it did not resolve, for people to read."`
	Candidates []target `json:"candidates,omitempty" jsonschema:"What it might mean, when ambiguous."`
}

type resolveOut struct {
	Results []resolved `json:"results" jsonschema:"One result for each query, in order."`
}

type completion struct {
	Value  string `json:"value" jsonschema:"The text to offer."`
	Form   string `json:"form" jsonschema:"label, ordinal (a window's position) or id (the last six hex digits of an ID)."`
	Target target `json:"target" jsonschema:"What value names."`
}

type completeOut struct {
	Completions []completion `json:"completions" jsonschema:"The matches, by kind in the order of kinds."`
}

func targetMethods() []*method {
	return []*method{
		def("target.resolve", "Find sessions, windows, blocks or clients by ID, label, position or the end of an ID.", (*Server).targetResolve).readsOnly().optional("kinds", "queries").
			example(resolveIn{Kinds: []string{"block"}, Queries: []string{"logs"}, Scope: &targetScope{Session: "work"}},
				resolveOut{Results: []resolved{{Query: "logs", Status: "resolved", Target: &target{Kind: "block", SessionID: string(exSession), WindowID: string(exWindow), BlockID: string(exBlock), Label: "logs", Where: "window 1"}}}}).
			note("Each query is tried as a full ID, then a label ignoring case, then a window's position, then the end of an ID of 4 to 32 hex digits; the first step that matches anything decides, so a window labelled 2 wins over the second window.",
				"A query that starts like a full ID is only tried as one. When kinds has session but not block, a block's full ID names the session that holds it.",
				"Without scope.session, windows and blocks are searched in the caller's session, that of context.block_id or else context.session_id, or in every session when neither names one.",
				"An empty query asks for the default of the most specific kind: the caller's block, or the focused block of the window an empty window query gives; the window holding the caller's block, or the active window; the caller's session, or the only one; the caller's client, or the only app client.",
				"A query that matches nothing or several things does not fail the call; a scope that does gives every result its status, and a reason naming the scope.",
				"kinds must list each kind once, client only alone, and queries at least one; scope is refused with kind session, scope.window unless kinds is just block, and control characters anywhere: each fails with bad_request."),
		def("target.complete", "List the labels, window positions and short IDs that start with what was typed.", (*Server).targetComplete).readsOnly().optional("prefix", "kinds").
			example(completeIn{Kinds: []string{"window"}, Prefix: "e"},
				completeOut{Completions: []completion{{Value: "editor", Form: "label", Target: target{Kind: "window", SessionID: string(exSession), WindowID: string(exWindow), Label: "editor", Ordinal: 1}}}}).
			note("kinds, scope and context choose what to search as in target.resolve, and fail in the same cases; only the caller's session is taken from context.",
				"The prefix, trimmed of spaces, matches the start of labels ignoring case, of window positions, and, when empty or only hex digits, of short IDs: the last six hex digits of an ID.",
				"Each kind's labels come first, sorted ignoring case, then window positions in order, then short IDs sorted; one thing may come more than once.",
				"A scope that matches nothing or several things gives no completions."),
	}
}

func (s *Server) targetResolve(_ *ctrl, in resolveIn) (resolveOut, error) {
	if err := checkTarget(in.Kinds, in.Context, in.Scope, in.Queries...); err != nil {
		return resolveOut{}, err
	}
	if len(in.Queries) == 0 {
		return resolveOut{}, apiErr(CodeBadRequest, "target resolution requires at least one query")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.finder(in.Kinds, in.Context, in.Scope)
	out := resolveOut{Results: make([]resolved, len(in.Queries))}
	for i, q := range in.Queries {
		out.Results[i] = f.resolve(q)
	}
	return out, nil
}

func (s *Server) targetComplete(_ *ctrl, in completeIn) (completeOut, error) {
	if err := checkTarget(in.Kinds, in.Context, in.Scope, in.Prefix); err != nil {
		return completeOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return completeOut{Completions: s.finder(in.Kinds, in.Context, in.Scope).complete(in.Prefix)}, nil
}

// checkTarget checks the arguments target.resolve and target.complete
// share, and the texts they search with.
func checkTarget(kinds []string, ctx *targetContext, scope *targetScope, texts ...string) error {
	if len(kinds) == 0 {
		return apiErr(CodeBadRequest, "target requests require at least one kind")
	}
	for i, k := range kinds {
		switch {
		case !slices.Contains(targetKinds, k):
			return apiErr(CodeBadRequest, "target requests support sessions, windows, blocks, and clients only")
		case slices.Contains(kinds[:i], k):
			return apiErr(CodeBadRequest, "kinds[%d] duplicates %q", i, k)
		}
	}
	if len(kinds) > 1 && slices.Contains(kinds, "client") {
		return apiErr(CodeBadRequest, "client targets cannot be resolved together with sessions, windows, or blocks")
	}
	if scope != nil {
		if slices.Contains(kinds, "session") {
			return apiErr(CodeBadRequest, "scope cannot be sent when kinds includes session")
		}
		if scope.Window != "" && !slices.Equal(kinds, []string{"block"}) {
			return apiErr(CodeBadRequest, "scope.window needs kinds to be just block")
		}
		texts = append(texts, scope.Session, scope.Window)
	}
	for _, t := range texts {
		if strings.IndexFunc(t, unicode.IsControl) >= 0 {
			return apiErr(CodeBadRequest, "queries, prefix and scope take no control characters")
		}
	}
	if ctx != nil {
		for kind, id := range map[string]string{"session": ctx.SessionID, "block": ctx.BlockID, "client": ctx.ClientID} {
			if k, _, _ := strings.Cut(id, ":"); id != "" && (k != kind || !validID(id)) {
				return apiErr(CodeBadRequest, "context's %s_id %q is not a %s ID", kind, id, kind)
			}
		}
	}
	return nil
}

// validID reports whether id is an ID as the server makes them: a kind,
// a colon and a UUID.
func validID(id string) bool {
	_, u, ok := strings.Cut(id, ":")
	if !ok || len(u) != 36 {
		return false
	}
	for i, r := range u {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
		} else if !isHex(string(r)) {
			return false
		}
	}
	return true
}

// isHex reports whether s is only lower-case hex digits.
func isHex(s string) bool {
	return s != "" && strings.Trim(s, "0123456789abcdef") == ""
}

// hexOf is an ID's UUID as hex digits alone.
func hexOf(id string) string {
	_, u, _ := strings.Cut(id, ":")
	return strings.ReplaceAll(u, "-", "")
}

// finder is what one call searches, made under the server's lock.
type finder struct {
	s     *Server
	kinds []string
	// sessions are those whose windows and blocks are searched; several
	// make where name the session.
	sessions []*rsession
	// window is scope.window's: only its blocks are searched.
	window *windowModel
	// caller is the caller's session; ctxBlock its block, when open, and
	// ctxClient its client.
	caller              *rsession
	ctxBlock, ctxClient string
	clients             []*ctrl
	// failed is the result every query gets when a scope matched nothing
	// or several things.
	failed *resolved
}

func (s *Server) finder(kinds []string, ctx *targetContext, scope *targetScope) *finder {
	f := &finder{s: s, kinds: kinds, sessions: s.rsessions}
	if ctx != nil {
		for _, rs := range s.rsessions {
			if s.blocks[ctx.BlockID] != nil && rs.hasBlock(ctx.BlockID) {
				f.caller, f.ctxBlock = rs, ctx.BlockID
			}
		}
		if f.caller == nil {
			f.caller, _ = s.rsession(ctx.SessionID)
		}
		f.ctxClient = ctx.ClientID
	}
	if f.caller != nil {
		f.sessions = []*rsession{f.caller}
	}
	var scoped *rsession
	if scope != nil && strings.TrimSpace(scope.Session) != "" {
		q := strings.TrimSpace(scope.Session)
		all := &finder{s: s, sessions: s.rsessions}
		if found, reason := all.match([]string{"session"}, q); len(found) == 1 {
			scoped, _ = s.rsession(found[0].SessionID)
			f.sessions = []*rsession{scoped}
		} else {
			f.failed = scopeFailed("session", q, found, reason)
		}
	}
	for c := range s.ctrls {
		if _, attached := c.sessions[idOf(scoped)]; c.conn != nil && (scoped == nil || attached) {
			f.clients = append(f.clients, c)
		}
	}
	slices.SortFunc(f.clients, func(a, b *ctrl) int { return a.seq - b.seq })
	if scope != nil && strings.TrimSpace(scope.Window) != "" && f.failed == nil {
		q := strings.TrimSpace(scope.Window)
		if found, reason := f.match([]string{"window"}, q); len(found) == 1 {
			f.window = f.rsessionOf(found[0].SessionID).window(found[0].WindowID)
		} else {
			f.failed = scopeFailed("window", q, found, reason)
		}
	}
	return f
}

func idOf(rs *rsession) string {
	if rs == nil {
		return ""
	}
	return rs.model.ID
}

// scopeFailed is the result of every query when a scope matched nothing
// or several things.
func scopeFailed(kind, q string, found []target, reason string) *resolved {
	r := &resolved{Status: "not_found"}
	switch {
	case reason != "":
		r.Reason = kind + " scope: " + reason
	case len(found) == 0:
		r.Reason = fmt.Sprintf("%s scope: %s %q not found", kind, kind, q)
	}
	if len(found) > 1 {
		r.Status, r.Candidates = "ambiguous", found
		r.Reason = fmt.Sprintf("%s scope: %s %q is ambiguous", kind, kind, q)
	}
	return r
}

func (f *finder) rsessionOf(id string) *rsession {
	rs, _ := f.s.rsession(id)
	return rs
}

// thing is something a search may find, and its full ID.
type thing struct {
	id string
	t  target
}

// things lists what a search finds of a kind, in order.
func (f *finder) things(kind string) []thing {
	var out []thing
	switch kind {
	case "session":
		for _, rs := range f.s.rsessions {
			out = append(out, thing{rs.model.ID, sessionTarget(rs)})
		}
	case "window":
		for _, rs := range f.sessions {
			for _, w := range rs.model.Windows {
				out = append(out, thing{w.ID, f.windowTarget(rs, w)})
			}
		}
	case "block":
		for _, rs := range f.sessions {
			for _, id := range rs.model.blockIDs() {
				if w := rs.placedIn(id); f.window == nil || w == f.window {
					out = append(out, thing{id, f.blockTarget(rs, id)})
				}
			}
		}
	case "client":
		for _, c := range f.clients {
			out = append(out, thing{c.id, target{Kind: "client", ClientID: c.id, Label: c.label, Where: strings.TrimSpace(c.info.Name + " " + c.info.Version)}})
		}
	}
	return out
}

func sessionTarget(rs *rsession) target {
	return target{Kind: "session", SessionID: rs.model.ID, Label: rs.model.Label}
}

func (f *finder) windowTarget(rs *rsession, w *windowModel) target {
	t := target{Kind: "window", SessionID: rs.model.ID, WindowID: w.ID, Label: labelOf(w), Ordinal: slices.Index(rs.model.Windows, w) + 1}
	if len(f.sessions) > 1 {
		t.Where = "in " + rs.model.Label
	}
	return t
}

func (f *finder) blockTarget(rs *rsession, id string) target {
	t := target{Kind: "block", SessionID: rs.model.ID, BlockID: id, Where: "detached"}
	var b *LayoutBlock
	if w := rs.placedIn(id); w != nil {
		n, _, _ := w.locate(id)
		b, t.WindowID, t.LayerID = n.Block, w.ID, w.layerOf(id)
		t.Where = "window " + strconv.Itoa(slices.Index(rs.model.Windows, w)+1)
	} else {
		b = rs.detached(id)
	}
	t.Label = b.Label
	if t.Label == "" {
		t.Label = DefaultBlockLabel(id)
	}
	switch {
	case len(f.sessions) < 2:
	case t.WindowID == "":
		t.Where += " in " + rs.model.Label
	default:
		t.Where += " of " + rs.model.Label
	}
	return t
}

// resolve answers one query.
func (f *finder) resolve(query string) resolved {
	if f.failed != nil {
		r := *f.failed
		r.Query = query
		return r
	}
	q := strings.TrimSpace(query)
	var found []target
	var reason string
	if q == "" {
		found, reason = f.byDefault()
	} else {
		found, reason = f.match(f.kinds, q)
	}
	r := resolved{Query: query, Status: "not_found", Reason: reason}
	switch len(found) {
	case 0:
	case 1:
		r.Status, r.Target = "resolved", &found[0]
	default:
		r.Status, r.Candidates = "ambiguous", found
	}
	return r
}

// match finds what a query names among things of kinds, with why it
// found nothing when there is something to say.
func (f *finder) match(kinds []string, q string) ([]target, string) {
	if kind, _, ok := strings.Cut(q, ":"); ok && slices.Contains(targetKinds, kind) {
		return f.matchID(kinds, kind, q)
	}
	var labels, positions, ends []target
	for _, k := range kinds {
		for _, th := range f.things(k) {
			if strings.EqualFold(th.t.Label, q) {
				labels = append(labels, th.t)
			}
			if n, err := strconv.Atoi(q); err == nil && strings.Trim(q, "0123456789") == "" && th.t.Ordinal == n {
				positions = append(positions, th.t)
			}
			if len(q) >= 4 && len(q) <= 32 && isHex(q) && strings.HasSuffix(hexOf(th.id), q) {
				ends = append(ends, th.t)
			}
		}
	}
	for _, l := range [][]target{labels, positions, ends} {
		if len(l) > 0 {
			return l, ""
		}
	}
	if len(kinds) > 1 {
		return nil, "no " + orList(kinds) + " matched"
	}
	return nil, ""
}

// matchID finds what a full ID of a kind names.
func (f *finder) matchID(kinds []string, kind, id string) ([]target, string) {
	switch {
	case !validID(id):
		return nil, fmt.Sprintf("%q is not a valid %s ID", id, kind)
	case kind == "block" && slices.Contains(kinds, "session") && !slices.Contains(kinds, "block"):
		// A block's full ID names its session, wherever the caller is.
		for _, rs := range f.s.rsessions {
			if f.s.blocks[id] != nil && rs.hasBlock(id) {
				return []target{sessionTarget(rs)}, ""
			}
		}
		return nil, fmt.Sprintf("no open block has ID %q", id)
	case !slices.Contains(kinds, kind) && len(kinds) == 1:
		return nil, fmt.Sprintf("%q is a %s ID, not a %s", id, kind, kinds[0])
	case !slices.Contains(kinds, kind):
		return nil, fmt.Sprintf("%q is a %s ID; expected %s", id, kind, orList(kinds))
	}
	for _, th := range f.things(kind) {
		if th.id == id {
			return []target{th.t}, ""
		}
	}
	return nil, ""
}

// orList names kinds as "a, b, or c".
func orList(kinds []string) string {
	if len(kinds) == 2 {
		return kinds[0] + " or " + kinds[1]
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + ", or " + kinds[len(kinds)-1]
}

// byDefault finds what an empty query names: the default of the most
// specific kind asked for.
func (f *finder) byDefault() ([]target, string) {
	switch {
	case slices.Contains(f.kinds, "block"):
		if f.window != nil {
			return []target{f.blockTarget(f.rsessionOfWindow(f.window), f.window.Focus)}, ""
		}
		for _, rs := range f.sessions {
			if f.ctxBlock != "" && rs.hasBlock(f.ctxBlock) {
				return []target{f.blockTarget(rs, f.ctxBlock)}, ""
			}
		}
		rs, w, others, reason := f.defaultWindow()
		if w == nil {
			return others, reason
		}
		return []target{f.blockTarget(rs, w.Focus)}, ""
	case slices.Contains(f.kinds, "window"):
		rs, w, others, reason := f.defaultWindow()
		if w == nil {
			return others, reason
		}
		return []target{f.windowTarget(rs, w)}, ""
	case slices.Contains(f.kinds, "session"):
		if f.caller != nil {
			return []target{sessionTarget(f.caller)}, ""
		}
		switch all := f.things("session"); len(all) {
		case 0:
			return nil, "no sessions"
		case 1:
			return []target{all[0].t}, ""
		default:
			return targets(all), "multiple sessions are available"
		}
	}
	var apps []target
	for i, th := range f.things("client") {
		if th.id == f.ctxClient {
			return []target{th.t}, ""
		}
		if f.clients[i].info.Kind == "app" {
			apps = append(apps, th.t)
		}
	}
	switch len(apps) {
	case 0:
		return nil, "no app client is connected"
	case 1:
		return apps, ""
	}
	return apps, "multiple app clients are connected"
}

// defaultWindow is the window an empty window query names: the one
// holding the caller's block, or the active window of the session
// searched. Without one, it gives the sessions to choose from and why.
func (f *finder) defaultWindow() (*rsession, *windowModel, []target, string) {
	for _, rs := range f.sessions {
		if w := rs.placedIn(f.ctxBlock); w != nil {
			return rs, w, nil, ""
		}
	}
	switch len(f.sessions) {
	case 0:
		return nil, nil, nil, "no sessions"
	case 1:
	default:
		var sessions []target
		for _, rs := range f.sessions {
			sessions = append(sessions, sessionTarget(rs))
		}
		return nil, nil, sessions, "multiple sessions are available. Pass -s to select one"
	}
	rs := f.sessions[0]
	if w := rs.window(rs.model.Active); w != nil {
		return rs, w, nil, ""
	}
	return nil, nil, nil, "session has no windows"
}

func (f *finder) rsessionOfWindow(w *windowModel) *rsession {
	for _, rs := range f.sessions {
		if slices.Contains(rs.model.Windows, w) {
			return rs
		}
	}
	panic("rex: scope.window's window is in no session searched")
}

func targets(ths []thing) []target {
	out := make([]target, len(ths))
	for i, th := range ths {
		out[i] = th.t
	}
	return out
}

// complete lists what starts with a prefix: for each kind, labels sorted
// ignoring case, window positions in order, then short IDs sorted.
func (f *finder) complete(prefix string) []completion {
	out := []completion{}
	if f.failed != nil {
		return out
	}
	p := strings.TrimSpace(prefix)
	for _, k := range f.kinds {
		ths := f.things(k)
		var labels, ids []completion
		for _, th := range ths {
			if th.t.Label != "" && strings.HasPrefix(strings.ToLower(th.t.Label), strings.ToLower(p)) {
				labels = append(labels, completion{th.t.Label, "label", th.t})
			}
			if short := hexOf(th.id)[26:]; (p == "" || isHex(p)) && strings.HasPrefix(short, p) {
				ids = append(ids, completion{short, "id", th.t})
			}
		}
		slices.SortStableFunc(labels, func(a, b completion) int { return strings.Compare(strings.ToLower(a.Value), strings.ToLower(b.Value)) })
		slices.SortStableFunc(ids, func(a, b completion) int { return strings.Compare(a.Value, b.Value) })
		out = append(out, labels...)
		for _, th := range ths {
			if n := strconv.Itoa(th.t.Ordinal); th.t.Ordinal > 0 && strings.HasPrefix(n, p) {
				out = append(out, completion{n, "ordinal", th.t})
			}
		}
		out = append(out, ids...)
	}
	return out
}
