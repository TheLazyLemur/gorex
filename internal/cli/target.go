package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"
)

// found is what target.resolve says a query names.
type found struct {
	Kind      string `json:"kind"`
	SessionID string `json:"session_id"`
	WindowID  string `json:"window_id"`
	BlockID   string `json:"block_id"`
	ClientID  string `json:"client_id"`
	Label     string `json:"label"`
	Where     string `json:"where"`
}

// id is the full ID of what was found, of its own kind.
func (f found) id() string {
	return map[string]string{"session": f.SessionID, "window": f.WindowID, "block": f.BlockID, "client": f.ClientID}[f.Kind]
}

// here is where the command runs, for target.resolve: the terminal's
// block and session, each left out when it is not an ID of its kind, as
// Rex's CLI leaves them.
func (s *conn) here() map[string]string {
	ctx := map[string]string{}
	for key, env := range map[string]string{"block_id": "REX_BLOCK", "session_id": "REX_SESSION"} {
		if v := os.Getenv(env); strings.HasPrefix(v, strings.TrimSuffix(key, "_id")+":") {
			ctx[key] = v
		}
	}
	return ctx
}

// answer is what target.resolve says of one query.
type answer struct {
	Query      string  `json:"query"`
	Status     string  `json:"status"`
	Target     *found  `json:"target"`
	Reason     string  `json:"reason"`
	Candidates []found `json:"candidates"`
}

// lookup asks target.resolve what each query names, of one of kinds, in
// scope.
func (s *conn) lookup(kinds []string, scope map[string]string, queries ...string) ([]answer, error) {
	in := map[string]any{"kinds": kinds, "queries": queries, "context": s.here()}
	if len(scope) > 0 {
		in["scope"] = scope
	}
	var out struct {
		Results []answer `json:"results"`
	}
	if err := s.call("target.resolve", in, &out); err != nil {
		return nil, err
	}
	if len(out.Results) != len(queries) {
		panic(fmt.Sprintf("target.resolve answered %d queries of %d", len(out.Results), len(queries)))
	}
	return out.Results, nil
}

// resolve finds what each query names, of one of kinds, in scope,
// failing with status 3 at the first that names nothing or more than one
// thing, whose candidates it lists.
func (s *conn) resolve(kinds []string, scope map[string]string, queries ...string) ([]found, error) {
	answers, err := s.lookup(kinds, scope, queries...)
	if err != nil {
		return nil, err
	}
	var targets []found
	for _, r := range answers {
		if r.Status != "resolved" {
			return nil, r.failure(kinds)
		}
		targets = append(targets, *r.Target)
	}
	return targets, nil
}

// failure is the error of an answer that names nothing or more than one
// thing, with its candidates.
func (r answer) failure(kinds []string) error {
	// As Rex's: block or window; block, window, or session.
	kind := strings.Join(kinds, " or ")
	if len(kinds) > 2 {
		kind = strings.Join(kinds[:len(kinds)-1], ", ") + ", or " + kinds[len(kinds)-1]
	}
	name := "default"
	if strings.TrimSpace(r.Query) != "" {
		name = fmt.Sprintf("%q", r.Query)
	}
	msg := fmt.Sprintf("%s target %s not found", kind, name)
	if r.Status == "ambiguous" {
		msg = fmt.Sprintf("%s target %s is ambiguous", kind, name)
	}
	if r.Reason != "" {
		msg += ": " + r.Reason
	}
	e := fail(exitTarget, "%s", msg)
	var rows [][]string
	for _, c := range r.Candidates {
		rows = append(rows, []string{"", c.Label, "…" + shortID(c.id()), c.Where})
	}
	var b strings.Builder
	table(&b, rows)
	if b.Len() > 0 {
		e.lines = strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	}
	return e
}

// where is the session, window and block a command acts in, as -s, -w
// and -b name them.
type where struct{ session, window, block string }

// flags gives a command -s and -w, and -b when it takes a block by flag.
func (w *where) flags(f *pflag.FlagSet, block bool) {
	if block {
		w.blockFlag(f)
	}
	f.StringVarP(&w.session, "session", "s", "", "look in `SESSION`")
	f.StringVarP(&w.window, "window", "w", "", "look in `WINDOW`")
}

// blockFlag gives a command -b alone, for one whose own flag comes between
// it and -s, as send's --submit does in Rex.
func (w *where) blockFlag(f *pflag.FlagSet) {
	f.StringVarP(&w.block, "block", "b", "", "the `BLOCK` to act on; REX_BLOCK's when it is live, else the focused one")
}

// scope is where target.resolve looks: the session and window asked for,
// as they were written.
func (w where) scope() map[string]string {
	scope := map[string]string{}
	if w.session != "" {
		scope["session"] = w.session
	}
	if w.window != "" {
		scope["window"] = w.window
	}
	return scope
}

// attach attaches to a session, as every method that acts in one needs.
func (s *conn) attach(session string) error {
	return s.call("session.attach", map[string]any{"session_id": session}, nil)
}

// session resolves -s, or the session the command runs in, and attaches
// to it.
func (s *conn) session(w where) (found, error) {
	t, err := s.resolve([]string{"session"}, nil, w.session)
	if err != nil {
		return found{}, err
	}
	return t[0], s.attach(t[0].SessionID)
}

// blocks resolves queries as blocks in w's scope, all in one session,
// and attaches to it.
func (s *conn) blocks(w where, queries ...string) ([]found, error) {
	return s.targets("block", w, queries...)
}

// targets resolves queries as things of kind in w's scope, all in one
// session, and attaches to it.
func (s *conn) targets(kind string, w where, queries ...string) ([]found, error) {
	ts, err := s.resolve([]string{kind}, w.scope(), queries...)
	if err != nil {
		return nil, err
	}
	for _, t := range ts[1:] {
		if t.SessionID != ts[0].SessionID {
			return nil, fail(exitFailed, "the %ss are in different sessions", kind)
		}
	}
	return ts, s.attach(ts[0].SessionID)
}

// listed is the sessions a listing covers, and whether they are every
// session: all of them with all, or when no session is named and the
// default could be more than one; else the one named, or the default.
func (s *conn) listed(session string, all bool) ([]found, bool, error) {
	if !all {
		r, err := s.lookup([]string{"session"}, nil, session)
		if err != nil {
			return nil, false, err
		}
		switch {
		case r[0].Status == "resolved":
			return []found{*r[0].Target}, false, nil
		case session != "" || r[0].Status != "ambiguous":
			return nil, false, r[0].failure([]string{"session"})
		}
	}
	var list struct {
		Sessions []found `json:"sessions"`
	}
	if err := s.call("session.list", map[string]any{}, &list); err != nil {
		return nil, false, err
	}
	for i := range list.Sessions {
		list.Sessions[i].Kind = "session"
	}
	return list.Sessions, true, nil
}
