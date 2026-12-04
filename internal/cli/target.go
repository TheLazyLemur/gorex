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
// block and session.
func (s *conn) here() map[string]string {
	ctx := map[string]string{}
	for key, env := range map[string]string{"block_id": "REX_BLOCK", "session_id": "REX_SESSION"} {
		if v := os.Getenv(env); v != "" {
			ctx[key] = v
		}
	}
	return ctx
}

// resolve finds what each query names, of one of kinds, in scope,
// failing with status 3 at the first that names nothing or more than one
// thing, whose candidates it lists.
func (s *conn) resolve(kinds []string, scope map[string]string, queries ...string) ([]found, error) {
	kind := strings.Join(kinds, " or ")
	in := map[string]any{"kinds": kinds, "queries": queries, "context": s.here()}
	if len(scope) > 0 {
		in["scope"] = scope
	}
	var out struct {
		Results []struct {
			Query      string  `json:"query"`
			Status     string  `json:"status"`
			Target     *found  `json:"target"`
			Reason     string  `json:"reason"`
			Candidates []found `json:"candidates"`
		} `json:"results"`
	}
	if err := s.call("target.resolve", in, &out); err != nil {
		return nil, err
	}
	if len(out.Results) != len(queries) {
		panic(fmt.Sprintf("target.resolve answered %d queries of %d", len(out.Results), len(queries)))
	}
	var targets []found
	for _, r := range out.Results {
		if r.Status == "resolved" {
			targets = append(targets, *r.Target)
			continue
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
			row := []string{"", c.Label, "…" + shortID(c.id())}
			if c.Where != "" {
				row = append(row, c.Where)
			}
			rows = append(rows, row)
		}
		var b strings.Builder
		table(&b, rows)
		if b.Len() > 0 {
			e.lines = strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		}
		return nil, e
	}
	return targets, nil
}

// where is the session, window and block a command acts in, as -s, -w
// and -b name them.
type where struct{ session, window, block string }

// flags gives a command -s and -w, and -b when it takes a block by flag.
func (w *where) flags(f *pflag.FlagSet, block bool) {
	if block {
		f.StringVarP(&w.block, "block", "b", "", "the `BLOCK` to act on; REX_BLOCK's when it is live, else the focused one")
	}
	f.StringVarP(&w.session, "session", "s", "", "look in `SESSION`")
	f.StringVarP(&w.window, "window", "w", "", "look in `WINDOW`")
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
	ts, err := s.resolve([]string{"block"}, w.scope(), queries...)
	if err != nil {
		return nil, err
	}
	for _, t := range ts[1:] {
		if t.SessionID != ts[0].SessionID {
			return nil, fail(exitFailed, "the blocks are in different sessions")
		}
	}
	return ts, s.attach(ts[0].SessionID)
}
