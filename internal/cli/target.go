package cli

import (
	"fmt"
	"os"
	"strings"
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

// resolve finds what each query names, all of kind, in scope, failing
// with status 3 at the first that names nothing or more than one thing,
// whose candidates it lists.
func (s *conn) resolve(kind string, scope map[string]string, queries ...string) ([]found, error) {
	in := map[string]any{"kinds": []string{kind}, "queries": queries, "context": s.here()}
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
