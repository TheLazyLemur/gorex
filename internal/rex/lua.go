//go:build darwin || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"gorex/internal/rexlua"
)

// luaHost is what the configuration file's Lua calls reach: the server's
// own methods, as the client the work is for.
type luaHost struct {
	s *Server
	c *ctrl
}

func (h luaHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	data, err := h.s.run(h.c, method, args)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			return nil, errors.New(ae.Msg)
		}
		return nil, err
	}
	return json.Marshal(data)
}

// Invoke is never reached for the configuration file, which invokes its
// own actions alone.
func (h luaHost) Invoke(name string, _ json.RawMessage, _ rexlua.Scope) (json.RawMessage, error) {
	return nil, apiErr(CodeNotFound, "unknown action %q", name)
}

// Perform is never reached in the server, where rex.client.queue queues.
func (h luaHost) Perform(action string, _ json.RawMessage) error {
	return apiErr(CodeConflict, "no client to perform %q", action)
}

// actionTimeout is how long an action of the configuration file may run.
const actionTimeout = 30 * time.Second

// configAction runs an action the configuration file defines, as
// client.action asks.
func (s *Server) configAction(c *ctrl, in actionIn) (actionOut, error) {
	s.mu.Lock()
	cfg := s.keyConfig
	known := cfg != nil && cfg.Lua != nil && hasAction(cfg.Actions, in.Action)
	scope := rexlua.Scope{SessionID: in.SessionID, BlockID: in.BlockID, ClientID: c.id}
	after := ""
	if c.conn != nil {
		after = c.conn.orderedAfter
	}
	var err error
	if known && in.SessionID != "" {
		var rs *rsession
		if rs, err = s.rsession(in.SessionID); err == nil && scope.BlockID == "" {
			scope.BlockID = rs.focused()
		}
	}
	s.mu.Unlock()
	switch {
	case !known:
		return actionOut{}, apiErr(CodeNotFound, "the configuration file defines no action %q", in.Action)
	case err != nil:
		return actionOut{}, err
	}
	origin := in.Origin
	if origin != "key" && origin != "palette" {
		origin = "api"
	}
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	res, queued, err := cfg.Lua.Act(ctx, in.Action, in.Args, scope, origin, luaHost{s, c})
	switch {
	case ctx.Err() != nil:
		return actionOut{}, apiErr(CodeTimeout, "action %q ran for more than %s", in.Action, actionTimeout)
	case err != nil:
		return actionOut{}, apiErr(CodeInternal, "%v", err)
	}
	out := actionOut{Result: res, ClientActions: []queuedAction{}, OrderedAfter: after}
	for _, q := range queued {
		out.ClientActions = append(out.ClientActions, queuedAction{Action: q.Action, Args: q.Args})
	}
	return out, nil
}

// hasAction reports whether actions has one named name.
func hasAction(actions []rexlua.Action, name string) bool {
	for _, a := range actions {
		if a.Name == name {
			return true
		}
	}
	return false
}

// configActions are the configuration file's actions, as the keymap
// lists them, under the server's lock.
func (s *Server) configActions() []clientAction {
	var out []clientAction
	if s.keyConfig == nil {
		return out
	}
	for _, a := range s.keyConfig.Actions {
		out = append(out, clientAction{Name: a.Name, Kind: a.Kind, Title: a.Title, Description: a.Description, Category: a.Category,
			Keywords: a.Keywords, Args: a.Args, Repeats: a.Repeats, Source: a.Source})
	}
	return out
}
