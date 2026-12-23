//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"gorex/internal/rexlua"
)

// luaHost is what the configuration file's Lua calls reach: the server's
// own methods, as the client the work is for, on any session, attached
// to or not.
type luaHost struct {
	s *Server
	c *ctrl
}

func (h luaHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	return h.call(method, args, true)
}

func (h luaHost) call(method string, args json.RawMessage, anySession bool) (json.RawMessage, error) {
	data, err := h.s.run(h.c, method, args, anySession)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Code == CodeMethodNotFound {
			return nil, &rexlua.NoMethod{Msg: ae.Msg}
		}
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

// Prompt is never reached but for an action, whose host is an
// actionHost: rex.ui fails elsewhere before it asks.
func (h luaHost) Prompt(context.Context, string, rexlua.Prompt, time.Duration) rexlua.Answer {
	return rexlua.Answer{Reason: "unsupported"}
}

// actionHost is what an action of the configuration file calls: a
// luaHost, whose questions the apps answer. asker is the connection the
// action was asked on, and free frees its line of requests.
type actionHost struct {
	luaHost
	asker *wsConn
	free  func()
	// servers are the IDs the client gave its other servers, by name.
	servers map[string]string
}

// CallServer asks the client the action runs for to make a call on
// another of its servers, and waits relayWait at most for its reply.
func (h actionHost) CallServer(server, method string, args json.RawMessage) (json.RawMessage, error) {
	id, ok := h.servers[server]
	if !ok || h.asker == nil {
		return nil, fmt.Errorf("rex.server: no server named %q: the request being handled did not list one", server)
	}
	return h.s.relay(h.asker, id, method, args)
}

func (h actionHost) Prompt(ctx context.Context, action string, p rexlua.Prompt, timeout time.Duration) rexlua.Answer {
	return h.s.prompt(ctx, h.asker, h.free, action, p, timeout)
}

// clientHost is what a client's scripts call: the server's methods, as
// that client. As Rex's, they invoke their own actions alone, which run
// nowhere yet, not the configuration file's.
type clientHost struct{ luaHost }

// Call asks a client's scripts' calls to name sessions the client is
// attached to.
func (h clientHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	return h.call(method, args, false)
}

// eventQueue holds the events a client's scripts have still to handle,
// and whether a goroutine handles them; missing, since the scripts fell
// behind and missed one, until an event finds room again.
type eventQueue struct {
	mu      sync.Mutex
	events  []rexlua.Event
	running bool
	missing bool
}

// maxScriptEvents is how many events a client's scripts may fall behind,
// not counting the one they handle, as Rex's.
const maxScriptEvents = 64

// scriptEventsDropped is the payload of client_script_events_dropped.
type scriptEventsDropped struct {
	SessionID string `json:"session_id"`
	ClientID  string `json:"client_id"`
	EventName string `json:"event_name"`
}

// handleScripts gives an event to the handlers of a client's scripts,
// which run in turn, off the server's lock. An event they set no handler
// for is not theirs; one that finds them too far behind is missed, and
// the first missed since one found room, as in Rex, is told the client
// and the connections that hear every event, under the server's lock.
func (s *Server) handleScripts(c *ctrl, e rexlua.Event) {
	if !c.scripts.Lua.ListensTo(e.Names) {
		return
	}
	q := &c.scriptEvents
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.events) == maxScriptEvents {
		if !q.missing {
			q.missing = true
			p := scriptEventsDropped{SessionID: e.SessionID, ClientID: c.id, EventName: e.Names[0]}
			s.serverEvent("client_script_events_dropped", p, "all")
			if c.conn != nil && c.scope != "all" {
				b, _ := json.Marshal(p)
				c.conn.event(Event{Type: "client_script_events_dropped", Payload: b}, dropped{EventType: "client_script_events_dropped"})
			}
		}
		return
	}
	q.events, q.missing = append(q.events, e), false
	if q.running {
		return
	}
	q.running = true
	go func() {
		for {
			q.mu.Lock()
			if len(q.events) == 0 {
				q.running = false
				q.mu.Unlock()
				return
			}
			e := q.events[0]
			q.events = q.events[1:]
			q.mu.Unlock()
			s.mu.Lock()
			scripts := c.scripts
			s.mu.Unlock()
			if scripts == nil {
				continue
			}
			for _, err := range scripts.Lua.Handle(e, clientHost{luaHost{s, c}}) {
				log.Printf("rex: a handler of client %s's scripts: %v", c.id, err)
			}
		}
	}()
}

// startConfigTimers starts the timers of the configuration file the
// server keeps, if they have not started: those of a load that ran to its
// end, which a reload that fails leaves running. Their calls are made as
// no client, which may use any session.
func (s *Server) startConfigTimers() {
	s.mu.Lock()
	cfg := s.keyConfig
	s.mu.Unlock()
	host := luaHost{s, &ctrl{id: newID("client"), connected: time.Now(), scope: "all", sessions: map[string]attachment{},
		principal: principal{Kind: "peer", Transport: "unix", Display: "the configuration file's timers"}}}
	cfg.Lua.StartTimers(host, func(err error) { log.Printf("rex: rex.after: a timer callback failed: %v", err) })
}

// actionTimeout is how long an action of the configuration file may run.
const actionTimeout = 30 * time.Second

// configAction runs an action the configuration file defines, as
// client.action asks.
func (s *Server) configAction(c *ctrl, in actionIn) (actionOut, error) {
	s.mu.Lock()
	cfg := s.keyConfig
	known := cfg != nil && cfg.Lua != nil && hasAction(cfg.Actions, in.Action)
	scope := rexlua.Scope{SessionID: in.SessionID, BlockID: in.BlockID, ClientID: c.id, Server: in.Server}
	host := actionHost{luaHost: luaHost{s, c}, asker: c.conn, servers: map[string]string{}}
	for _, sv := range in.Servers {
		scope.Servers = append(scope.Servers, sv.Name)
		host.servers[sv.Name] = sv.ID
	}
	after := ""
	if c.conn != nil {
		after, host.free = c.conn.orderedAfter, c.conn.free
	}
	var err error
	// A session of another server is that server's to check.
	if known && in.SessionID != "" && in.Server == "" {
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
	res, queued, err := s.runConfigAction(host, in.Action, in.Args, scope, origin)
	if err != nil {
		return actionOut{}, err
	}
	out := actionOut{Result: res, ClientActions: []queuedAction{}, OrderedAfter: after}
	for _, q := range queued {
		out.ClientActions = append(out.ClientActions, queuedAction{Action: q.Action, Args: q.Args})
	}
	return out, nil
}

// runConfigAction runs an action of the configuration file for scope, as
// host's client, for 30 seconds at most, the time its questions wait
// apart.
func (s *Server) runConfigAction(host actionHost, name string, args json.RawMessage, scope rexlua.Scope, origin string) (json.RawMessage, []rexlua.Queued, error) {
	s.mu.Lock()
	cfg := s.keyConfig
	s.mu.Unlock()
	if cfg == nil || cfg.Lua == nil || !hasAction(cfg.Actions, name) {
		return nil, nil, apiErr(CodeNotFound, "the configuration file defines no action %q", name)
	}
	res, queued, err := cfg.Lua.Act(context.Background(), actionTimeout, name, args, scope, origin, host)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return nil, nil, apiErr(CodeTimeout, "action %q ran for more than %s", name, actionTimeout)
	case errors.Is(err, rexlua.ErrClosed):
		return nil, nil, apiErr(CodeConflict, "action %q: %v: action %q: %v", name, err, name, context.Canceled)
	case err != nil:
		return nil, nil, apiErr(CodeInternal, "%v", err)
	}
	return res, queued, nil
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

// ScriptEvent is an event as a script's handlers have it, when it is one
// they hear: a session's event, by its type, a block's, by its full and
// short names and as block_event, or the server's, by its type. The end
// of the session the script hears is its last. A block's event's ev is
// block_event's fields with its own payload's beside them.
func ScriptEvent(e Event, session string, all bool) (rexlua.Event, bool) {
	fields := map[string]json.RawMessage{}
	ev := rexlua.Event{Names: []string{e.Type}}
	typ, payload, source := e.Type, e.Payload, "server"
	if e.Type == "session_event" {
		var se SessionEvent
		if json.Unmarshal(e.Payload, &se) != nil {
			return rexlua.Event{}, false
		}
		ev.Names, ev.SessionID, typ, payload, source = []string{se.Event.Type}, se.SessionID, se.Event.Type, se.Event.Payload, "session"
		fields["session_id"], _ = json.Marshal(se.SessionID)
		if se.Event.Type == "block_event" {
			var be struct {
				BlockID string          `json:"block_id"`
				Creator string          `json:"creator_name"`
				Name    string          `json:"name"`
				Payload json.RawMessage `json:"payload"`
			}
			json.Unmarshal(payload, &be)
			full := be.Creator + "." + be.Name
			ev.Names = []string{full, "block_event"}
			if short, ok := strings.CutPrefix(full, "com.superlogical."); ok {
				ev.Names = append(ev.Names, short)
			}
			ev.BlockID, payload = be.BlockID, be.Payload
			fields["block_id"], _ = json.Marshal(be.BlockID)
			fields["creator_name"], _ = json.Marshal(be.Creator)
			fields["name"], _ = json.Marshal(be.Name)
		}
	}
	if e.Type == "session_destroyed" {
		var p struct {
			SessionID string `json:"session_id"`
		}
		json.Unmarshal(e.Payload, &p)
		ev.SessionID = p.SessionID
		ev.Last = !all && session != "" && p.SessionID == session
	}
	var own map[string]json.RawMessage
	if json.Unmarshal(payload, &own) == nil {
		for k, v := range own {
			if _, set := fields[k]; !set {
				fields[k] = v
			}
		}
	}
	if len(payload) > 0 {
		fields["payload"] = payload
	}
	fields["type"], _ = json.Marshal(typ)
	fields["source"], _ = json.Marshal(source)
	ev.Fields, _ = json.Marshal(fields)
	return ev, true
}
