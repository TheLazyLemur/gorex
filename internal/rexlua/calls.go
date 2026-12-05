package rexlua

import (
	gocontext "context"
	"encoding/json"
	"fmt"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// Host is what Lua's calls reach: the server's methods, as the client
// the work is for, for the configuration file and a client's scripts; a
// connection of the CLI's, for a script rex do runs.
type Host interface {
	// Call calls a method with its arguments; an error's text is what
	// Lua is given.
	Call(method string, args json.RawMessage) (json.RawMessage, error)
	// Invoke runs an action the run does not define itself, for scope:
	// the configuration file's, for a script or a client's scripts. The
	// configuration file invokes its own actions alone, and its host
	// fails.
	Invoke(name string, args json.RawMessage, scope Scope) (json.RawMessage, error)
	// Perform asks a client to perform one of its own actions at once,
	// for rex.client.queue in a script.
	Perform(action string, args json.RawMessage) error
	// Prompt asks the person the question an action's rex.ui asks, for
	// timeout at most, until ctx ends, and returns how it ended.
	Prompt(ctx gocontext.Context, action string, p Prompt, timeout time.Duration) Answer
}

// Scope is the session and block calls fill in when they are left out,
// and the client the work is for, empty when there is none.
type Scope struct {
	SessionID string `json:"session_id,omitempty"`
	BlockID   string `json:"block_id,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
}

// Queued is a client action rex.client.queue asked for while an action
// ran.
type Queued struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// maxDepth is how deep rex.invoke may nest.
const maxDepth = 16

func init() {
	bodies["rex.call"] = (*run).call
	bodies["rex.block.call"] = (*run).blockCall
	bodies["rex.invoke"] = (*run).invoke
	bodies["rex.client.queue"] = (*run).queue
	for _, m := range members["session"] {
		bodies["rex.session."+m] = func(r *run, L *lua.LState) int { return r.sessionCall(L, m) }
	}
}

// call is rex.call(method[, args]).
func (r *run) call(L *lua.LState) int {
	method := L.CheckString(1)
	return r.request(L, "rex.call", method, L.Get(2), nil)
}

// sessionCall is rex.session.<method>(args): the session filled in when
// args leaves it out.
func (r *run) sessionCall(L *lua.LState, method string) int {
	return r.request(L, "rex.session."+method, "session."+method, L.Get(1), func(t map[string]any) {
		if _, ok := t["session_id"]; !ok && r.scope.SessionID != "" {
			t["session_id"] = r.scope.SessionID
		}
	})
}

// blockCall is rex.block.call(creator, method[, args]): the block's
// method, its session and block filled in when args leaves them out.
func (r *run) blockCall(L *lua.LState) int {
	method := L.CheckString(1) + "." + L.CheckString(2)
	args, err := goValue(L.Get(3))
	if err != nil {
		return failed(L, err.Error())
	}
	in := map[string]any{}
	if t, ok := args.(map[string]any); ok {
		for _, f := range []string{"session_id", "block_id"} {
			if v, ok := t[f]; ok {
				in[f] = v
				delete(t, f)
			}
		}
	}
	if _, ok := in["session_id"]; !ok && r.scope.SessionID != "" {
		in["session_id"] = r.scope.SessionID
	}
	if _, ok := in["block_id"]; !ok && r.scope.BlockID != "" {
		in["block_id"] = r.scope.BlockID
	}
	if args != nil {
		in["args"] = args
	}
	return r.send(L, "rex.block.call", method, in)
}

// request calls method for the function fn with v as its arguments, an
// empty object when v is nil; fill completes a table's.
func (r *run) request(L *lua.LState, fn, method string, v lua.LValue, fill func(map[string]any)) int {
	args, err := goValue(v)
	if err != nil {
		return failed(L, err.Error())
	}
	if args == nil {
		args = map[string]any{}
	}
	if t, ok := args.(map[string]any); ok && fill != nil {
		fill(t)
	}
	return r.send(L, fn, method, args)
}

// send calls method for the function fn, giving Lua its result, or nil
// and why it failed; a client's scripts, as they load, report the failure
// as a warning too, as Rex's do.
func (r *run) send(L *lua.LState, fn, method string, args any) int {
	b, err := json.Marshal(args)
	if err != nil {
		return failed(L, err.Error())
	}
	out, err := r.host.Call(method, b)
	if err != nil {
		if r.ctx == clientLoad {
			r.warn(r.where(L), fn+": "+err.Error())
		}
		return failed(L, err.Error())
	}
	L.Push(fromJSON(L, out))
	return 1
}

// invoke is rex.invoke(name[, args]): an action the run defines, else,
// but in the configuration file, one its host runs. It returns the
// action's result, or nil and why it failed.
func (r *run) invoke(L *lua.LState) int {
	name := L.CheckString(1)
	args, err := goValue(L.Get(2))
	if err != nil {
		return failed(L, err.Error())
	}
	if args == nil {
		args = map[string]any{}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return failed(L, err.Error())
	}
	if r.depth >= maxDepth {
		return failed(L, fmt.Sprintf("rex.invoke: actions nest %d deep at most", maxDepth))
	}
	// A client's scripts define actions that run nowhere yet, as Rex's.
	if a := r.actions.find(name); a != nil && r.ctx != clientLoad && r.ctx != clientLater {
		origin := "script"
		if r.ctx == configLater {
			origin = r.origin
		}
		res, queued, err := r.act(L, a, raw, r.scope, origin)
		if err != nil {
			return failed(L, err.Error())
		}
		// What it queued the client performs after the action invoking it,
		// as Rex's.
		if r.queued != nil {
			*r.queued = append(*r.queued, queued...)
		}
		L.Push(res)
		return 1
	}
	if r.ctx == configLater {
		return failed(L, fmt.Sprintf("unknown action %q", name))
	}
	out, err := r.host.Invoke(name, raw, r.scope)
	if err != nil {
		return failed(L, err.Error())
	}
	if out == nil {
		L.Push(lua.LNil)
		return 1
	}
	L.Push(fromJSON(L, out))
	return 1
}

// queue is rex.client.queue(name[, args]): within an action, the client
// performs it once the action has run; in a script, at once.
func (r *run) queue(L *lua.LState) int {
	name := L.CheckString(1)
	var args json.RawMessage
	if v := L.Get(2); v != lua.LNil {
		g, err := goValue(v)
		if err != nil {
			L.RaiseError("rex.client.queue: %v", err)
		}
		args, _ = json.Marshal(g)
	}
	switch {
	case r.ctx == scriptLoad || r.ctx == scriptLater:
		if err := r.host.Perform(name, args); err != nil {
			L.RaiseError("rex.client.queue: performing %q: %v", name, err)
		}
	case r.queued != nil:
		*r.queued = append(*r.queued, Queued{Action: name, Args: args})
	case r.ctx == clientLoad:
		L.RaiseError("rex.client.queue: no client asks for anything while the scripts load, so %q has none to perform it", name)
	default:
		L.RaiseError("rex.client.queue: only an action queues client actions, which its result carries; a function bound to a key cannot")
	}
	return 0
}
