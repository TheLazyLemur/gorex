package rexlua

import (
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// ServerCaller is a Host that reaches other servers too: those of the
// client an action runs for, through that client.
type ServerCaller interface {
	// CallServer calls a method on the server the client named server.
	CallServer(server, method string, args json.RawMessage) (json.RawMessage, error)
}

// Scope is the session and block calls fill in when they are left out,
// and the client the work is for, empty when there is none.
//
// Servers are the names of the other servers the client reaches, and
// Server the one of them that holds the session and block, empty for
// this one: the calls go there unless they name another.
type Scope struct {
	SessionID string   `json:"session_id,omitempty"`
	BlockID   string   `json:"block_id,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	Server    string   `json:"server,omitempty"`
	Servers   []string `json:"-"`
}

// Queued is a client action rex.client.queue asked for while an action
// ran.
type Queued struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args,omitempty"`
}

// NoMethod is a Call's error for a method the server does not have,
// which rex.session and rex.client raise, as Rex's do, where other
// failures are returned.
type NoMethod struct{ Msg string }

func (e *NoMethod) Error() string { return e.Msg }

// maxDepth is how deep rex.invoke may nest.
const maxDepth = 16

func init() {
	bodies["rex.call"] = (*run).call
	bodies["rex.block.call"] = (*run).blockCall
	bodies["rex.invoke"] = (*run).invoke
	bodies["rex.client.queue"] = (*run).queue
	bodies["rex.server"] = (*run).server
	bodies["rex.servers"] = (*run).servers
	forwarded["session"] = (*run).sessionCall
	forwarded["client"] = (*run).clientCall
}

// call is rex.call(method[, args]).
func (r *run) call(L *lua.LState) int { return r.callOn(L, r.scope.Server) }

// callOn is rex.call on a server, "" for this one.
func (r *run) callOn(L *lua.LState, server string) int {
	method := L.CheckString(1)
	return r.request(L, server, "rex.call", method, L.Get(2), nil)
}

// sessionCall is rex.session.<method>(args) on a server: the session
// filled in when args leaves it out and the server holds it.
func (r *run) sessionCall(L *lua.LState, server, method string) int {
	return r.request(L, server, "rex.session."+method, "session."+method, L.Get(1), func(t map[string]any) error {
		if _, ok := t["session_id"]; ok {
			return nil
		}
		if s := handleSession(L.Get(1), server); s != "" {
			t["session_id"] = s
		} else if r.scope.SessionID != "" && server == r.scope.Server {
			t["session_id"] = r.scope.SessionID
		}
		return nil
	})
}

// clientCall is rex.client.<method>(args) on a server: the client the
// work is for filled in when args leaves it out, and without one, nil
// and why, as Rex's.
func (r *run) clientCall(L *lua.LState, server, method string) int {
	return r.request(L, server, "rex.client."+method, "client."+method, L.Get(1), func(t map[string]any) error {
		if _, ok := t["client_id"]; ok {
			return nil
		}
		if r.scope.ClientID == "" {
			return errors.New("no client asked for this work: pass client_id")
		}
		t["client_id"] = r.scope.ClientID
		return nil
	})
}

// server is rex.server(name): the calls of a server of the client's, by
// the name the client gave it, as rex.call, rex.session, rex.block and
// rex.block.call make them.
func (r *run) server(L *lua.LState) int {
	name := L.CheckString(1)
	if r.ctx == configLoad {
		L.RaiseError("rex.server: not while the file loads, as API calls run from actions and key handlers once it has loaded")
	}
	if r.ctx == pluginLoad {
		L.RaiseError("rex.server cannot be used while the file loads: it chooses the server for an API call, and API calls run from actions and key handlers after the file has loaded")
	}
	if !slices.Contains(r.scope.Servers, name) {
		L.RaiseError("rex.server: no server named %q: the request being handled did not list one", name)
	}
	t, session, block := L.NewTable(), L.NewTable(), L.NewTable()
	t.RawSetString("call", L.NewFunction(func(L *lua.LState) int { return r.callOn(L, name) }))
	r.forward(L, session, "session", works, func(L *lua.LState, m string) int { return r.sessionCall(L, name, m) })
	block.RawSetString("call", L.NewFunction(func(L *lua.LState) int { return r.blockCallOn(L, name) }))
	callable(L, block, L.NewFunction(func(L *lua.LState) int { return r.blockOn(L, name) }))
	t.RawSetString("session", session)
	t.RawSetString("block", block)
	L.Push(t)
	return 1
}

// servers is rex.servers(): the names of the client's other servers.
func (r *run) servers(L *lua.LState) int {
	t := L.NewTable()
	for _, name := range r.scope.Servers {
		t.Append(lua.LString(name))
	}
	L.Push(t)
	return 1
}

// blockCall is rex.block.call(creator, method[, args]): the block's
// method, its session and block filled in when args leaves them out.
func (r *run) blockCall(L *lua.LState) int { return r.blockCallOn(L, r.scope.Server) }

// blockCallOn is rex.block.call on a server, the session and block
// filled in when the server holds them.
func (r *run) blockCallOn(L *lua.LState, server string) int {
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
	if _, ok := in["session_id"]; !ok {
		if s := handleSession(L.Get(3), server); s != "" {
			in["session_id"] = s
		} else if r.scope.SessionID != "" && server == r.scope.Server {
			in["session_id"] = r.scope.SessionID
		}
	}
	if _, ok := in["block_id"]; !ok && r.scope.BlockID != "" && server == r.scope.Server {
		in["block_id"] = r.scope.BlockID
	}
	if r.ownMethod(in["block_id"]) {
		return failed(L, callsItself)
	}
	if args != nil {
		in["args"] = args
	}
	return r.send(L, server, "rex.block.call", method, in)
}

// request calls method on a server for the function fn with v as its
// arguments, an empty object when v is nil; fill completes a table's,
// or fails the call.
func (r *run) request(L *lua.LState, server, fn, method string, v lua.LValue, fill func(map[string]any) error) int {
	args, err := goValue(v)
	if err != nil {
		return failed(L, err.Error())
	}
	if args == nil {
		args = map[string]any{}
	}
	if t, ok := args.(map[string]any); ok && fill != nil {
		if err := fill(t); err != nil {
			if r.ctx == pluginLoad {
				r.warn(r.where(L), fn+": "+err.Error())
			}
			return failed(L, err.Error())
		}
	}
	return r.send(L, server, fn, method, args)
}

// send calls method on a server, "" for this one, for the function fn,
// giving Lua its result, or nil and why it failed; a client's scripts,
// as they load, report the failure as a warning too, as Rex's do.
func (r *run) send(L *lua.LState, server, fn, method string, args any) int {
	b, err := json.Marshal(args)
	if err != nil {
		return failed(L, err.Error())
	}
	if r.plugin != nil {
		return r.await(L, fn, func(r *run) (json.RawMessage, error) { return r.reach(server, fn, method, b) }, fromJSON)
	}
	out, err := r.reach(server, fn, method, b)
	var nm *NoMethod
	if base, name, _ := strings.Cut(method, "."); errors.As(err, &nm) && fn == "rex."+method && forwarded[base] != nil {
		L.RaiseError("%s: no such method%s", method, didYouMean(name, members[base]))
	}
	if err != nil {
		if r.ctx == clientLoad {
			r.warn(r.where(L), fn+": "+err.Error())
		}
		return failed(L, err.Error())
	}
	L.Push(fromJSON(L, out))
	if server != "" {
		// A call another server made gives no error beside its result, as
		// Rex's.
		L.Push(lua.LNil)
		return 2
	}
	return 1
}

// await is how a plugin's callback asks the server: it pauses, other
// callbacks running meanwhile, until call has its answer, and then has what
// value makes of it, or nil and why it failed. call is given a run of its
// own, as the plugin's is not its goroutine's. What cannot pause raises an
// error for the function fn.
func (r *run) await(L *lua.LState, fn string, call func(*run) (json.RawMessage, error), value func(*lua.LState, json.RawMessage) lua.LValue) int {
	if why := r.whyNoWait(L, "draw cannot wait for an answer, so make the call in another callback and keep what it returns"); why != "" {
		L.RaiseError("%s: cannot call the API here: %s", fn, why)
	}
	var out json.RawMessage
	var err error
	done := make(chan struct{})
	own := &run{host: r.host, plugin: r.plugin}
	if r.scope.BlockID != "" && fn != "rex.call" && fn != "rex.invoke" {
		own.host = blockHost{r.host.(PluginHost), r.scope.SessionID}
	}
	go func() {
		defer close(done)
		out, err = call(own)
	}()
	r.paused = &pause{done: done, values: func(L *lua.LState) []lua.LValue {
		if err != nil {
			return []lua.LValue{lua.LNil, lua.LString(err.Error())}
		}
		return []lua.LValue{value(L, out)}
	}}
	return L.Yield()
}

// callsItself is why a block's callback cannot call a method of the block.
const callsItself = "a block cannot call its own methods, because it would wait for itself. Call the function on self instead"

// ownMethod reports whether the running callback, a plugin's block's, would
// wait for itself: the block is its own.
func (r *run) ownMethod(block any) bool {
	return r.plugin != nil && r.scope.BlockID != "" && block == r.scope.BlockID
}

// reach calls method on a server, "" for this one, for the function fn.
func (r *run) reach(server, fn, method string, args json.RawMessage) (json.RawMessage, error) {
	if r.plugin == nil {
		defer r.L.PauseProfile()()
	}
	if sc, ok := r.host.(ServerCaller); ok && server != "" {
		return sc.CallServer(server, method, args)
	}
	if server != "" {
		return nil, fmt.Errorf("%s: no server named %q here", fn, server)
	}
	return r.host.Call(method, args)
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
		// As a call that succeeded: the result, and no error.
		L.Push(res)
		L.Push(lua.LNil)
		return 2
	}
	if r.ctx == configLater {
		return failed(L, fmt.Sprintf("unknown action %q", name))
	}
	if r.plugin != nil {
		switch why := r.whyNoWait(L, "draw"); {
		case why == "draw":
			L.RaiseError("rex.invoke: draw cannot wait for an answer, so run the action in another callback")
		case why != "" && r.ctx == pluginLoad:
			L.RaiseError("rex.invoke: cannot run %q here: %s", name, why)
		case why != "":
			L.RaiseError("rex.invoke: cannot wait here: %s", why)
		}
		scope := r.scope
		return r.await(L, "rex.invoke", func(r *run) (json.RawMessage, error) { return r.host.Invoke(name, raw, scope) }, fromJSON)
	}
	resume := L.PauseProfile()
	out, err := r.host.Invoke(name, raw, r.scope)
	resume()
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
		resume := L.PauseProfile()
		err := r.host.Perform(name, args)
		resume()
		if err != nil {
			L.RaiseError("rex.client.queue: performing %q: %v", name, err)
		}
	case r.queued != nil:
		*r.queued = append(*r.queued, Queued{Action: name, Args: args})
	case r.ctx == clientLoad:
		L.RaiseError("rex.client.queue: no client asks for anything while the scripts load, so %q has none to perform it", name)
	case r.plugin != nil && r.thread == nil:
		L.RaiseError("rex.client.queue: no client in scope to perform %q: nothing is being invoked", name)
	case r.inTimer || r.plugin != nil:
		L.RaiseError("rex.client.queue: no client in scope to perform %q: no client started this callback", name)
	default:
		L.RaiseError("rex.client.queue: only an action queues client actions, which its result carries; a function bound to a key cannot")
	}
	return 0
}

// didYouMean is what a misspelt name is told of: the nearest of names,
// as Rex's suggests one, else nothing.
func didYouMean(name string, names []string) string {
	best := nearest(name, names)
	if best == "" {
		return ""
	}
	return ". Did you mean " + best + "?"
}

// nearest is the one of names that name is likely a misspelling of, as
// Rex finds one, or "".
func nearest(name string, names []string) string {
	best, near := "", 3
	for _, n := range names {
		if d := distance(name, n); d <= min(2, len(n)/3) && d < near {
			best, near = n, d
		}
	}
	return best
}

// distance is the edits between a and b, a swap of two neighbours one.
func distance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}
