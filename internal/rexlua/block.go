package rexlua

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// blockHandle is what rex.block([block[, options]]) gives: a block, on
// a server, "" for this one, whose methods h:<method>(args) calls, as
// Rex's handles; with a type, its methods are that block type's.
type blockHandle struct {
	r                            *run
	server, session, block, kind string
}

func init() {
	bodies["rex.block"] = (*run).block
}

// block is rex.block([block[, options]]) on this server.
func (r *run) block(L *lua.LState) int { return r.blockOn(L, r.scope.Server) }

// blockOn is rex.block([block[, options]]) on a server, "" for this one:
// a handle of the block named by ID, label or handle, or of the current
// block. The work's session and block are current on its own server
// alone. A label is looked up in the current session, or in options'
// session; a full ID in every session of this server, or in options'
// session. One that names no single block gives nil and why. While the
// configuration file loads, a good argument gives nil and why too, as
// nothing can be called then.
func (r *run) blockOn(L *lua.LState, server string) int {
	h := &blockHandle{r: r, server: server}
	var current string
	if server == r.scope.Server {
		h.session, current = r.scope.SessionID, r.scope.BlockID
	}
	scope, kind, kindSet := blockOptions(L)
	query := ""
	switch v := L.Get(1).(type) {
	case *lua.LNilType:
		if scope == "" {
			if current == "" {
				L.RaiseError(`rex.block: there is no current block, so pass a block ID or label, such as rex.block("tests")`)
			}
			h.block, h.kind = current, kind
			L.Push(h.value(L))
			return 1
		}
	case *lua.LUserData:
		other, ok := v.Value.(*blockHandle)
		if !ok {
			L.ArgError(1, "block ID, label or block handle expected, got userdata")
		}
		if scope != "" {
			L.ArgError(2, "a block handle already has its session, so leave session out")
		}
		if r.ctx == configLoad {
			return r.cannotCall(L, "rex.block")
		}
		*h = *other
		if kindSet {
			h.kind = kind
		}
		L.Push(h.value(L))
		return 1
	case lua.LString:
		query = string(v)
	default:
		L.ArgError(1, "block ID, label or block handle expected, got "+v.Type().String())
	}
	if r.ctx == configLoad {
		return r.cannotCall(L, "rex.block")
	}
	session, block, own := h.session, current, ""
	if r.plugin != nil && current != "" {
		own = h.session
	}
	if rest, ok := strings.CutPrefix(query, "block:"); ok && isUUID(rest) && server == "" {
		// A full ID is found in any session of this server, as Rex
		// 1.0.2-preview.2's; on a server the client calls for the work,
		// it is still looked for in the work's session there.
		session, block = "", ""
	}
	if r.plugin != nil {
		return r.await(L, "rex.block", func(r *run) (json.RawMessage, error) {
			var err error
			h.session, h.block, err = r.findBlock(server, session, block, scope, query)
			switch {
			case err != nil || own == "" || h.session == own:
			case scope != "":
				err = fmt.Errorf("a block can only reach its own session, and %q does not name it", scope)
			default:
				err = notHere(query)
			}
			return nil, err
		}, func(L *lua.LState, _ json.RawMessage) lua.LValue {
			h.kind = kind
			return h.value(L)
		})
	}
	var err error
	if h.session, h.block, err = r.findBlock(server, session, block, scope, query); err != nil {
		if r.ctx == clientLoad {
			r.warn(r.where(L), "rex.block: "+err.Error())
		}
		return failed(L, err.Error())
	}
	h.kind = kind
	L.Push(h.value(L))
	return 1
}

// blockOptions is rex.block's second argument: a block type name, or a
// table of a session to search, by ID, label or block handle, and a
// type, raising as Rex's for anything else. kindSet says a type was
// given.
func blockOptions(L *lua.LState) (scope, kind string, kindSet bool) {
	switch v := L.Get(2).(type) {
	case *lua.LNilType:
		return "", "", false
	case lua.LString:
		return "", string(v), true
	case *lua.LTable:
		v.ForEach(func(k, e lua.LValue) {
			name, ok := k.(lua.LString)
			switch {
			case !ok:
				L.ArgError(2, `options must be named, as in { session = "build" }`)
			case name == "session":
				switch s := e.(type) {
				case lua.LString:
					if s == "" {
						L.ArgError(2, "session must not be empty")
					}
					scope = string(s)
				case *lua.LUserData:
					h, ok := s.Value.(*blockHandle)
					if !ok {
						L.ArgError(2, "session must be a session ID, label or block handle")
					}
					// A block's full ID names the session that holds it.
					scope = h.block
				default:
					L.ArgError(2, "session must be a session ID, label or block handle, got "+e.Type().String())
				}
			case name == "type":
				s, ok := e.(lua.LString)
				if !ok || s == "" {
					L.ArgError(2, `type must be a block type name, such as "com.superlogical.terminal"`)
				}
				kind, kindSet = string(s), true
			default:
				L.ArgError(2, fmt.Sprintf("unknown option %q, expected session or type", string(name)))
			}
		})
		return scope, kind, kindSet
	}
	L.ArgError(2, `block type name or options table expected, such as "com.superlogical.terminal" or { session = "build" }`)
	return "", "", false
}

// handleSession is the session of the block handle that args' block_id
// holds on server, which Rex's calls take when session_id is left out,
// or "" when it holds none.
func handleSession(args lua.LValue, server string) string {
	t, _ := args.(*lua.LTable)
	if t == nil {
		return ""
	}
	ud, _ := t.RawGetString("block_id").(*lua.LUserData)
	if ud == nil {
		return ""
	}
	h, _ := ud.Value.(*blockHandle)
	if h == nil || h.server != server {
		return ""
	}
	return h.session
}

// findBlock asks target.resolve on a server for the session and ID of
// the one block query names, where the work runs: in session and block
// when set, or in the session scope names when set.
func (r *run) findBlock(server, session, block, scope, query string) (string, string, error) {
	in := map[string]any{"kinds": []string{"block"}, "queries": []string{query}}
	if scope != "" {
		in["scope"] = map[string]string{"session": scope}
	}
	context := map[string]string{}
	for k, v := range map[string]string{"session_id": session, "block_id": block} {
		if v != "" {
			context[k] = v
		}
	}
	// Rex's leaves out a context with nothing in it.
	if len(context) > 0 {
		in["context"] = context
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "", "", err
	}
	raw, err := r.reach(server, "rex.block", "target.resolve", b)
	if err != nil {
		return "", "", err
	}
	var out struct {
		Results []struct {
			Status     string `json:"status"`
			Reason     string `json:"reason"`
			Candidates []any  `json:"candidates"`
			Target     *struct {
				SessionID string `json:"session_id"`
				BlockID   string `json:"block_id"`
			} `json:"target"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", "", err
	}
	if len(out.Results) != 1 {
		// The answer may come from another server, so it fails the call
		// rather than the process.
		return "", "", fmt.Errorf("target.resolve answered %d queries of 1", len(out.Results))
	}
	res := out.Results[0]
	switch {
	case res.Status == "resolved":
		return res.Target.SessionID, res.Target.BlockID, nil
	case res.Reason != "":
		return "", "", errors.New(res.Reason)
	case res.Status == "ambiguous":
		return "", "", fmt.Errorf("%q matches %d blocks, so name one by its ID", query, len(res.Candidates))
	}
	return "", "", fmt.Errorf("no block matches %q", query)
}

// value is the handle as Lua has it: a userdata whose metatable it
// cannot see, its ID as h.id and as a string, equal to every handle of
// its block, and any other name a method.
func (h *blockHandle) value(L *lua.LState) *lua.LUserData {
	meta := L.NewTypeMetatable("rex.block_handle")
	if meta.RawGetString("__index") == lua.LNil {
		meta.RawSetString("__metatable", lua.LString("rex.block_handle"))
		meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
			key, ok := L.Get(2).(lua.LString)
			switch {
			case !ok:
				L.Push(lua.LNil)
			case key == "id":
				L.Push(lua.LString(L.Get(1).(*lua.LUserData).Value.(*blockHandle).block))
			default:
				L.Push(L.NewFunction(func(L *lua.LState) int { return blockMethod(L, string(key)) }))
			}
			return 1
		}))
		meta.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LString(L.Get(1).(*lua.LUserData).Value.(*blockHandle).block))
			return 1
		}))
		meta.RawSetString("__eq", L.NewFunction(func(L *lua.LState) int {
			// Lua calls __eq only for two values sharing it: two handles.
			L.Push(lua.LBool(L.CheckUserData(1).Value.(*blockHandle).block == L.CheckUserData(2).Value.(*blockHandle).block))
			return 1
		}))
	}
	ud := L.NewUserData()
	ud.Value = h
	L.SetMetatable(ud, meta)
	return ud
}

// blockMethod is h:<name>(args): close closes the block, event sends it
// an input event, call(method[, args]) calls the block method it names, and
// any other name is the block method, or its type's, it calls, giving the
// result, or nil and why it failed.
func blockMethod(L *lua.LState, name string) int {
	ud, _ := L.Get(1).(*lua.LUserData)
	var h *blockHandle
	if ud != nil {
		h, _ = ud.Value.(*blockHandle)
	}
	if h == nil {
		L.RaiseError("block handle methods are called with a colon, as in pane:%s{...}, not pane.%s{...}", name, name)
	}
	in := map[string]any{"session_id": h.session, "block_id": h.block}
	called := name == "call"
	if called {
		name = L.CheckString(2)
	}
	what := "rex.block"
	if h.r.plugin != nil {
		what = "rex.block():" + name
	}
	if called {
		return h.method(L, what, name, L.Get(3), in)
	}
	switch name {
	case "event":
		t := L.CheckTable(2)
		typ, ok := t.RawGetString("type").(lua.LString)
		if !ok || typ == "" {
			L.ArgError(1, `event needs a type, such as { type = "paste", text = "hello" }`)
		}
		// The payload is the event's own, else its other fields.
		payload := t.RawGetString("payload")
		if payload == lua.LNil {
			rest := L.NewTable()
			t.ForEach(func(k, v lua.LValue) {
				if k != lua.LString("type") {
					rest.RawSet(k, v)
				}
			})
			payload = rest
		}
		p, err := goValue(payload)
		if err != nil {
			return failed(L, err.Error())
		}
		in["event"] = map[string]any{"type": string(typ), "payload": p}
		b, err := json.Marshal(in)
		if err != nil {
			return failed(L, err.Error())
		}
		if h.r.plugin != nil {
			return h.r.await(L, what, func(r *run) (json.RawMessage, error) { return r.reach(h.server, what, "block.event", b) },
				func(*lua.LState, json.RawMessage) lua.LValue { return lua.LTrue })
		}
		if _, err := h.r.reach(h.server, "rex.block", "block.event", b); err != nil {
			return failed(L, err.Error())
		}
		L.Push(lua.LTrue)
		return 1
	case "close":
		v := L.Get(2)
		if v != lua.LNil && v.Type() != lua.LTTable {
			L.ArgError(1, "close takes a table of arguments, got "+v.Type().String())
		}
		args, err := goValue(v)
		if err != nil {
			return failed(L, err.Error())
		}
		if t, ok := args.(map[string]any); ok {
			for k, v := range t {
				if k != "session_id" && k != "block_id" {
					in[k] = v
				}
			}
		}
		return h.r.send(L, h.server, what, "block.close", in)
	}
	return h.method(L, what, name, L.Get(2), in)
}

// method calls the block method name, or its type's, with v as its args.
func (h *blockHandle) method(L *lua.LState, what, name string, v lua.LValue, in map[string]any) int {
	if h.r.ownMethod(h.block) {
		return failed(L, callsItself)
	}
	args, err := goValue(v)
	if err != nil {
		return failed(L, err.Error())
	}
	if args != nil {
		in["args"] = args
	}
	if h.kind != "" {
		// A type's method is called by its full name, as rex.block.call
		// calls it.
		return h.r.send(L, h.server, what, h.kind+"."+name, in)
	}
	in["method"] = name
	return h.r.send(L, h.server, what, "block.method", in)
}
