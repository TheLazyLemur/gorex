package rexlua

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// blockHandle is what rex.block([block]) gives: a block, on a server, ""
// for this one, whose methods h:<method>(args) calls, as Rex's handles.
type blockHandle struct {
	r                      *run
	server, session, block string
}

func init() {
	bodies["rex.block"] = (*run).block
}

// block is rex.block([block]) on this server.
func (r *run) block(L *lua.LState) int { return r.blockOn(L, r.scope.Server) }

// blockOn is rex.block([block]) on a server, "" for this one: a handle
// of the block named by ID, label or handle, or of the current block.
// The work's session and block are current on its own server alone. A
// full ID in a session is taken as it is; anything else is looked up,
// and one that names no single block gives nil and why. While the
// configuration file loads, a good argument gives nil and why too, as
// nothing can be called then.
func (r *run) blockOn(L *lua.LState, server string) int {
	h := &blockHandle{r: r, server: server}
	var current string
	if server == r.scope.Server {
		h.session, current = r.scope.SessionID, r.scope.BlockID
	}
	switch v := L.Get(1).(type) {
	case *lua.LNilType:
		if current == "" {
			L.RaiseError(`rex.block: there is no current block, so pass a block ID or label, such as rex.block("tests")`)
		}
		h.block = current
	case *lua.LUserData:
		other, ok := v.Value.(*blockHandle)
		if !ok {
			L.ArgError(1, "block ID, label or block handle expected, got userdata")
		}
		if r.ctx == configLoad {
			return r.cannotCall(L, "rex.block")
		}
		h.server, h.session, h.block = other.server, other.session, other.block
	case lua.LString:
		if r.ctx == configLoad {
			return r.cannotCall(L, "rex.block")
		}
		if rest, ok := strings.CutPrefix(string(v), "block:"); ok && isUUID(rest) && h.session != "" {
			h.block = string(v)
			break
		}
		var err error
		if h.session, h.block, err = r.findBlock(server, h.session, current, string(v)); err != nil {
			if r.ctx == clientLoad {
				r.warn(r.where(L), "rex.block: "+err.Error())
			}
			return failed(L, err.Error())
		}
	default:
		L.ArgError(1, "block ID, label or block handle expected, got "+v.Type().String())
	}
	L.Push(h.value(L))
	return 1
}

// findBlock asks target.resolve on a server for the session and ID of
// the one block query names, where the work runs: in session and block
// when set.
func (r *run) findBlock(server, session, block, query string) (string, string, error) {
	in := map[string]any{"kinds": []string{"block"}, "queries": []string{query}}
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
// an input event, and any other name calls its block method, giving the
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
		return h.r.send(L, h.server, "rex.block", "block.close", in)
	}
	args, err := goValue(L.Get(2))
	if err != nil {
		return failed(L, err.Error())
	}
	in["method"] = name
	if args != nil {
		in["args"] = args
	}
	return h.r.send(L, h.server, "rex.block", "block.method", in)
}
