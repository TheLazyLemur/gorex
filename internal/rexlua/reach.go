package rexlua

import (
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// PluginHost is what the calls of a plugin's file reach. A Host's calls are
// those of a client attached to no session, unless the file listens.
type PluginHost interface {
	Host
	// Listen calls fn with each event of the server's from now on, in order,
	// for the file's rex.on handlers.
	Listen(fn func(Event)) error
	// CallSession calls a method that names its session, for a block. An
	// error is the server's message alone.
	CallSession(method string, args json.RawMessage) (json.RawMessage, error)
}

// blockHost is what rex.session, rex.block and rex.client reach from a
// block's callback, no more than on Rex: the methods of the block's own
// session, and those of the blocks in it.
type blockHost struct {
	host    PluginHost
	session string
}

// sessionMethods are the methods of rex.session a block may call, those
// Rex 1.1.0-preview.2 lets it.
var sessionMethods = strings.Fields(`close_layer close_window describe_block detach_block float_block focus_block
	focus_direction focus_next_pane focus_next_window focus_previous_pane focus_previous_window focus_window help
	list_blocks list_clients lower_layer move_block move_window new_block new_layer new_split new_window open_items
	raise_layer resize_layer resize_pane set_block_label set_label set_layer_state set_window_label swap_blocks view
	zoom_block`)

func (h blockHost) Call(method string, args json.RawMessage) (json.RawMessage, error) {
	base, name, _ := strings.Cut(method, ".")
	switch {
	case method == "target.resolve":
		// rex.block's own question, whose answer it checks.
		return h.host.CallSession(method, args)
	case base == "session" && (name == "own_block" || name == "disown_block"):
		return nil, errors.New("the caller must be a client attached to the session")
	case base == "session" && !slices.Contains(sessionMethods, name):
		return nil, fmt.Errorf("method not found: %q", method)
	case (base == "block" || base == "client") && method != "block.method":
		return nil, fmt.Errorf("a block cannot call %s. It can call the methods of its own session and those of the other blocks in it, and self:close() closes the block itself", method)
	}
	var in struct {
		SessionID any             `json:"session_id"`
		BlockID   any             `json:"block_id"`
		Args      json.RawMessage `json:"args,omitempty"`
		Method    string          `json:"method,omitempty"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, err
	}
	if in.SessionID != h.session {
		return nil, fmt.Errorf("a block can only reach its own session, %s, and the call is for %v", h.session, in.SessionID)
	}
	if base == "session" || base == "block" {
		return h.host.CallSession(method, args)
	}
	// It names a method by its block type's creator, or a method of the
	// server's, which a block must not reach: only block.method is called.
	at := strings.LastIndex(method, ".")
	creator := method[:at]
	in.Method = method[at+1:]
	raw, err := h.host.CallSession("session.describe_block", args)
	if err != nil {
		msg, malformed := strings.CutPrefix(err.Error(), "decoding input: ")
		switch {
		case malformed:
			return nil, errors.New("calling a block method: " + msg)
		case strings.HasPrefix(msg, "block not found"):
			return nil, notHere(in.BlockID)
		}
		return nil, err
	}
	var out struct {
		Block struct {
			Creator string `json:"creator_name"`
		} `json:"block"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.Block.Creator != creator {
		return nil, fmt.Errorf("%s is for %s blocks, but block %v is a %s block", method, creator, in.BlockID, out.Block.Creator)
	}
	if args, err = json.Marshal(in); err != nil {
		return nil, err
	}
	return h.host.CallSession("block.method", args)
}

// notHere says that a block's session does not hold the block id.
func notHere(id any) error {
	return fmt.Errorf("no open block of this session has ID %v, and a block can only reach the blocks of its own session", id)
}

// Only calls come here: rex.invoke has the plugin's own host.
func (h blockHost) Invoke(string, json.RawMessage, Scope) (json.RawMessage, error) {
	panic("rexlua: a block's session was asked for an action")
}

func (h blockHost) Perform(string, json.RawMessage) error {
	panic("rexlua: a block's session was asked to perform an action")
}

func (h blockHost) Prompt(gocontext.Context, string, Prompt, time.Duration) Answer {
	panic("rexlua: a block's session was asked a question")
}
