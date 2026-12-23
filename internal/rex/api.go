package rex

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// The names of Rex's terminal blocks: the creator, and the flavor of a
// block that runs a shell, or a command in its place.
const (
	TerminalCreator = "com.superlogical.terminal"
	ShellFlavor     = "com.superlogical.terminal.shell"
)

// LayoutNode is a node of a window's layout, as Rex has it: a block, or a
// split of two nodes. Requests create blocks from a flavor; a view names
// the blocks and splits by their IDs.
type LayoutNode struct {
	Block *LayoutBlock `json:"block,omitempty"`
	Split *LayoutSplit `json:"split,omitempty"`
}

type LayoutBlock struct {
	ID string `json:"block_id,omitempty"`
	// Host is the host of the list a block a request asks for runs on, this
	// server's own when empty.
	Host    hostRef       `json:"host,omitempty"`
	Flavor  string        `json:"flavor,omitempty"`
	Options *BlockOptions `json:"options,omitempty"`
	Label   string        `json:"label,omitempty"`
}

// UnmarshalJSON reads a block's options as a terminal's, but for those of a
// plugin's block, which can be any JSON, as its own creator reads them, and
// those of a block on a host, whose server reads them.
func (l *LayoutBlock) UnmarshalJSON(b []byte) error {
	type plain LayoutBlock
	var own struct {
		Host    hostRef         `json:"host"`
		Flavor  string          `json:"flavor"`
		Options json.RawMessage `json:"options"`
	}
	if json.Unmarshal(b, &own) != nil || own.Options == nil || own.Flavor == "" || own.Host == "" && strings.HasPrefix(own.Flavor, "com.superlogical.") {
		return json.Unmarshal(b, (*plain)(l))
	}
	rest := struct {
		*plain
		Options json.RawMessage `json:"options"`
	}{plain: (*plain)(l)}
	if err := json.Unmarshal(b, &rest); err != nil {
		return err
	}
	l.Options = &BlockOptions{raw: own.Options}
	return nil
}

// LayoutSplit divides its space between Before and After: side by side
// when Direction is "horizontal", one above the other when "vertical".
// Ratio is Before's share.
type LayoutSplit struct {
	ID        string      `json:"split_id,omitempty"`
	Direction string      `json:"direction"`
	Ratio     float64     `json:"ratio,omitempty"`
	Before    *LayoutNode `json:"before"`
	After     *LayoutNode `json:"after"`
}

// ID is the ID of a session, window, layer, split, block or client where
// Rex's schemas allow it to be null, as in a view.
type ID string

// SessionView is a session's windows and their layouts, as Rex's
// session.view answers.
type SessionView struct {
	Revision       uint64       `json:"revision" jsonschema:"How many times the view has changed: it goes up by one with each change."`
	SessionID      ID           `json:"session_id" jsonschema:"The session."`
	Label          string       `json:"label,omitempty" jsonschema:"The session's label."`
	ActiveWindowID ID           `json:"active_window_id,omitempty" jsonschema:"The window shown, left out when the session has none."`
	Windows        []WindowView `json:"windows,omitempty" jsonschema:"The session's windows, in the order their tabs show."`
}

// WindowView is a window of a view: its tiled layer, then its floating
// layers, back to front.
type WindowView struct {
	WindowID       ID     `json:"window_id" jsonschema:"The window."`
	Label          string `json:"label,omitempty" jsonschema:"The window's label, or one made from its ID when it has none."`
	FocusedBlockID ID     `json:"focused_block_id,omitempty" jsonschema:"The block that has the window's focus."`
	ZoomedBlockID  ID     `json:"zoomed_block_id,omitempty" jsonschema:"The block of a floating layer zoomed to fill the window."`
	// TiledZoomedBlockID is the zoomed block of the tiled layer.
	TiledZoomedBlockID ID          `json:"tiled_zoomed_block_id,omitempty" jsonschema:"The block of the tiled layer zoomed to fill the window, shown behind any floating layer."`
	Layers             []LayerView `json:"layers" jsonschema:"The window's layers, the tiled one first."`
}

// LayerView is a layer of a window: its layout, and the blocks in it.
type LayerView struct {
	LayerID ID     `json:"layer_id" jsonschema:"The layer."`
	Kind    string `json:"kind" jsonschema:"tiled for the layer that fills the window, floating for one above it."`
	// Bounds and the layout's rects are x, y, width and height, as
	// fractions of the window.
	Bounds [4]float64  `json:"bounds" jsonschema:"Where the layer is: x, y, width and height, as fractions of the window."`
	State  string      `json:"state,omitempty" jsonschema:"How a floating layer shows."`
	Layout *ViewNode   `json:"layout" jsonschema:"The layer's layout of blocks."`
	Blocks []ViewBlock `json:"blocks" jsonschema:"The layer's blocks, in layout order."`
}

// ViewNode is a node of a view's layout: a block or a split, and where
// it is.
type ViewNode struct {
	Rect    [4]float64 `json:"rect"`
	BlockID ID         `json:"block_id,omitempty"`
	Split   *ViewSplit `json:"split,omitempty"`
}

type ViewSplit struct {
	SplitID   ID        `json:"split_id"`
	Direction string    `json:"direction"`
	Ratio     float64   `json:"ratio"`
	Before    *ViewNode `json:"before"`
	After     *ViewNode `json:"after"`
}

// ViewBlock is a block of a layer.
type ViewBlock struct {
	BlockID      ID            `json:"block_id" jsonschema:"The block."`
	Label        string        `json:"label,omitempty" jsonschema:"The block's label, left out when it has none."`
	CreatorName  string        `json:"creator_name,omitempty" jsonschema:"The creator that made the block."`
	Flavor       string        `json:"flavor,omitempty" jsonschema:"The flavor the block was made from."`
	HostID       string        `json:"host_id,omitempty" jsonschema:"The host the block runs on."`
	Host         string        `json:"host,omitempty" jsonschema:"The host of the host list the block runs on, by its ID there. Left out for a block of the server's own."`
	Owner        ID            `json:"owner,omitempty" jsonschema:"The client whose size and colours the block uses."`
	UI           []string      `json:"ui,omitempty" jsonschema:"The kinds of user interface the block presents, in the order it prefers them. 'terminal' means the block serves the terminal data stream and the methods and events a terminal renderer uses, so draw it as a terminal. More kinds may come later: skip a kind you don't know and use the first one you do. Left out when the block presents none."`
	Availability *Availability `json:"availability,omitempty" jsonschema:"Why the block can't take calls or input right now, with a reason and a retry time. Left out when the block is available. Show the block in its place either way."`
}

// Availability is why a block can't take calls or input right now, as
// Rex's API revision 42 has it.
type Availability struct {
	State   string    `json:"state" jsonschema:"What the block is doing: 'starting' (calls wait for it to start) or 'unavailable' (calls fail with block_unavailable). Treat a value you don't know as 'unavailable'."`
	Reason  string    `json:"reason" jsonschema:"A short stable word that says why, such as plugin_crashed. More reasons may come later. Show a reason you don't know as it is, or show message."`
	Message string    `json:"message,omitempty" jsonschema:"The reason as a short sentence for people, such as 'the plugin crashed'. Show it as it is. It may be left out."`
	RetryAt time.Time `json:"retry_at,omitzero" jsonschema:"When the server will next try to bring the block back by itself, as an RFC 3339 timestamp. Left out when no time is set."`
}

// refusal is what a call to the block gets while it can't take calls.
func (a *Availability) refusal(id string) error {
	return apiErr(CodeBlockUnavailable, "block %s is unavailable: %s", id, firstOf(a.Message, a.Reason))
}

// Event is one of Rex's events, as "rex events --json" prints it: a
// session's event comes wrapped in a "session_event", whose payload
// names the session and holds the event.
type Event struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// SessionEvent is the payload of a "session_event".
type SessionEvent struct {
	SessionID string `json:"session_id"`
	Event     Event  `json:"event"`
}

// Rex's error codes.
const (
	CodeBadRequest        = "bad_request"
	CodeNotFound          = "not_found"
	CodeMethodNotFound    = "method_not_found"
	CodeSessionNotFound   = "session_not_found"
	CodeConflict          = "conflict"
	CodeNotSupported      = "not_supported"
	CodeRefused           = "refused"
	CodeClientUnavailable = "client_unavailable"
	CodeTooLarge          = "too_large"
	CodeRevisionTooLow    = "revision_too_low"
	CodeTimeout           = "timeout"
	CodeInternal          = "internal"
	// CodeBlockUnavailable is a call to a block that is unavailable, as
	// API revision 42's; an older connection gets conflict.
	CodeBlockUnavailable = "block_unavailable"
	// CodeBlockedByDevicePolicy is a feature the machine's device policy
	// turns off, as Rex 1.0.2-preview.2's.
	CodeBlockedByDevicePolicy = "blocked_by_device_policy"
	// Why server.plugin_restart fails, as API revision 44 has it.
	CodePluginNotFound    = "plugin_not_found"
	CodePluginDisabled    = "plugin_disabled"
	CodePluginsNotRunning = "plugins_not_running"
)

// statusOf is the HTTP status of each of Rex's error codes.
var statusOf = map[string]int{
	CodeBadRequest:            400,
	CodeNotFound:              404,
	CodeMethodNotFound:        404,
	CodeSessionNotFound:       404,
	CodeConflict:              409,
	CodeNotSupported:          400,
	CodeRefused:               403,
	CodeClientUnavailable:     409,
	CodeTooLarge:              413,
	CodeRevisionTooLow:        400,
	CodeTimeout:               504,
	CodeInternal:              500,
	CodeBlockUnavailable:      409,
	CodeBlockedByDevicePolicy: 403,
	CodePluginNotFound:        404,
	CodePluginDisabled:        409,
	CodePluginsNotRunning:     409,
}

// APIError is a method's failure, as Rex sends it: its code, a message,
// and the HTTP status of the code.
type APIError struct {
	Code   string
	Msg    string
	Status int
}

func (e *APIError) Error() string { return e.Msg }

func apiErr(code, format string, args ...any) error {
	status, ok := statusOf[code]
	if !ok {
		panic("rex: no status for error code " + code)
	}
	return &APIError{Code: code, Msg: fmt.Sprintf(format, args...), Status: status}
}

// lastV7 is the last ID's time, in milliseconds shifted left by 12 and
// the fraction of its millisecond in the low 12 bits.
var (
	lastV7   int64
	lastV7Mu sync.Mutex
)

// newID returns a new ID of a kind, as Rex's: "block:" and a UUID of
// version 7, ordered by time and rising within a millisecond, its
// fraction in the 12 bits after the version as google/uuid's, which Rex
// links, puts it.
func newID(kind string) string {
	var b [16]byte
	rand.Read(b[:])
	lastV7Mu.Lock()
	nano := time.Now().UnixNano()
	now := nano/1e6<<12 | nano%1e6>>8
	now = max(now, lastV7+1)
	lastV7 = now
	lastV7Mu.Unlock()
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(now>>12))
	copy(b[:6], t[2:])
	b[6] = 0x70 | byte(now>>8&0x0f)
	b[7] = byte(now)
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])
	return kind + ":" + h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// newUUID returns a random UUID, of version 4.
func newUUID() string {
	b := newToken()
	b[6] = 0x40 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// DefaultWindowLabel is a window's label when it has none of its own, as
// Rex makes it from the window's ID: "Window 89abcdef".
func DefaultWindowLabel(id string) string { return defaultLabel("Window", id) }

// DefaultBlockLabel is a block's label when it has none of its own, made
// from its ID: "Block 89abcdef".
func DefaultBlockLabel(id string) string { return defaultLabel("Block", id) }

func defaultLabel(kind, id string) string {
	if len(id) < 8 {
		return kind
	}
	return kind + " " + id[len(id)-8:]
}

// Blocks returns the IDs of a layout's blocks in order, left to right and
// top to bottom.
func (n *LayoutNode) Blocks() []string {
	var out []string
	n.walk(func(b *LayoutBlock) { out = append(out, b.ID) })
	return out
}

// walk calls fn with each block of a layout, in order.
func (n *LayoutNode) walk(fn func(*LayoutBlock)) {
	switch {
	case n == nil:
	case n.Block != nil:
		fn(n.Block)
	default:
		n.Split.Before.walk(fn)
		n.Split.After.walk(fn)
	}
}

// splits returns the IDs of a layout's splits in order, each before the
// splits under it.
func (n *LayoutNode) splits() []string {
	if n == nil || n.Split == nil {
		return nil
	}
	return append(append([]string{n.Split.ID}, n.Split.Before.splits()...), n.Split.After.splits()...)
}
