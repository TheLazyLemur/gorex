// Package blockplugin is the server's side of Rex's block plugin protocol:
// a plugin is a process that reads JSON lines on fd 3 and writes them on
// fd 4 (REX_PLUGIN_PIPES=3,4), and serves each block's terminal UI over a
// Unix socket the server listens on. docs/specs/rex-parity/plugin-protocol.md
// describes it as recorded from Rex.
package blockplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// MaxLine is how long a line of the protocol may be.
const MaxLine = 8 << 20

// Message is one line of the protocol: a JSON object whose type names it.
type Message interface{ MessageType() string }

// RequestHeader begins each request: the server's own requests and a
// plugin's. timeout_ms is left out when the request has no deadline, as
// Rex's block.call has none.
type RequestHeader struct {
	ID        uint64 `json:"id"`
	TimeoutMS int64  `json:"timeout_ms,omitzero"`
}

func (h *RequestHeader) header() *RequestHeader { return h }

// Request is a message the other side answers with a reply.
type Request interface {
	Message
	header() *RequestHeader
}

// Hello is the server's first line to a plugin.
type Hello struct {
	APIRevision   int             `json:"api_revision"`
	RexVersion    string          `json:"rex_version"`
	Name          string          `json:"name"`
	StateDir      string          `json:"state_dir"`
	ScratchDir    string          `json:"scratch_dir"`
	HostID        string          `json:"host_id"`
	SessionsSaved bool            `json:"sessions_saved,omitzero"`
	Settings      json.RawMessage `json:"settings,omitempty"`
	DataEndpoint  string          `json:"data_endpoint"`
}

// Welcome is a plugin's answer to hello: its revision and its catalog.
type Welcome struct {
	APIRevision int       `json:"api_revision,omitzero"`
	Version     string    `json:"version,omitzero"`
	Creators    []Creator `json:"creators"`
}

// Creator is a block creator a plugin offers. Its members other than these
// are not recorded yet, and are dropped.
type Creator struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitzero"`
	Description string          `json:"description,omitzero"`
	Flavors     []Flavor        `json:"flavors,omitempty"`
	API         json.RawMessage `json:"api,omitempty"`
}

// Flavor is a kind of block a creator makes.
type Flavor struct {
	Name        string   `json:"name"`
	Title       string   `json:"title,omitzero"`
	Description string   `json:"description,omitzero"`
	UI          []string `json:"ui,omitempty"`
	// OptionsSchema is the JSON schema of the options block.create takes.
	OptionsSchema json.RawMessage `json:"options_schema,omitempty"`
}

// Reply answers a request: its result, or its error.
type Reply struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitzero"`
}

// Error is a request's failure, as a plugin reports it.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Ack says the messages of a block up to seq were handled: the plugin acks
// the server's block events, the server the plugin's block actions. One ack
// may cover several.
type Ack struct {
	BlockID string `json:"block_id"`
	Seq     uint64 `json:"seq"`
}

// Cancel abandons a request.
type Cancel struct {
	ID    uint64 `json:"id"`
	Cause string `json:"cause,omitzero"`
}

// Ping asks a plugin to answer, to know it is alive.
type Ping struct{ RequestHeader }

// BlockCreate asks for a new block. Caller is the API caller that asked
// for it: its client_id and principal.
type BlockCreate struct {
	RequestHeader
	SessionID string          `json:"session_id"`
	BlockID   string          `json:"block_id"`
	Creator   string          `json:"creator"`
	Flavor    string          `json:"flavor"`
	Options   json.RawMessage `json:"options,omitempty"`
	Caller    json.RawMessage `json:"caller,omitempty"`
}

// BlockRestore asks for a saved block back, from the files block.snapshot
// left in Dir.
type BlockRestore struct {
	RequestHeader
	SessionID string          `json:"session_id"`
	BlockID   string          `json:"block_id"`
	Creator   string          `json:"creator"`
	Flavor    string          `json:"flavor"`
	Options   json.RawMessage `json:"options,omitempty"`
	Dir       string          `json:"dir,omitzero"`
}

// BlockSnapshot asks a plugin to save a block's state in Dir.
type BlockSnapshot struct {
	RequestHeader
	BlockID string `json:"block_id"`
	Dir     string `json:"dir"`
}

// BlockCall calls a block's method.
type BlockCall struct {
	RequestHeader
	BlockID string          `json:"block_id"`
	Method  string          `json:"method"`
	Args    json.RawMessage `json:"args,omitempty"`
	Caller  json.RawMessage `json:"caller,omitempty"`
}

// BlockClose closes a block.
type BlockClose struct {
	RequestHeader
	BlockID string `json:"block_id"`
}

// BlockEvent is a server event a block hears, numbered per block from 1.
type BlockEvent struct {
	BlockID string          `json:"block_id"`
	Seq     uint64          `json:"seq"`
	Event   json.RawMessage `json:"event"`
}

// BlockAction is what a block does through the server, such as emitting
// one of its events, numbered per block from 1.
type BlockAction struct {
	BlockID string          `json:"block_id"`
	Seq     uint64          `json:"seq"`
	Action  json.RawMessage `json:"action"`
}

// BlockFault reports that a block failed.
type BlockFault struct {
	BlockID string `json:"block_id"`
	Message string `json:"message"`
	Stack   string `json:"stack,omitzero"`
}

// TerminalSize is a terminal UI's size in cells, and a cell's in pixels.
type TerminalSize struct {
	Columns    int `json:"columns"`
	Rows       int `json:"rows"`
	CellWidth  int `json:"cell_width"`
	CellHeight int `json:"cell_height"`
}

// TerminalOpen asks a plugin to start a block's terminal UI on a data
// connection that presents Token, base64url-encoded here.
type TerminalOpen struct {
	RequestHeader
	BlockID  string       `json:"block_id"`
	StreamID uint64       `json:"stream_id"`
	Token    string       `json:"token"`
	Size     TerminalSize `json:"size,omitzero"`
	Env      []string     `json:"env,omitempty"`
}

// DataCancel ends a data stream from the server's side.
type DataCancel struct {
	BlockID  string `json:"block_id"`
	StreamID uint64 `json:"stream_id"`
	Cause    string `json:"cause"`
}

// DataClosed is a plugin's word that a data stream ended.
type DataClosed struct {
	BlockID        string `json:"block_id"`
	StreamID       uint64 `json:"stream_id"`
	Code           int    `json:"code,omitzero"`
	Count          uint64 `json:"count"`
	Message        string `json:"message,omitzero"`
	TerminalResult string `json:"terminal_result,omitzero"`
}

// Stopping says the server is stopping: block.snapshot requests may follow,
// then shutdown.
type Stopping struct{}

// Shutdown asks a plugin to say bye and exit within GraceMS.
type Shutdown struct {
	GraceMS int64 `json:"grace_ms,omitzero"`
}

// Bye is a plugin's last line. Sent instead of welcome, it refuses to
// start, and Reason says why.
type Bye struct {
	Reason string `json:"reason,omitzero"`
}

// Unknown is a message of a type this package does not know, kept as it
// came.
type Unknown struct {
	Type string
	Raw  json.RawMessage
}

func (Hello) MessageType() string         { return "hello" }
func (Welcome) MessageType() string       { return "welcome" }
func (Reply) MessageType() string         { return "reply" }
func (Ack) MessageType() string           { return "ack" }
func (Cancel) MessageType() string        { return "cancel" }
func (Ping) MessageType() string          { return "ping" }
func (BlockCreate) MessageType() string   { return "block.create" }
func (BlockRestore) MessageType() string  { return "block.restore" }
func (BlockSnapshot) MessageType() string { return "block.snapshot" }
func (BlockCall) MessageType() string     { return "block.call" }
func (BlockClose) MessageType() string    { return "block.close" }
func (BlockEvent) MessageType() string    { return "block.event" }
func (BlockAction) MessageType() string   { return "block.action" }
func (BlockFault) MessageType() string    { return "block.fault" }
func (TerminalOpen) MessageType() string  { return "terminal.open" }
func (DataCancel) MessageType() string    { return "data.cancel" }
func (DataClosed) MessageType() string    { return "data.closed" }
func (Stopping) MessageType() string      { return "stopping" }
func (Shutdown) MessageType() string      { return "shutdown" }
func (Bye) MessageType() string           { return "bye" }
func (u *Unknown) MessageType() string    { return u.Type }

var types = map[string]func() Message{
	"hello":          func() Message { return &Hello{} },
	"welcome":        func() Message { return &Welcome{} },
	"reply":          func() Message { return &Reply{} },
	"ack":            func() Message { return &Ack{} },
	"cancel":         func() Message { return &Cancel{} },
	"ping":           func() Message { return &Ping{} },
	"block.create":   func() Message { return &BlockCreate{} },
	"block.restore":  func() Message { return &BlockRestore{} },
	"block.snapshot": func() Message { return &BlockSnapshot{} },
	"block.call":     func() Message { return &BlockCall{} },
	"block.close":    func() Message { return &BlockClose{} },
	"block.event":    func() Message { return &BlockEvent{} },
	"block.action":   func() Message { return &BlockAction{} },
	"block.fault":    func() Message { return &BlockFault{} },
	"terminal.open":  func() Message { return &TerminalOpen{} },
	"data.cancel":    func() Message { return &DataCancel{} },
	"data.closed":    func() Message { return &DataClosed{} },
	"stopping":       func() Message { return &Stopping{} },
	"shutdown":       func() Message { return &Shutdown{} },
	"bye":            func() Message { return &Bye{} },
}

// Encode is m as a line: its type first, then its members in Rex's order,
// with no HTML escaping, as Rex writes them.
func Encode(m Message) ([]byte, error) {
	if u, ok := m.(*Unknown); ok {
		return append(bytes.Clone(u.Raw), '\n'), nil
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("encoding plugin message: %w", err)
	}
	b := body.Bytes() // {...}\n
	typ, _ := json.Marshal(m.MessageType())
	line := append([]byte(`{"type":`), typ...)
	if string(b) != "{}\n" {
		line = append(line, ',')
	}
	return append(line, b[1:]...), nil
}

// Decode reads one line, its newline left out.
func Decode(line []byte) (Message, error) {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return nil, fmt.Errorf("bad plugin protocol message: %w", err)
	}
	if head.Type == "" {
		return nil, errors.New(`bad plugin protocol message: missing "type"`)
	}
	mk := types[head.Type]
	if mk == nil {
		return &Unknown{Type: head.Type, Raw: bytes.Clone(line)}, nil
	}
	m := mk()
	if err := json.Unmarshal(line, m); err != nil {
		return nil, fmt.Errorf("bad plugin protocol message: %s: %w", head.Type, err)
	}
	return m, nil
}
