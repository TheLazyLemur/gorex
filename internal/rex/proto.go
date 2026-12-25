// Package rex is GoRex's server and its client.
//
// The server owns the pseudo-terminals and how they are laid out: as
// Rex's, it holds sessions, whose windows (the app's tabs) hold layouts of
// blocks, each block a terminal. Shells keep running when the app quits,
// and the next launch attaches to them again, with what they printed
// replayed. It speaks Rex's protocol on a Unix socket: a WebSocket control
// connection of JSON messages (requests, their responses, and events),
// and a WebSocket data connection per block shown, which streams what
// the terminal prints.
package rex

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// The control connection's subprotocol, and the newest API revision GoRex
// speaks, Rex's; revisions.go has the older ones.
const (
	controlProtocol  = "rex.control.v1"
	terminalProtocol = "rex.data.terminal.v1"
	bytesProtocol    = "rex.data.bytes.v1"
	apiRevision      = 48
)

// The limits of the control connection, as Rex's.
const (
	maxMessageBytes = 1 << 20
	maxBacklog      = 8 << 20
	helloTimeout    = 5 * time.Second
	// reconnectWindow is how long a client whose connection dropped is
	// kept for it to reconnect, and a data stream for it to resume.
	reconnectWindow = 60 * time.Second
)

// The data connection's limits, as Rex's.
const (
	ticketLife      = 60 * time.Second
	maxDataMessage  = 64 << 10
	welcomeSize     = 32
	terminalDataRef = "terminal"
	// keepBehind is how much of a stream is kept behind what was sent, for
	// a resume to send again; maxAhead how much may wait to be sent before
	// the client must start over.
	keepBehind = 4 << 20
	maxAhead   = 16 << 20
)

// The handshake's message kinds, and REJECT's reasons.
const (
	msgHello   = 0x01
	msgResume  = 0x02
	msgWelcome = 0x81
	msgReject  = 0x82

	rejectUnknown     = 0x01
	rejectConnected   = 0x02
	rejectUnavailable = 0x03
	rejectLimit       = 0x04
	rejectMalformed   = 0x05
	rejectFailed      = 0x06
	rejectSubprotocol = 0x07
)

// Version is GoRex's version.
const Version = "0.1.0"

// APIRevision is the newest API revision GoRex speaks, and MinAPIRevision
// the oldest.
const (
	APIRevision    = apiRevision
	MinAPIRevision = apiMinRevision
)

// BlockOptions are the options of a terminal block, in Rex's shape: the
// shell flavor's options_schema.
type BlockOptions struct {
	Shell       string   `json:"shell,omitempty" jsonschema:"The shell to start, or to run command through, as /bin/zsh or fish; empty, the user's own. none starts command itself, with no shell."`
	Command     []string `json:"command,omitempty" jsonschema:"A program and its arguments, run instead of an interactive shell. Unless shell is none, the shell reads its startup files first, which set the PATH the program is found on."`
	Args        []string `json:"args,omitempty" jsonschema:"Deprecated, as command replaces it: start shell itself with these arguments. Not with command."`
	Login       *bool    `json:"login,omitempty" jsonschema:"Whether the shell starts as a login shell, reading the account's profile; true when left out."`
	Interactive bool     `json:"interactive,omitempty" jsonschema:"Whether the shell that runs command reads its interactive startup files too, as ~/.zshrc, so that the program starts as one typed at the user's prompt would."`
	Dir         string   `json:"cwd,omitempty" jsonschema:"The directory to start in; the home directory when it is empty or cannot be entered."`
	PathPrepend []string `json:"path_prepend,omitempty" jsonschema:"Directories put at the front of the program's PATH, in this order."`
	Env         EnvVars  `json:"env,omitempty" jsonschema:"Variables to set or remove: a string sets one, a number sets it to its decimal text, and null or false removes it."`
	// Size is the terminal's size to start with; 80×24 when left out.
	Size         *TerminalSize `json:"size,omitempty" jsonschema:"The terminal's size to start with; 80 columns by 24 rows when left out."`
	Theme        Theme         `json:"theme,omitzero" jsonschema:"The terminal's default colours, as set_theme takes them; the built-in ones when left out."`
	InitialInput string        `json:"initial_input,omitempty" jsonschema:"Text typed into the terminal once its program starts, as it is: end it with a newline to run a command."`
	Exit         *ExitOptions  `json:"exit,omitempty" jsonschema:"When the terminal closes after its program exits; left out, after most exits, though not after a quick failure, whose error stays to be read."`
	// Step is an onboarding block's option, not a terminal's: the step its
	// walkthrough starts on, and is saved on.
	Step string `json:"step,omitempty"`
	// token is the OSC7577_TOKEN the server gives the block's programs,
	// job the resume job its shell starts with, and agentSock their
	// SSH_AUTH_SOCK; none is an option a client gives.
	token     string
	job       *resumeJob
	agentSock string
	// raw are the options as they came: a tunnel's, which are its own.
	raw json.RawMessage
}

// UnmarshalJSON reads a terminal's options, keeping them as they came
// for a tunnel.
func (o *BlockOptions) UnmarshalJSON(b []byte) error {
	type plain BlockOptions
	if err := json.Unmarshal(b, (*plain)(o)); err != nil {
		return err
	}
	o.raw = slices.Clone(b)
	return nil
}

// TerminalSize is a terminal's size in cells, and of its cells in
// pixels, as resize takes it.
type TerminalSize struct {
	Columns    uint32  `json:"columns" jsonschema:"Columns, from 1 to 65535."`
	Rows       uint32  `json:"rows" jsonschema:"Rows, from 1 to 65535."`
	CellWidth  *uint32 `json:"cell_width_px,omitempty" jsonschema:"A cell's width in pixels, from 1 to 65535, sent with cell_height_px or not at all."`
	CellHeight *uint32 `json:"cell_height_px,omitempty" jsonschema:"A cell's height in pixels, from 1 to 65535, sent with cell_width_px or not at all."`
}

// Theme is a terminal's default colours, as set_theme takes them.
type Theme struct {
	Foreground string   `json:"foreground,omitempty" jsonschema:"The text's colour, as RRGGBB or #RRGGBB; empty, the built-in one."`
	Background string   `json:"background,omitempty" jsonschema:"The background's colour, as RRGGBB or #RRGGBB; empty, the built-in one."`
	Cursor     string   `json:"cursor,omitempty" jsonschema:"The cursor's colour, as RRGGBB or #RRGGBB; empty, the built-in one."`
	Palette    []string `json:"palette,omitempty" jsonschema:"Changes to the 256-colour palette, each as index=RRGGBB or index=#RRGGBB, as 1=#ef5350; the rest keep their built-in colours."`
	Scheme     string   `json:"scheme,omitempty" jsonschema:"light or dark, which programs can ask for; empty, the background's brightness decides, no background counting as dark."`
}

// ExitOptions say when a terminal closes after its program exits.
type ExitOptions struct {
	OnCompletion       *bool   `json:"on_completion,omitempty" jsonschema:"Whether the terminal closes as its program exits; a quick failure leaves it open either way. true by default."`
	QuickExitThreshold *uint32 `json:"quick_exit_threshold_ms,omitempty" jsonschema:"The longest run, in milliseconds, that counts as quick: a program failing sooner leaves the terminal open. 250 by default."`
}

// EnvVars are changes to a program's environment: a string sets a
// variable, a number sets it to its decimal text, null or false removes
// it.
type EnvVars map[string]*string

func (e *EnvVars) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := EnvVars{}
	for k, v := range raw {
		var str string
		var num json.Number
		switch t := strings.TrimSpace(string(v)); {
		case t == "null" || t == "false":
			out[k] = nil
		case json.Unmarshal(v, &str) == nil:
			out[k] = &str
		case json.Unmarshal(v, &num) == nil:
			s := num.String()
			out[k] = &s
		default:
			return fmt.Errorf("env %s must be a string, a number, or null or false to remove it, got %s", k, t)
		}
	}
	*e = out
	return nil
}

// HostInfo describes the machine the server runs on. Portable marks one
// with a battery whose model does not already say it is a laptop.
type HostInfo struct {
	Name     string `json:"name"`
	Model    string `json:"model"`
	Chip     string `json:"chip"`
	Memory   uint64 `json:"memory"`
	OS       string `json:"os"`
	User     string `json:"user"`
	Home     string `json:"home"`
	Portable bool   `json:"portable,omitempty"`
}

// hello is a client's first message on the control connection.
type hello struct {
	Type           string         `json:"type"`
	ReconnectToken string         `json:"reconnect_token,omitempty"`
	Client         *clientInfo    `json:"client,omitempty"`
	APIRevision    revisionNumber `json:"api_revision,omitempty"`
	APIMinRevision revisionNumber `json:"api_min_revision,omitempty"`
}

// clientInfo is what a client says of itself.
type clientInfo struct {
	Kind     string `json:"kind,omitempty" jsonschema:"The kind of client, such as app or cli."`
	Platform string `json:"platform,omitempty" jsonschema:"The client's platform."`
	Name     string `json:"name,omitempty" jsonschema:"The client's name."`
	Version  string `json:"version,omitempty" jsonschema:"The client's version."`
	Label    string `json:"label,omitempty" jsonschema:"The client's label."`
}

// welcomeMsg is the server's answer to a hello.
type welcomeMsg struct {
	Type              string         `json:"type"`
	Protocol          string         `json:"protocol"`
	Limits            limits         `json:"limits"`
	Client            *welcomeClient `json:"client,omitempty"`
	Features          []string       `json:"features,omitempty"`
	APIRevision       int            `json:"api_revision,omitempty"`
	APIServerRevision int            `json:"api_server_revision,omitempty"`
}

type limits struct {
	MaxMessageBytes int `json:"max_message_bytes"`
}

type welcomeClient struct {
	ID             string `json:"id"`
	ReconnectToken string `json:"reconnect_token"`
	Resumed        bool   `json:"resumed,omitempty"`
}

// request, response and eventMsg are the messages of the control
// connection after the hello.
type request struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload,omitempty"`
	// ForwardedFor is the client of another server the request is made
	// for: that server sends it, for a block it runs here.
	ForwardedFor string `json:"forwarded_for,omitempty"`
}

type response struct {
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	Seq     uint64          `json:"seq"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   *wireError      `json:"error,omitempty"`
	// IssuedTickets are the tickets of an answer to a request forwarded for
	// another server's client, as []hostTicket: for that server, which has
	// them work for its client and passes the answer on without them.
	IssuedTickets json.RawMessage `json:"issued_tickets,omitempty"`
}

type wireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"status"`
}

type eventMsg struct {
	Type    string `json:"type"`
	Seq     uint64 `json:"seq"`
	Payload Event  `json:"payload"`
}

// newToken returns 16 random bytes, as a ticket or reconnect token is.
func newToken() []byte {
	b := make([]byte, 16)
	rand.Read(b)
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Dir is where GoRex keeps its socket, log and state: $GOREX_DIR when
// set, else GoRex in the user's configuration directory, or on Windows,
// as Rex keeps its own, in the home's AppData\Local; each as MachineDir
// places it for this machine.
func Dir() string {
	if d := os.Getenv("GOREX_DIR"); d != "" {
		return MachineDir(d)
	}
	base, err := os.UserConfigDir()
	if runtime.GOOS == "windows" {
		base, err = os.UserHomeDir()
		base = filepath.Join(base, "AppData", "Local")
	}
	if err != nil {
		base = os.TempDir()
	}
	return MachineDir(filepath.Join(base, "GoRex"))
}

// MachineDir is the directory this machine keeps a server's state in,
// given dir, as Rex keeps its state on a home that several machines
// share, over NFS say: dir, which the first machine to look claims in its
// machine-owner file, and for any other machine machines/<its ID> in it.
// An ID is a hash of the machine's own, which is not kept; with none to
// read it is dir.
func MachineDir(dir string) string {
	id := machineID()
	if id == "" || dir == "" {
		return dir
	}
	sum := sha256.Sum256([]byte("gorex machine " + id))
	mine := hex.EncodeToString(sum[:16])
	owner := filepath.Join(dir, "machine-owner")
	if os.MkdirAll(dir, 0o700) == nil {
		// Exclusively, as two machines may look first at once.
		if f, err := os.OpenFile(owner, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			f.WriteString(mine + "\n")
			f.Close()
		}
	}
	b, err := os.ReadFile(owner)
	if got := strings.TrimSpace(string(b)); err != nil || got == "" || got == mine {
		return dir
	}
	return filepath.Join(dir, "machines", mine)
}

// SocketPath returns where the server listens: its Unix socket, in Dir
// unless that is too long a path for a socket, then in the temporary
// directory; on Windows a named pipe, named after Dir as the socket is
// kept in it. Rex's is \\.\pipe\rex-<the user's SID>, one per user, but
// GoRex runs one server per directory.
func SocketPath() string { return socketIn(Dir()) }

// socketIn is the socket a server keeping its state in dir listens on.
func socketIn(dir string) string {
	p := filepath.Join(dir, "server.sock")
	h := fnv.New32a()
	h.Write([]byte(p))
	sum := h.Sum32()
	switch {
	case runtime.GOOS == "windows":
		// Eight digits always, so every pipe's name is as long as the next.
		return fmt.Sprintf(`\\.\pipe\gorex-%08x`, sum)
	case len(p) < 100:
		return p
	}
	// Unix socket paths are limited to about 104 bytes.
	return filepath.Join(os.TempDir(), fmt.Sprintf("gorex-%d-%x.sock", os.Getuid(), sum))
}
