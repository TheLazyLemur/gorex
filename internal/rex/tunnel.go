//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/jsonschema-go/jsonschema"
)

// A tunnel block forwards TCP connections and Unix sockets, as Rex's
// com.superlogical.tunnel does, for rex forward: a dial tunnel connects
// to its target for each stream its owner opens, like ssh -L; a listen
// tunnel listens, tells its owner of each connection with
// connection_requested, and relays the stream the owner opens for it,
// like ssh -R. Each connection's bytes go over a rex.data.bytes.v1 data
// connection whose reference is conn: and a random name, an empty
// message ending each direction.

const (
	TunnelCreator = "com.superlogical.tunnel"
	DialFlavor    = TunnelCreator + ".dial"
	ListenFlavor  = TunnelCreator + ".listen"
)

type dialOptions struct {
	Host          string `json:"host,omitempty" jsonschema:"The host to connect to, by name or IP address; required unless path is given."`
	Port          int    `json:"port,omitempty" jsonschema:"The port to connect to, from 1 to 65535; required unless path is given."`
	Path          string `json:"path,omitempty" jsonschema:"The Unix socket to connect to instead of host and port: an absolute path, or one starting ~/ for the home of the server's account. It need not exist until a connection is made. Not on a Windows server."`
	ClientAddress string `json:"client_address,omitempty" jsonschema:"Where the owner listens for the connections it sends through, as 127.0.0.1:8080, for people to read: info reports it, and the block does nothing else with it. At most 255 bytes."`
}

type listenOptions struct {
	Address      string `json:"address,omitempty" jsonschema:"The IP address to listen on; 127.0.0.1, which only programs of the same machine reach, when left out."`
	Port         int    `json:"port,omitempty" jsonschema:"The port to listen on, from 0 to 65535: 0 picks a free one, which info reports."`
	Path         string `json:"path,omitempty" jsonschema:"The Unix socket to listen on instead of address and port: an absolute path, or one starting ~/ for the home of the server's account. It is made with mode 0600, its missing directories with 0700; a socket there that nothing listens on is replaced, and one in use, or another kind of file, fails the create. It goes when the tunnel closes. Not on a Windows server."`
	ClientTarget string `json:"client_target,omitempty" jsonschema:"Where the owner connects the connections the tunnel takes, as web:80, for people to read: info reports it, and the block does nothing else with it. At most 255 bytes."`
	SSHAgent     bool   `json:"ssh_agent,omitempty" jsonschema:"Whether the tunnel is the SSH agent of its session's terminals, on a Unix socket the server picks, with address, port and path left out. The owner connects each connection to an SSH agent. Not on a Windows server."`
}

// portRange gives a port option Rex's bounds.
func portRange(s *jsonschema.Schema) *jsonschema.Schema {
	lo, hi := 0.0, 65535.0
	s.Properties["port"].Minimum, s.Properties["port"].Maximum = &lo, &hi
	return s
}

type connectionRequested struct {
	Ref    string `json:"ref" jsonschema:"The reference to open the connection's stream with, by data.connect and the subprotocol rex.data.bytes.v1."`
	Peer   string `json:"peer" jsonschema:"The IP address and port the connection came from; empty for a Unix socket's."`
	Client string `json:"client" jsonschema:"The client to open the stream, the block's owner as the connection came: only it may, and other clients should ignore the event."`
}

type tunnelInfo struct {
	Flavor        string `json:"flavor" jsonschema:"How the tunnel runs: dial or listen."`
	Target        string `json:"target,omitempty" jsonschema:"A dial tunnel's host and port, or the absolute path of its Unix socket, which starts with a slash as a host and port never do. Left out for a listen tunnel."`
	Address       string `json:"address,omitempty" jsonschema:"The IP address and port a listen tunnel listens on, the port it picked for port 0, or the absolute path of its Unix socket, which starts with a slash as an address never does. Left out for a dial tunnel."`
	RequestedPath string `json:"requested_path,omitempty" jsonschema:"The path option of a tunnel on a Unix socket, as it was sent; target or address holds it resolved, which differs for one starting ~/. Left out for a TCP tunnel."`
	SSHAgent      bool   `json:"ssh_agent,omitempty" jsonschema:"True for a listen tunnel that is the SSH agent of its session's terminals; left out otherwise."`
	ClientAddress string `json:"client_address,omitempty" jsonschema:"Where a dial tunnel's owner said it listens, if it said; left out for a listen tunnel."`
	ClientTarget  string `json:"client_target,omitempty" jsonschema:"Where a listen tunnel's owner said it connects to, if it said; left out for a dial tunnel."`
	LastOwner     string `json:"last_owner,omitempty" jsonschema:"The client that owned the tunnel last, kept after its connection drops and the tunnel has none; left out when it has had none."`
	Connections   int    `json:"connections" jsonschema:"How many connections the tunnel relays now."`
}

var tunnel = &blockCreator{
	name: TunnelCreator, title: "Tunnel", description: "Forwards TCP connections and Unix sockets through the server, for rex forward.",
	flavors: []flavor{
		{Name: "dial", Flavor: DialFlavor, Title: "Dial tunnel", OptionsSchema: portRange(schemaOf[dialOptions]()),
			Description: "Connects to a host and port, or a Unix socket, for each stream its owner opens, like ssh -L."},
		{Name: "listen", Flavor: ListenFlavor, Title: "Listen tunnel", OptionsSchema: portRange(schemaOf[listenOptions]()),
			Description: "Listens on an address or a Unix socket, and has its owner connect each connection it takes onward, like ssh -R."},
	},
	methods: sync.OnceValue(func() map[string]*blockMethod {
		return map[string]*blockMethod{
			"info": bdef("info", "Tell what the tunnel forwards and how many connections it relays.", (*Server).tunnelInfo),
		}
	}),
	events: sync.OnceValue(func() map[string]any {
		s := schemaOf[connectionRequested]()
		s.Description = "Sent as a listen tunnel takes a connection, for its owner to open the connection's stream."
		return map[string]any{"connection_requested": s}
	}),
}

// tun is a tunnel block's own state.
type tun struct {
	s                    *Server
	b                    *block
	listen               bool
	network, addr        string // what a dial tunnel connects to, or where a listen tunnel listens
	requested            string
	raw                  json.RawMessage // its options, as they came, to start again with
	clientAddr, clientTo string
	agentFor             string // the session whose SSH agent a listen tunnel is, if it is one
	ln                   net.Listener

	mu      sync.Mutex
	closed  bool
	pending map[string]net.Conn   // a listen tunnel's connections waiting for their streams
	conns   map[net.Conn]struct{} // the connections it relays
}

// startTunnel starts a tunnel block of a flavor, with its options, for
// a session.
func (s *Server) startTunnel(id, session, flavor string, raw json.RawMessage) (*block, error) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage("{}")
	}
	fail := func(format string, args ...any) error {
		return apiErr(CodeBadRequest, "creating %q: "+format, append([]any{flavor}, args...)...)
	}
	// As Rex's, an option a tunnel does not know fails with internal.
	options := func(v any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			var te *json.UnmarshalTypeError
			if errors.As(err, &te) {
				return fail("%v", err)
			}
			return apiErr(CodeInternal, "creating %q: %v", flavor, err)
		}
		return nil
	}
	t := &tun{s: s, raw: raw, pending: map[string]net.Conn{}, conns: map[net.Conn]struct{}{}}
	var path string
	if flavor == DialFlavor {
		var o dialOptions
		if err := options(&o); err != nil {
			return nil, err
		}
		switch {
		case o.Port < 0 || o.Port > 65535:
			return nil, fail("port %d is not from 1 to 65535", o.Port)
		case o.Path != "" && (o.Host != "" || o.Port != 0):
			return nil, fail("give either path or host and port, not both")
		case o.Path == "" && o.Host == "":
			return nil, fail("a dial tunnel needs a host or a path")
		case o.Path == "" && o.Port == 0:
			return nil, fail("a dial tunnel needs a port")
		case len(o.ClientAddress) > 255:
			return nil, fail("client_address is longer than 255 bytes")
		}
		t.network, t.addr, path, t.clientAddr = "tcp", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)), o.Path, o.ClientAddress
	} else {
		var o listenOptions
		if err := options(&o); err != nil {
			return nil, err
		}
		switch {
		case o.Port < 0 || o.Port > 65535:
			return nil, fail("port %d is not from 0 to 65535", o.Port)
		case o.SSHAgent && (o.Path != "" || o.Address != "" || o.Port != 0):
			return nil, fail("ssh_agent chooses where the tunnel listens, so give no path, address or port")
		case o.SSHAgent && s.agents == nil:
			// As Rex's on Windows: an invalid request.
			return nil, fail("this server gives its terminals no SSH agents")
		case o.Path != "" && (o.Address != "" || o.Port != 0):
			return nil, fail("give either path or address and port, not both")
		case len(o.ClientTarget) > 255:
			return nil, fail("client_target is longer than 255 bytes")
		}
		address := o.Address
		if address == "" {
			address = "127.0.0.1"
		}
		if o.Path == "" && net.ParseIP(address) == nil {
			return nil, fail("listen address %q is not an IP address", address)
		}
		t.listen, t.network, t.addr, path, t.clientTo = true, "tcp", net.JoinHostPort(address, strconv.Itoa(o.Port)), o.Path, o.ClientTarget
		if o.SSHAgent {
			t.network, t.addr, t.agentFor = "unix", s.agents.path("f", session), session
		}
	}
	if path != "" && runtime.GOOS == "windows" {
		return nil, fail("path: Unix sockets are not supported on Windows")
	}
	if path != "" {
		resolved, err := socketOption(path)
		if err != nil {
			return nil, fail("%v", err)
		}
		t.network, t.addr, t.requested = "unix", resolved, path
	}
	switch {
	case t.agentFor != "":
		// The session's one agent socket: a second fails as Rex's does.
		ln, err := net.Listen("unix", t.addr)
		if err != nil {
			return nil, apiErr(CodeConflict, "creating %q: conflict: streamrelay: %v", flavor, err)
		}
		if err := os.Chmod(t.addr, 0o600); err != nil {
			ln.Close()
			return nil, apiErr(CodeInternal, "creating %q: %v", flavor, err)
		}
		t.ln = ln
	case t.listen:
		ln, err := ListenTunnel(t.network, t.addr)
		if err != nil {
			return nil, fail("%v", err)
		}
		t.ln, t.addr = ln, ln.Addr().String()
	}
	b := &block{id: id, created: time.Now(), creator: tunnel, flavor: flavor, rules: &s.rules, tun: t,
		streams: map[*stream]struct{}{}, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1)}
	t.b = b
	if t.ln != nil {
		go t.accept()
	}
	return b, nil
}

// socketOption resolves a tunnel's path option: absolute, or from the
// home directory for one starting ~/.
func socketOption(path string) (string, error) {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, rest), nil
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("path " + strconv.Quote(path) + " is neither absolute nor starts with ~/")
	}
	return filepath.Clean(path), nil
}

// ListenTunnel listens on a TCP address, or on a Unix socket made for
// its owner alone, replacing one nothing listens on: a listen tunnel's,
// or the CLI's for a forward.
func ListenTunnel(network, addr string) (net.Listener, error) {
	if network == "tcp" {
		return net.Listen("tcp", addr)
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(addr + " is not a socket")
		}
		if c, err := net.Dial("unix", addr); err == nil {
			c.Close()
			return nil, errors.New(addr + " is in use")
		}
		os.Remove(addr)
	}
	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(addr, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ConnRef is a new reference of a connection's stream: conn: and 26
// base32 characters, as Rex's.
func ConnRef() string {
	return "conn:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(newToken())
}

// accept takes a listen tunnel's connections, each held for the stream
// its owner opens, or closed at once when the tunnel has no owner.
func (t *tun) accept() {
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			return
		}
		t.s.mu.Lock()
		owner := t.b.owner
		t.s.mu.Unlock()
		if owner == nil {
			// Reset, as Rex's: no stream will carry it.
			if tc, ok := conn.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			conn.Close()
			continue
		}
		ref := ConnRef()
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			conn.Close()
			return
		}
		t.pending[ref] = conn
		t.mu.Unlock()
		peer := ""
		if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			peer = a.String()
		}
		t.b.send("connection_requested", connectionRequested{Ref: ref, Peer: peer, Client: owner.id})
		time.AfterFunc(ticketLife, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if c := t.pending[ref]; c != nil {
				delete(t.pending, ref)
				c.Close()
			}
		})
	}
}

// pipe is the relay of a connection's stream: a new connection to a dial
// tunnel's target, or the one a listen tunnel took for ref.
func (t *tun) pipe(ref string) pipe {
	if !strings.HasPrefix(ref, "conn:") {
		return nil
	}
	if t.listen {
		t.mu.Lock()
		conn := t.pending[ref]
		delete(t.pending, ref)
		t.mu.Unlock()
		if conn == nil {
			return nil
		}
		return func(ctx context.Context, ws *websocket.Conn) { t.relay(ctx, ws, conn) }
	}
	return func(ctx context.Context, ws *websocket.Conn) {
		conn, err := t.s.dialOut(t.network, t.addr)
		if err != nil {
			log.Printf("rex: tunnel %s: %v", t.b.id, err)
			ws.Close(websocket.StatusInternalError, "data provider failed")
			return
		}
		t.relay(ctx, ws, conn)
	}
}

// relay relays a connection the tunnel holds while it is open.
func (t *tun) relay(ctx context.Context, ws *websocket.Conn, conn net.Conn) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		conn.Close()
		ws.Close(4000, "block closed")
		return
	}
	t.conns[conn] = struct{}{}
	t.mu.Unlock()
	Relay(ctx, ws, conn, func() {
		t.mu.Lock()
		delete(t.conns, conn)
		t.mu.Unlock()
	})
}

// Relay copies a connection's bytes to a byte stream and the stream's to
// the connection, each direction ending with an empty message, as Rex's
// tunnels and rex forward do, and closes both once both have ended,
// calling ended, when there is one, first.
func Relay(ctx context.Context, ws *websocket.Conn, conn net.Conn, ended func()) {
	defer conn.Close()
	if ended != nil {
		defer ended()
	}
	ws.SetReadLimit(maxDataMessage)
	in := make(chan struct{})
	go func() {
		defer close(in)
		for {
			_, msg, err := ws.Read(ctx)
			switch {
			case err != nil:
				conn.Close()
				return
			case len(msg) == 0:
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				}
				return
			}
			if _, err := conn.Write(msg); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, maxDataMessage)
	for {
		n, err := conn.Read(buf)
		if n > 0 && ws.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
			conn.Close()
			<-in
			return
		}
		if err != nil {
			break
		}
	}
	ws.Write(ctx, websocket.MessageBinary, nil)
	<-in
	conn.Close()
	if ended != nil {
		ended()
		ended = nil
	}
	ws.Close(websocket.StatusNormalClosure, "")
}

// close ends the tunnel: its listener, the connections it holds and
// relays, and its block's life.
func (t *tun) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	if t.ln != nil {
		t.ln.Close()
		if t.network == "unix" {
			os.Remove(t.addr)
		}
	}
	for _, c := range t.pending {
		c.Close()
	}
	for c := range t.conns {
		c.Close()
	}
	close(t.b.done)
}

func (s *Server) tunnelInfo(_ *ctrl, b *block, _ struct{}) (tunnelInfo, error) {
	t := b.tun
	s.mu.Lock()
	out := tunnelInfo{LastOwner: b.lastOwner, RequestedPath: t.requested, SSHAgent: t.agentFor != ""}
	s.mu.Unlock()
	t.mu.Lock()
	out.Connections = len(t.conns)
	t.mu.Unlock()
	if t.listen {
		out.Flavor, out.Address, out.ClientTarget = "listen", t.addr, t.clientTo
	} else {
		out.Flavor, out.Target, out.ClientAddress = "dial", t.addr, t.clientAddr
	}
	return out, nil
}
