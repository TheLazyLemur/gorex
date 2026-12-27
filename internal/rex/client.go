package rex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
)

// Client is a control connection to a server.
type Client struct {
	ws    *websocket.Conn
	hc    *http.Client // reaches the same server, for data connections
	base  string       // socketBase over a socket, else the TCP endpoint's URL
	token string       // the last welcome's reconnect token
	info  clientInfo   // what the hello said
	ID    string       // the client's ID, from the welcome
	// Revision is the API revision the connection speaks.
	Revision int
	local    bool // the server is this machine's own, reached by Dial

	// Features are the optional features the server's welcome listed.
	Features []string

	// unanswered counts the requests post sent.
	unanswered atomic.Int32

	mu       sync.Mutex
	nextID   int64 // the last request ID issued
	pending  map[string]chan response
	err      error         // set once the connection is lost
	closed   chan struct{} // closed once the connection is lost
	onEvent  func(Event)
	lastSent chan struct{} // closed once the last InOrder call's request went, or failed first
}

// httpClient reaches the server on its socket; a URL's host is ignored.
var httpClient = socketClient("")

// socketClient reaches the server listening on sock, or on SocketPath
// when sock is empty.
func socketClient(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if sock == "" {
				return dialPath(ctx, SocketPath())
			}
			return dialPath(ctx, sock)
		},
	}}
}

// Connect connects to the server, starting one when none runs.
func Connect() (*Client, error) {
	if c, err := Dial(); err == nil {
		return c, nil
	}
	if err := launch("-server"); err != nil {
		return nil, fmt.Errorf("rex: starting the server: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(30 * time.Millisecond)
		c, err := Dial()
		if err == nil {
			return c, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("rex: connecting to the server: %w", err)
		}
	}
}

// Dial connects to the server that runs, without starting one: it says
// hello, as GoRex's app, and reads the welcome.
func Dial() (*Client, error) { return dialApp(httpClient) }

// dialApp connects through hc as GoRex's app.
func dialApp(hc *http.Client) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
	defer cancel()
	c, err := sayHello(ctx, hc, socketBase, appInfo(), "")
	if err == nil {
		c.local = true
	}
	return c, err
}

// DialCLI connects to the server listening on the socket or pipe sock,
// without starting one, as the rex command line: a client of kind cli,
// which Rex's client lists leave out unless asked.
func DialCLI(ctx context.Context, sock string) (*Client, error) {
	return sayHello(ctx, socketClient(sock), socketBase, cliInfo(), "")
}

// DialCLIForApp connects as DialCLI does, for the connections GoRex's app
// makes to this machine's server beside its own: it takes a server as old
// as the app does.
func DialCLIForApp(ctx context.Context, sock string) (*Client, error) {
	return sayHelloFrom(ctx, socketClient(sock), socketBase, cliInfo(), "", AppOldestRevision)
}

// DialCLIAnyRevision connects as DialCLI does, but at whichever API
// revision the server speaks, however old: for rex server stop, whose
// server.stop every revision since 4 has, to stop a server of an older
// build that refuses DialCLI.
func DialCLIAnyRevision(ctx context.Context, sock string) (*Client, error) {
	return sayHelloFrom(ctx, socketClient(sock), socketBase, cliInfo(), "", 0)
}

// DialCLIVia connects as DialCLI does, through dial, which opens a new
// connection to the server each time it is called: through an ssh
// forward, say. It takes a server whose API revision is oldest or newer.
func DialCLIVia(ctx context.Context, oldest int, dial DialFunc) (*Client, error) {
	return sayHelloFrom(ctx, clientThrough(dial), socketBase, cliInfo(), "", oldest)
}

// DialFunc opens a connection to a server.
type DialFunc func(context.Context) (net.Conn, error)

// clientThrough reaches the server dial connects to.
func clientThrough(dial DialFunc) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}}
}

// DialURL connects, as DialCLI does, to the server whose TCP endpoint is
// base, an http:// or https:// URL with no path; as Rex's command line, to
// one on the tailnet through DialTailnet on the server at this machine's
// socket sock first, then, whatever that answers, directly.
func DialURL(ctx context.Context, base, sock string) (*Client, error) {
	hc, base := urlClient(base, sock)
	return sayHello(ctx, hc, base, cliInfo(), "")
}

// urlClient reaches the server at base as DialURL says; the URL it returns is
// base without what is not sent there.
func urlClient(base, sock string) (*http.Client, string) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, port, err := net.SplitHostPort(addr); err == nil && tailnetHost(host) {
			if c, err := DialTailnet(ctx, sock, host, port); err == nil {
				return c, nil
			}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	// Userinfo names the server in the endpoint but is not sent to it.
	if u, err := url.Parse(base); err == nil && u.User != nil {
		u.User = nil
		base = u.String()
	}
	return &http.Client{Transport: tr}, base
}

// socketBase is the URL of a server over its socket, as Rex names it,
// nowhere.
const socketBase = "http://rex"

// CLILabel is the label the rex command line's connections give their
// client: the machine's name, for rex forward, whose forwards list it,
// as Rex's; none for the rest.
var CLILabel string

func cliInfo() clientInfo {
	return clientInfo{Kind: "cli", Platform: platform(), Name: "rex", Version: Version, Label: CLILabel}
}

// A StatusError is a server's answer, other than switching protocols, to
// a connection's upgrade: its status, as "403 Forbidden", and its reason,
// the error its JSON body gives, else the body.
type StatusError struct {
	Code           int
	Status, Reason string
}

func (e *StatusError) Error() string {
	if e.Reason == "" {
		return "server returned " + e.Status
	}
	return "server returned " + e.Status + ": " + e.Reason
}

// statusError is res's StatusError, read from the start of its body,
// which is all the dial keeps.
func statusError(res *http.Response) *StatusError {
	body, _ := io.ReadAll(res.Body)
	var b struct {
		Error string `json:"error"`
	}
	reason := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &b) == nil && b.Error != "" {
		reason = b.Error
	}
	return &StatusError{Code: res.StatusCode, Status: res.Status, Reason: reason}
}

// RevisionError is a server's refusal of a hello whose API revisions it
// speaks none of; Reason is the server's own, which names both ranges.
type RevisionError struct{ Reason string }

func (e *RevisionError) Error() string { return e.Reason }

// AppOldestRevision is the oldest API revision GoRex's app works with,
// Rex 1.0.2's: an update of the app leaves its previous build's server
// running, and the servers of other hosts have their own versions. Raise
// it only when the app needs what a newer revision added.
const AppOldestRevision = 37

// sayHello opens a control connection to the server at base through hc,
// says hello as info, with token to reconnect when it is not empty, and
// reads the welcome. The app takes a server as old as AppOldestRevision,
// the command line only one of its own revision or newer.
func sayHello(ctx context.Context, hc *http.Client, base string, info clientInfo, token string) (*Client, error) {
	oldest := apiRevision
	if info.Kind == "app" {
		oldest = AppOldestRevision
	}
	return sayHelloFrom(ctx, hc, base, info, token, oldest)
}

// sayHelloFrom is sayHello asking for no older API revision than oldest.
func sayHelloFrom(ctx context.Context, hc *http.Client, base string, info clientInfo, token string, oldest int) (*Client, error) {
	ws, res, err := websocket.Dial(ctx, base+"/api/control", &websocket.DialOptions{
		HTTPClient: hc, Subprotocols: []string{controlProtocol}, CompressionMode: websocket.CompressionDisabled,
	})
	if res != nil && res.StatusCode != http.StatusSwitchingProtocols {
		return nil, statusError(res)
	}
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(maxMessageBytes)
	msg, err := json.Marshal(hello{Type: "hello", APIRevision: apiRevision, APIMinRevision: revisionNumber(oldest), Client: &info, ReconnectToken: token})
	if err != nil {
		ws.CloseNow()
		return nil, err
	}
	if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
		ws.CloseNow()
		return nil, err
	}
	_, reply, err := ws.Read(ctx)
	// The only refusal of a hello with this status is of its revisions.
	if ce := (websocket.CloseError{}); errors.As(err, &ce) && ce.Code == websocket.StatusPolicyViolation {
		ws.CloseNow()
		return nil, &RevisionError{Reason: ce.Reason}
	}
	if err != nil {
		ws.CloseNow()
		return nil, err
	}
	var w welcomeMsg
	if json.Unmarshal(reply, &w) != nil || w.Type != "welcome" || w.Protocol != controlProtocol || w.Client == nil {
		ws.CloseNow()
		return nil, fmt.Errorf("rex: the server's welcome %.200s", reply)
	}
	c := &Client{ws: ws, hc: hc, base: base, Revision: w.APIRevision, token: w.Client.ReconnectToken, info: info, ID: w.Client.ID, Features: w.Features,
		pending: map[string]chan response{}, closed: make(chan struct{})}
	go c.read()
	return c, nil
}

// platform is the client's platform, as Rex names them.
func platform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "linux", "windows", "freebsd":
		return runtime.GOOS
	}
	return "other"
}

// Executable returns the path of the running executable, links
// followed, and when it was last modified; "" and the zero time when it
// cannot be found.
func Executable() (string, time.Time) {
	exe, err := os.Executable()
	if err != nil {
		return "", time.Time{}
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	st, err := os.Stat(exe)
	if err != nil {
		return exe, time.Time{}
	}
	return exe, st.ModTime()
}

// Restart stops the server, waits up to three seconds for its process
// pid to go when pid is positive, and connects to a new one.
func (c *Client) Restart(pid int) (*Client, error) {
	if err := c.Shutdown(); err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(3 * time.Second); pid > 0 && processAlive(pid) && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	return Connect()
}

// Help fetches the server's API help document, as GET /api/help serves
// it.
func (c *Client) Help(ctx context.Context) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/help", nil)
	if err != nil {
		return nil, err
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err == nil && res.StatusCode != http.StatusOK {
		err = fmt.Errorf("rex: GET /api/help: %s", res.Status)
	}
	return b, err
}

// Closed is closed once the connection is lost.
func (c *Client) Closed() <-chan struct{} { return c.closed }

// read reads the connection's messages until it fails, answering the
// calls that wait and passing on events.
func (c *Client) read() {
	for {
		_, b, err := c.ws.Read(context.Background())
		if err != nil {
			c.mu.Lock()
			c.err = err
			for id, ch := range c.pending {
				ch <- response{} // which no server's is, having a type
				delete(c.pending, id)
			}
			c.mu.Unlock()
			close(c.closed)
			return
		}
		var m struct {
			Type    string          `json:"type"`
			ID      string          `json:"id"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		switch m.Type {
		case "response":
			var r response
			if json.Unmarshal(b, &r) != nil {
				continue
			}
			c.mu.Lock()
			ch, ok := c.pending[r.ID]
			delete(c.pending, r.ID)
			c.mu.Unlock()
			if ok {
				ch <- r
			}
		case "event":
			var ev Event
			if json.Unmarshal(m.Payload, &ev) != nil {
				continue
			}
			c.mu.Lock()
			fn := c.onEvent
			c.mu.Unlock()
			if fn != nil {
				fn(ev)
			}
		}
	}
}

// Call calls one of Rex's methods with its arguments, decoding its result
// into out. A failure with Rex's code for it is an *APIError.
func (c *Client) Call(method string, params any, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return c.CallContext(ctx, method, params, out)
}

// CallContext is Call, giving up when ctx ends. One of the methods the
// server runs in order goes out after the calls InOrder returned before
// it, as InOrder's own.
func (c *Client) CallContext(ctx context.Context, method string, params any, out any) error {
	if ordered[method] {
		return c.InOrder()(ctx, method, params, out)
	}
	return c.call(ctx, method, params, out, nil, nil)
}

// ordered are the methods a connection runs in the order they came,
// whose last one before it a client.action names in ordered_after; a
// client sends them in the order they are called.
var ordered = map[string]bool{}

func init() {
	for _, m := range strings.Fields(`block.close block.event client.action client.key client.undo_close focus_history.reverse
		session.close_layer session.close_window session.detach_block session.disown_block session.float_block session.focus_block
		session.focus_direction session.focus_next_pane session.focus_next_window session.focus_previous_pane
		session.focus_previous_window session.focus_window session.move_block session.move_window session.new_layer
		session.new_split session.new_window session.own_block session.set_layer_state session.swap_blocks
		session.transfer_window session.zoom_block`) {
		ordered[m] = true
	}
}

// InOrder returns a call, as CallContext, whose request goes out after
// those of the calls InOrder returned before it, whichever goroutine
// makes each, so that the server, which runs client.key, client.action
// and its other ordered methods in the order they arrive, runs them in
// the order InOrder was called. Each call it returns must be made once.
func (c *Client) InOrder() func(ctx context.Context, method string, params any, out any) error {
	c.mu.Lock()
	before, sent := c.lastSent, make(chan struct{})
	c.lastSent = sent
	c.mu.Unlock()
	return func(ctx context.Context, method string, params any, out any) error {
		return c.call(ctx, method, params, out, before, sent)
	}
}

// call sends a request and waits for its response. It waits first for
// before to close, when it is not nil, and closes sent, when it is not
// nil, once the request is written or the call fails before that.
func (c *Client) call(ctx context.Context, method string, params any, out any, before, sent chan struct{}) error {
	var once sync.Once
	markSent := func() {
		if sent != nil {
			once.Do(func() { close(sent) })
		}
	}
	// The calls InOrder returns after this one wait for sent, whichever
	// way this one ends.
	defer markSent()
	var payload json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		payload = b
	}
	if CheckCall != nil {
		if err := CheckCall(c, method, payload); err != nil {
			return err
		}
	}
	if before != nil {
		select {
		case <-before:
		case <-ctx.Done():
			return fmt.Errorf("rex: %s timed out before it was sent: %w", method, ctx.Err())
		}
	}
	r, err := c.exchange(ctx, request{Method: method, Payload: payload}, markSent)
	if err != nil {
		return err
	}
	if e := r.Error; e != nil {
		if e.Code == "" {
			return errors.New(e.Message)
		}
		return &APIError{Code: e.Code, Msg: e.Message, Status: e.Status}
	}
	if out != nil && len(r.Payload) > 0 {
		return json.Unmarshal(r.Payload, out)
	}
	return nil
}

// exchange sends a request, of the next ID, calls sent once it is written,
// and waits for its response.
func (c *Client) exchange(ctx context.Context, req request, sent func()) (response, error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return response{}, errConnectionLost
	}
	c.nextID++
	req.Type, req.ID = "request", strconv.FormatInt(c.nextID, 10)
	ch := make(chan response, 1)
	c.pending[req.ID] = ch
	c.mu.Unlock()
	msg, err := json.Marshal(req)
	if len(msg) > maxMessageBytes { // for which a server hangs up
		c.mu.Lock()
		delete(c.pending, req.ID)
		c.mu.Unlock()
		err = apiErr(CodeTooLarge, "%s is %d bytes, more than the %d of a message to the server", req.Method, len(msg), maxMessageBytes)
	}
	if err == nil {
		err = c.ws.Write(ctx, websocket.MessageText, msg)
	}
	if err != nil {
		return response{}, err
	}
	sent()
	select {
	case r := <-ch:
		if r.Type == "" {
			return r, errAnswerLost
		}
		return r, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, req.ID)
		c.mu.Unlock()
		return response{}, fmt.Errorf("rex: %s timed out: %w", req.Method, ctx.Err())
	}
}

// CutPaste halves a paste that does not fit in a block.event; rest is empty
// when it does. A program that brackets pastes then reads more than one.
func CutPaste(text string) (first, rest string) {
	if b, _ := json.Marshal(text); len(b) <= maxMessageBytes-1024 {
		return text, ""
	}
	i := len(text) / 2
	for n := 1; n < utf8.UTFMax && !utf8.RuneStart(text[i]); n++ {
		i--
	}
	return text[:i], text[i:]
}

// errConnectionLost is a request's that was not sent, and errAnswerLost one's
// that was, as the connection ended.
var (
	errConnectionLost = errors.New("rex: connection to the server lost")
	errAnswerLost     = errors.New("connection to the server lost")
)

// CheckCall, when set, is given each request before it is sent, and a
// request it fails is not sent. Tests set it, so that nothing they run
// starts a login program reading the account's own startup files, or
// types into one.
var CheckCall func(c *Client, method string, params json.RawMessage) error

// OnEvent sets the function that gets the connection's events, on its
// reading goroutine.
func (c *Client) OnEvent(fn func(Event)) {
	c.mu.Lock()
	c.onEvent = fn
	c.mu.Unlock()
}

// Shutdown stops the server with server.stop, ending every program in
// its sessions, and closes the connection, which the server waits for.
func (c *Client) Shutdown() error {
	err := c.Call("server.stop", map[string]any{}, nil)
	c.Close()
	return err
}

// Close closes the connection, ending the client.
func (c *Client) Close() error { return c.ws.Close(websocket.StatusNormalClosure, "") }

// BlockInfo is what runs in a terminal block, from Rex's process method.
type BlockInfo struct {
	ID string
	// Shell is the name of the program the block started, and Program
	// that of the one in the foreground; Idle tells they are the same.
	Shell   string
	Program string
	Args    []string
	Idle    bool
	// Dir is the working directory of the program in the foreground.
	Dir    string
	Exited bool
}

// process is the part of a terminal's process method's result a client
// shows.
type process struct {
	LastExit          *lastExitInfo `json:"last_exit"`
	Child, Foreground *procDesc
}

type lastExitInfo struct {
	ExitCode int `json:"exit_code"`
}

type procDesc struct {
	PID    int    `json:"pid"`
	Name   string `json:"name"`
	Argv0  string `json:"argv0"`
	Script string `json:"script"`
	CWD    string `json:"cwd"`
}

// Blocks describes the terminal blocks of a session.
func (c *Client) Blocks(session string) ([]BlockInfo, error) {
	var list struct {
		Blocks []struct {
			ID      string `json:"block_id"`
			Creator string `json:"creator_name"`
		} `json:"blocks"`
	}
	if err := c.Call("session.list_blocks", map[string]any{"session_id": session}, &list); err != nil {
		return nil, err
	}
	out := make([]BlockInfo, 0, len(list.Blocks))
	for _, b := range list.Blocks {
		if b.Creator != TerminalCreator {
			continue
		}
		var p process
		if err := c.Call(TerminalCreator+".process", map[string]any{"session_id": session, "block_id": b.ID}, &p); err != nil {
			continue // closed meanwhile
		}
		out = append(out, p.info(b.ID, c.local))
	}
	return out, nil
}

// ProcessChanged is what a block's process_changed event from c's server
// says runs in it, as Blocks says it; it fails for one that names no
// foreground, as when the foreground has exited and the shell has not
// yet taken the terminal back, which tells nothing of the block.
func (c *Client) ProcessChanged(id string, payload json.RawMessage) (BlockInfo, error) {
	var ev struct {
		Foreground *procDesc  `json:"foreground"`
		Ancestors  []procDesc `json:"ancestors"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		return BlockInfo{}, err
	}
	if ev.Foreground == nil {
		return BlockInfo{}, errors.New("no foreground")
	}
	// The last ancestor is the terminal's program, or the foreground is.
	p := process{Child: ev.Foreground, Foreground: ev.Foreground}
	if n := len(ev.Ancestors); n > 0 {
		p.Child = &ev.Ancestors[n-1]
	}
	return p.info(id, c.local), nil
}

// info is what p says runs in block id, with the foreground's arguments
// when the server is local.
func (p process) info(id string, local bool) BlockInfo {
	in := BlockInfo{ID: id, Exited: p.LastExit != nil}
	if p.Child == nil {
		return in
	}
	// Before the block's program runs, Rex names only the process the
	// terminal started, already in the block's directory.
	if p.Foreground == nil {
		in.Dir = p.Child.CWD
		return in
	}
	in.Shell = programName(*p.Child)
	in.Program, in.Idle, in.Dir = programName(*p.Foreground), p.Foreground.PID == p.Child.PID, p.Foreground.CWD
	if in.Dir == "" && !in.Idle {
		in.Dir = p.Child.CWD
	}
	// Rex never sends a program's arguments, which can hold secrets. A
	// local server's are read here, as they name an ssh connection's host;
	// a remote server's PIDs are not this machine's.
	if local {
		in.Args = inspect(p.Foreground.PID).args
	}
	return in
}

// programName names a process as Rex's guide says to, by its script, its
// first argument or its name, the best known of them.
func programName(d procDesc) string {
	p := procInfo{name: d.Name, args: []string{d.Argv0}}
	if d.Script != "" {
		p.args = append(p.args, d.Script)
	}
	if name := p.programName(); name != "" {
		return name
	}
	return d.Name
}

// rejectError is a data connection's REJECT, with its reason.
type rejectError struct{ reason byte }

func (e *rejectError) Error() string {
	return fmt.Sprintf("rex: data connection rejected, reason %#x", e.reason)
}

// OpenBytes opens the rex.data.bytes.v1 stream ref of a block, as a
// tunnel's connection: a ticket from data.connect, then its HELLO.
func (c *Client) OpenBytes(ctx context.Context, session, block, ref string) (*websocket.Conn, error) {
	var t dataConnectOut
	if err := c.CallContext(ctx, "data.connect", dataConnectIn{SessionID: session, BlockID: block, DataRefID: ref, Subprotocol: bytesProtocol}, &t); err != nil {
		return nil, err
	}
	return c.openTicket(t.Ticket)
}

// dialData opens a terminal's data connection to c's server with a
// HELLO or a RESUME, returning the WELCOME's token and nonce.
func (c *Client) dialData(handshake []byte) (*websocket.Conn, []byte, uint64, error) {
	return c.dialDataOf(terminalProtocol, handshake)
}

// dialDataOf is dialData for a data connection of a subprotocol.
func (c *Client) dialDataOf(sub string, handshake []byte) (*websocket.Conn, []byte, uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, c.base+"/api/data", &websocket.DialOptions{
		HTTPClient: c.hc, Subprotocols: []string{sub}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, nil, 0, err
	}
	ws.SetReadLimit(maxDataMessage)
	if err := ws.Write(ctx, websocket.MessageBinary, handshake); err != nil {
		ws.CloseNow()
		return nil, nil, 0, err
	}
	_, b, err := ws.Read(ctx)
	switch {
	case err != nil:
		ws.CloseNow()
		return nil, nil, 0, err
	case len(b) == 2 && b[0] == msgReject:
		ws.CloseNow()
		return nil, nil, 0, &rejectError{b[1]}
	case len(b) != welcomeSize || b[0] != msgWelcome:
		ws.CloseNow()
		return nil, nil, 0, fmt.Errorf("rex: a data connection's welcome % x", b)
	}
	return ws, bytes.Clone(b[1:17]), binary.LittleEndian.Uint64(b[24:32]), nil
}

// Stream is a block's output for a terminal view. It opens its data
// connection once it knows the screen's size, at the first Resize, or
// 400ms on at the size it was made with. Read returns the snapshot's
// screen as escape sequences, then the block's output without Rex's
// messages in it; Write types into the block.
type Stream struct {
	c              *Client
	session, block string

	attachMu sync.Mutex // one attach at a time

	mu       sync.Mutex
	cond     *sync.Cond // on mu: attached, failed or closed
	ws       *websocket.Conn
	err      error // why attaching or resuming failed
	closed   bool
	cols     int
	rows     int
	sentCols int // the size last sent to the server
	sentRows int
	token    []byte // the latest WELCOME's
	nonce    uint64
	count    uint64 // bytes received, to resume from
	restored bool   // the snapshot was decoded
	again    bool   // the stream started over: its snapshot draws on a screen in use
	raw      []byte // received, not yet parsed
	out      []byte // parsed, not yet read
	outBase  []byte // out's buffer from its start, empty
	msg      []byte // the connection's last message, read by recv
	sizes    []sizeAt

	// OnResize is called, on the reading goroutine, before Read returns
	// output drawn at a new size: the snapshot's, then each resize's.
	OnResize func(cols, rows int)
	// OnData is called, on the reading goroutine, with the size of each
	// chunk Read returns.
	OnData func(n int)
}

// Stream opens the output of a block of session, whose screen is cols ×
// rows until Resize says otherwise.
func (c *Client) Stream(session, block string, cols, rows int) *Stream {
	s := &Stream{c: c, session: session, block: block, cols: cols, rows: rows}
	s.cond = sync.NewCond(&s.mu)
	time.AfterFunc(400*time.Millisecond, s.attach)
	return s
}

// blockCall calls a method of the stream's block by its short name, as any
// creator's block may have a terminal.
func (s *Stream) blockCall(name string, args any, out any) error {
	return s.c.Call("block.method", map[string]any{"session_id": s.session, "block_id": s.block, "method": name, "args": args}, out)
}

// attach sizes the block and opens the data connection, once.
func (s *Stream) attach() {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	s.mu.Lock()
	if s.ws != nil || s.err != nil || s.closed {
		s.mu.Unlock()
		return
	}
	cols, rows := s.cols, s.rows
	s.mu.Unlock()

	var ws *websocket.Conn
	var token []byte
	var nonce uint64
	err := s.blockCall("resize", map[string]any{"columns": cols, "rows": rows}, nil)
	if err == nil {
		var t dataConnectOut
		err = s.c.Call("data.connect", dataConnectIn{SessionID: s.session, BlockID: s.block, DataRefID: terminalDataRef, Subprotocol: terminalProtocol}, &t)
		var raw []byte
		if err == nil {
			raw, err = base64.RawURLEncoding.DecodeString(t.Ticket)
		}
		if err == nil {
			ws, token, nonce, err = s.c.dialData(append([]byte{msgHello}, raw...))
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.cond.Broadcast()
	if s.closed {
		if ws != nil {
			ws.Close(websocket.StatusNormalClosure, "")
		}
		return
	}
	if err != nil {
		s.err = err
		return
	}
	s.ws, s.token, s.nonce, s.sentCols, s.sentRows = ws, token, nonce, cols, rows
}

// sync sends the block the stream's size once attached, when it changed.
func (s *Stream) sync() error {
	s.mu.Lock()
	if s.ws == nil || s.cols == s.sentCols && s.rows == s.sentRows {
		s.mu.Unlock()
		return nil
	}
	cols, rows := s.cols, s.rows
	s.sentCols, s.sentRows = cols, rows
	s.mu.Unlock()
	return s.blockCall("resize", map[string]any{"columns": cols, "rows": rows}, nil)
}

// wait waits until the stream is attached, failed or closed.
func (s *Stream) wait() (*websocket.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.ws == nil && s.err == nil && !s.closed {
		s.cond.Wait()
	}
	if s.closed {
		return nil, io.EOF
	}
	return s.ws, s.err
}

// sizeAt is a size of the terminal from where it starts in a stream's
// output.
type sizeAt struct{ at, cols, rows int }

// Read reads the terminal's output, as escape sequences.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.sizes) > 0 && s.sizes[0].at == 0 {
			sz := s.sizes[0]
			s.sizes = s.sizes[1:]
			s.mu.Unlock()
			if s.OnResize != nil {
				s.OnResize(sz.cols, sz.rows)
			}
			continue
		}
		if len(s.out) > 0 {
			// Output drawn at the next size waits for its OnResize.
			end := len(s.out)
			if len(s.sizes) > 0 {
				end = s.sizes[0].at
			}
			n := copy(p, s.out[:end])
			s.out = s.out[n:]
			if len(s.out) == 0 {
				s.out = s.outBase
			}
			for i := range s.sizes {
				s.sizes[i].at -= n
			}
			s.mu.Unlock()
			if s.OnData != nil {
				s.OnData(n)
			}
			return n, nil
		}
		restored := s.restored
		s.mu.Unlock()
		if !restored {
			if err := s.restore(); err != nil && err != errStartedOver {
				return 0, err
			}
			continue
		}
		b, err := s.recv()
		if err == errStartedOver {
			continue
		}
		if err != nil {
			return 0, err
		}
		s.mu.Lock()
		s.parse(b)
		s.mu.Unlock()
	}
}

// restore decodes the snapshot the stream starts with into the escape
// sequences Read returns first.
func (s *Stream) restore() error {
	r := &snapshotReader{s: s}
	n, screen, size, err := restoreScreen(r)
	if r.over {
		return errStartedOver // whatever the decoder made of half a snapshot
	}
	if err != nil {
		return err
	}
	if n != r.given {
		// What follows the snapshot would be lost.
		return fmt.Errorf("rex: the snapshot's decoder read %d bytes, past its end at %d", r.given, n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.again {
		// The snapshot draws on a new terminal: CAN ends the escape
		// sequence this one may be in, and RIS makes it new.
		s.out = append(s.out, startOver...)
	}
	s.sizes = append(s.sizes, sizeAt{len(s.out), size[0], size[1]})
	s.out = append(s.out, screen...)
	s.parse(r.rest)
	s.restored = true
	return nil
}

// snapshotReader reads a stream's messages for its snapshot's decoder;
// rest is what it has received but not yet given, given how many bytes
// it gave.
type snapshotReader struct {
	s     *Stream
	rest  []byte
	given uint
	over  bool // the stream started over before the snapshot ended
}

func (r *snapshotReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		b, err := r.s.recv()
		if err != nil {
			r.over = err == errStartedOver
			return 0, err
		}
		r.rest = b
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	r.given += uint(n)
	return n, nil
}

// recv returns the data connection's next message, resuming it when it
// dropped.
func (s *Stream) recv() ([]byte, error) {
	for {
		ws, err := s.wait()
		if err != nil {
			return nil, err
		}
		// Into the stream's own buffer, which only Read's caller reads
		// messages into: Conn.Read makes a new one for each.
		typ, r, err := ws.Reader(context.Background())
		var b []byte
		if err == nil {
			b, err = readInto(s.msg[:0], r)
			s.msg = b
		}
		if err != nil {
			// A connection that dropped resumes; one the server closed for
			// being too far behind starts over; one it closed otherwise
			// ends the stream.
			var ce websocket.CloseError
			if errors.As(err, &ce) && ce.Code == websocket.StatusTryAgainLater && ce.Reason == reconnectRequired {
				if s.startOver(ws) != nil {
					return nil, io.EOF
				}
				return nil, errStartedOver
			}
			if websocket.CloseStatus(err) != -1 || s.resume(ws) != nil {
				return nil, io.EOF
			}
			continue
		}
		if typ != websocket.MessageBinary {
			continue
		}
		s.mu.Lock()
		s.count += uint64(len(b))
		s.mu.Unlock()
		return b, nil
	}
}

// readInto reads r to its end into buf, growing it as io.ReadAll does.
func readInto(buf []byte, r io.Reader) ([]byte, error) {
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// errStartedOver is recv's when the stream started over: what follows is
// a new snapshot, not more of what came.
var errStartedOver = errors.New("rex: the terminal stream started over")

// startOver is what a stream that started over writes before its
// snapshot.
const startOver = "\x18\x1bc"

// startOver opens the stream anew after the server closed old with 1013
// data reconnect required, the reader more than maxAhead behind: with a
// new snapshot, as the server asks, what it had not sent being lost.
func (s *Stream) startOver(old *websocket.Conn) error {
	s.mu.Lock()
	if s.closed || s.ws != old {
		s.mu.Unlock()
		return io.EOF
	}
	s.ws, s.restored, s.again, s.count, s.raw = nil, false, true, 0, s.raw[:0]
	s.mu.Unlock()
	s.attach()
	_, err := s.wait()
	return err
}

// resume continues the stream on a new connection after old dropped.
func (s *Stream) resume(old *websocket.Conn) error {
	s.mu.Lock()
	if s.closed || s.ws != old {
		s.mu.Unlock()
		return io.EOF
	}
	msg := binary.LittleEndian.AppendUint64(append([]byte{msgResume}, s.token...), s.count)
	s.mu.Unlock()
	ws, token, _, err := s.c.dialData(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.err = err
		return err
	}
	s.ws, s.token = ws, token
	return nil
}

// rexPrefix starts each of Rex's messages in a terminal stream.
var rexPrefix = []byte("\x1b_rex1;")

// parse takes Rex's messages of the stream's nonce out of what was
// received, holding back a message not received whole.
func (s *Stream) parse(b []byte) {
	// What came is read where it is, and only a message not received
	// whole is kept, copied: b is the connection's buffer.
	raw := b
	if len(s.raw) > 0 {
		raw = append(s.raw, b...)
	}
	s.raw = append(s.raw[:0], s.parseRaw(raw)...)
	// Read hands out the front of out; outBase is its buffer from the
	// start, which Read goes back to once all of it is read.
	if cap(s.out) > cap(s.outBase) {
		s.outBase = s.out[:0]
	}
}

// parseRaw is parse on what is to be read, returning what it leaves for
// the next piece to complete.
func (s *Stream) parseRaw(raw []byte) []byte {
	for {
		i := bytes.Index(raw, rexPrefix)
		if i < 0 {
			// The start of a message may end what came.
			keep := 0
			for k := min(len(rexPrefix)-1, len(raw)); k > 0; k-- {
				if bytes.HasSuffix(raw, rexPrefix[:k]) {
					keep = k
					break
				}
			}
			s.out = append(s.out, raw[:len(raw)-keep]...)
			return raw[len(raw)-keep:]
		}
		s.out = append(s.out, raw[:i]...)
		raw = raw[i:]
		j := bytes.Index(raw, []byte("\x1b\\"))
		if j < 0 {
			if len(raw) > maxDataMessage {
				// No message of Rex's is that long: a program printed it.
				s.out, raw = append(s.out, raw...), nil
			}
			return raw
		}
		nonce, msg, _ := bytes.Cut(raw[len(rexPrefix):j], []byte(";"))
		var m struct {
			Type       string
			Cols, Rows int
		}
		if n, err := strconv.ParseUint(string(nonce), 10, 64); err != nil || n != s.nonce {
			s.out = append(s.out, raw[:j+2]...) // a look-alike a program printed
		} else if json.Unmarshal(msg, &m) == nil && m.Type == "resize" {
			s.sizes = append(s.sizes, sizeAt{len(s.out), m.Cols, m.Rows})
		}
		raw = raw[j+2:]
	}
}

// Write types p into the block.
func (s *Stream) Write(p []byte) (int, error) {
	if err := s.blockCall("write", map[string]any{"data": string(p)}, nil); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Resize gives the block the screen's size, attaching the stream if it
// has not yet.
func (s *Stream) Resize(cols, rows int) error {
	s.mu.Lock()
	s.cols, s.rows = cols, rows
	s.mu.Unlock()
	s.attach()
	return s.sync()
}

// Close ends the stream; the block keeps running.
func (s *Stream) Close() error {
	s.mu.Lock()
	s.closed = true
	ws := s.ws
	s.cond.Broadcast()
	s.mu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.Close(websocket.StatusNormalClosure, "")
}

// Size is the size last given.
func (s *Stream) Size() (cols, rows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cols, s.rows
}

// Host describes this machine, which runs the app's own server. Rex's API
// has no machine's model, chip or memory, so a remote host has none.
func Host() HostInfo { return hostInfo() }
