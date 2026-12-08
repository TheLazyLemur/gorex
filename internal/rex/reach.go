package rex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/net/tsaddr"
)

// What the app and the command line share to reach other servers, and
// what those servers' terminals and tunnels hold.

// rexPort is the port Rex's servers listen on by default.
const rexPort = "7297"

// IsName reports whether an endpoint is a bare name, which may be a
// host's label: no scheme and no port.
func IsName(endpoint string) bool {
	if strings.Contains(endpoint, "://") {
		return false
	}
	_, _, err := net.SplitHostPort(endpoint)
	return err != nil
}

// ProbeURLs are the URLs a TCP endpoint may be at, in the order Rex
// tries them: an http:// or https:// one as it is, and at Rex's port too
// when it gives neither a port nor a path; an address with a port over
// HTTPS then plain HTTP; and a name at HTTPS's port and Rex's.
func ProbeURLs(endpoint string) []string {
	switch {
	case strings.HasPrefix(endpoint, "http://"), strings.HasPrefix(endpoint, "https://"):
		u := strings.TrimSuffix(endpoint, "/")
		if p, err := url.Parse(u); err == nil && p.Port() == "" && p.Path == "" {
			p.Host = net.JoinHostPort(p.Hostname(), rexPort)
			return []string{u, p.String()}
		}
		return []string{u}
	case !IsName(endpoint):
		return []string{"https://" + endpoint, "http://" + endpoint}
	}
	return []string{"https://" + endpoint, "https://" + net.JoinHostPort(endpoint, rexPort), "http://" + net.JoinHostPort(endpoint, rexPort)}
}

// dialProtocol is what a dial route's request asks to upgrade to: a plain
// stream of bytes to where it leads.
const dialProtocol = "rex.bytes.v1"

// tailnetHost reports whether host is on the tailnet as Rex's command
// line tells it: a Tailscale address or a name under ts.net.
func tailnetHost(host string) bool {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return tsaddr.IsTailscaleIP(ip)
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".ts.net")
}

// DialTailnet connects to host and port, an address of a host of the
// server's list on the tailnet, through GET /api/tailnet/dial of the
// server on the socket or pipe sock, as Rex's apiclient.DialTailnet: the
// server's built-in Tailscale dials it, and every byte after its 101 is
// the host's.
func DialTailnet(ctx context.Context, sock, host, port string) (net.Conn, error) {
	conn, err := dialPath(ctx, sock)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	req, _ := http.NewRequest(http.MethodGet, socketBase+"/api/tailnet/dial?"+url.Values{"host": {host}, "port": {port}}.Encode(), nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", dialProtocol)
	br := bufio.NewReader(conn)
	var res *http.Response
	if err = req.Write(conn); err == nil {
		res, err = http.ReadResponse(br, req)
	}
	if err == nil && res.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		err = fmt.Errorf("tailnet dial %s: %s: %s", net.JoinHostPort(host, port), res.Status, bytes.TrimSpace(body))
	}
	// Once ctx has ended, its deadline is on conn: the dial failed.
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return readerConn{conn, br}, nil
}

// readerConn is a connection whose reads come through r, which may hold
// bytes already read from it.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// appInfo is how GoRex's app says hello.
func appInfo() clientInfo {
	return clientInfo{Kind: "app", Platform: platform(), Name: "GoRex", Version: Version}
}

// DialApp connects, as GoRex's app and starting none, to the server at
// endpoint: a unix:// or npipe:// socket, else a TCP address tried at
// each of ProbeURLs in turn.
func DialApp(ctx context.Context, endpoint string) (*Client, error) {
	return dialAppWith(ctx, endpoint, http.DefaultClient)
}

// DialAppVia connects as DialApp does to the server at a TCP endpoint,
// each connection made through dial, as a TunnelDialer's.
func DialAppVia(ctx context.Context, endpoint string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*Client, error) {
	return dialAppWith(ctx, endpoint, &http.Client{Transport: &http.Transport{DialContext: dial}})
}

func dialAppWith(ctx context.Context, endpoint string, hc *http.Client) (*Client, error) {
	if strings.HasPrefix(endpoint, "unix://") || strings.HasPrefix(endpoint, "npipe://") {
		u, err := url.Parse(endpoint)
		if err != nil || u.Path == "" {
			return nil, fmt.Errorf("%q names no socket", endpoint)
		}
		return sayHello(ctx, socketClient(filepath.FromSlash(u.Path)), socketBase, appInfo(), "")
	}
	var errs []error
	for _, u := range ProbeURLs(endpoint) {
		c, err := sayHello(ctx, hc, u, appInfo(), "")
		if err == nil {
			return c, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, err))
	}
	return nil, errors.Join(errs...)
}

// Resume continues the client on a new connection to its server with
// the last welcome's reconnect token: the server gives it back its
// sessions and blocks, or makes it a new client once the token has
// expired, as after the server started again.
func (c *Client) Resume(ctx context.Context) (*Client, error) {
	r, err := sayHello(ctx, c.hc, c.base, c.info, c.token)
	if err == nil {
		r.local = c.local
	}
	return r, err
}

// A TunnelDialer connects to TCP addresses through dial tunnels of its
// client's server, a block for each address in one of its sessions, as
// Rex 2304's app reaches tailnet hosts through its server's built-in
// Tailscale: the server dials each connection, through its tailnet when
// the address is on it.
type TunnelDialer struct {
	c       *Client
	session string
	mu      sync.Mutex
	blocks  map[string]string // nil once closed
}

// NewTunnelDialer dials through c's server, in its session session.
func NewTunnelDialer(c *Client, session string) *TunnelDialer {
	return &TunnelDialer{c: c, session: session, blocks: map[string]string{}}
}

// DialContext connects to addr, a host and port, through the server.
func (d *TunnelDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("%s: no port number", addr)
	}
	block, err := d.block(ctx, addr, host, n)
	if err != nil {
		return nil, err
	}
	ws, err := d.c.OpenBytes(ctx, d.session, block, ConnRef())
	if err != nil {
		return nil, err
	}
	mine, theirs := net.Pipe()
	go Relay(context.Background(), ws, closeWriter{theirs}, nil)
	return mine, nil
}

// block is the tunnel block to addr, made at the first dial.
func (d *TunnelDialer) block(ctx context.Context, addr, host string, port int) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.blocks == nil {
		// Its connections' streams, ended by Close, would come back.
		return "", net.ErrClosed
	}
	if b, ok := d.blocks[addr]; ok {
		return b, nil
	}
	var out struct {
		BlockID string `json:"block_id"`
	}
	opts := map[string]any{"host": host, "port": port}
	if err := d.c.CallContext(ctx, "session.new_block", map[string]any{"session_id": d.session, "flavor": DialFlavor, "options": opts, "label": "fwd " + addr}, &out); err != nil {
		return "", err
	}
	d.blocks[addr] = out.BlockID
	return out.BlockID, nil
}

// Close closes the dialer's tunnel blocks; their connections end, and
// it dials no more.
func (d *TunnelDialer) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for addr, block := range d.blocks {
		if err := d.c.Call("block.close", map[string]any{"session_id": d.session, "block_id": block}, nil); err != nil {
			log.Printf("closing the tunnel to %s: %v", addr, err)
		}
	}
	d.blocks = nil
}

// closeWriter ends a pipe as its other end's reader sees the stream end:
// a pipe cannot close one direction alone.
type closeWriter struct{ net.Conn }

func (c closeWriter) CloseWrite() error { return c.Close() }

// Drop drops the connection with no close, as a network drops one.
func (c *Client) Drop() { c.ws.CloseNow() }

// Downloaded is what a download learnt of the file: its absolute path,
// name and version, which is empty when the file just changed, and
// whether the copy whose version the download named is still current,
// when nothing was written.
type Downloaded struct {
	Path        string `json:"path"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	NotModified bool   `json:"not_modified"`
}

// Download writes a file of a terminal block's machine to w, through
// the block's download_begin, unless the file still has the version
// ifNoneMatch names.
func (c *Client) Download(ctx context.Context, session, block, path, ifNoneMatch string, w io.Writer) (Downloaded, error) {
	var out struct {
		Downloaded
		Ticket string `json:"ticket"`
	}
	args := map[string]any{"ref": "download:" + strings.TrimPrefix(newID("x"), "x:"), "path": path}
	if ifNoneMatch != "" {
		args["if_none_match"] = ifNoneMatch
	}
	if err := c.CallContext(ctx, TerminalCreator+".download_begin", map[string]any{"session_id": session, "block_id": block, "args": args}, &out); err != nil || out.NotModified {
		return out.Downloaded, err
	}
	ws, err := c.openTicket(out.Ticket)
	if err != nil {
		return Downloaded{}, err
	}
	defer ws.CloseNow()
	for {
		_, b, err := ws.Read(ctx)
		switch {
		case err != nil:
			return Downloaded{}, fmt.Errorf("downloading %s: %w", path, err)
		case len(b) == 0:
			return out.Downloaded, nil
		}
		if _, err := w.Write(b); err != nil {
			return Downloaded{}, err
		}
	}
}

// Upload sends files of this machine to a terminal block's machine, one
// batch through the block's upload_begin, in order: the terminal types
// their paths once all arrived. sent hears how many bytes went in all.
func (c *Client) Upload(ctx context.Context, session, block string, paths []string, sent func(int64)) error {
	batch := strings.TrimPrefix(newID("x"), "x:")
	var total int64
	for i, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		var n int64
		err = c.uploadOne(ctx, session, block, f, batch, i, len(paths), func(k int64) { n = k; sent(total + k) })
		f.Close()
		if err != nil {
			return err
		}
		total += n
	}
	return nil
}

// errUploadRefused is an upload whose bytes the terminal refused, in
// Rex's words.
var errUploadRefused = errors.New("The terminal refused the file. It may have changed while it was uploading.")

// uploadOne sends a file as the index'th of a batch of count.
func (c *Client) uploadOne(ctx context.Context, session, block string, f *os.File, batch string, index, count int, sent func(int64)) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	args := map[string]any{"ref": "upload:" + strings.TrimPrefix(newID("x"), "x:"), "name": filepath.Base(f.Name()), "size": st.Size()}
	if count > 1 {
		args["batch"], args["index"], args["count"] = batch, index, count
	}
	var out struct {
		Ticket string `json:"ticket"`
	}
	if err := c.CallContext(ctx, TerminalCreator+".upload_begin", map[string]any{"session_id": session, "block_id": block, "args": args}, &out); err != nil {
		return err
	}
	ws, err := c.openTicket(out.Ticket)
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	buf := make([]byte, maxDataMessage)
	var n int64
	for {
		k, err := f.Read(buf)
		if k > 0 {
			if err := ws.Write(ctx, websocket.MessageBinary, buf[:k]); err != nil {
				return err
			}
			n += int64(k)
			sent(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	// An empty message ends the file; the terminal closes the stream.
	if err := ws.Write(ctx, websocket.MessageBinary, nil); err != nil {
		return err
	}
	_, _, err = ws.Read(ctx)
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure:
		return nil
	case uploadBroken:
		return errUploadRefused
	}
	return err
}

// openTicket opens a rex.data.bytes.v1 stream with a ticket a block
// method or data.connect gave.
func (c *Client) openTicket(ticket string) (*websocket.Conn, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil {
		return nil, err
	}
	ws, _, _, err := c.dialDataOf(bytesProtocol, append([]byte{msgHello}, raw...))
	return ws, err
}

// ForwardTarget is what a forward reaches on the server's side, as rex
// forward open and the app's Forward Port… take it: a URL, host:port,
// or a port of localhost, taken as http.
type ForwardTarget struct {
	URL  *url.URL
	Host string
	Port int
}

// ParseForwardTarget reads a forward's target.
func ParseForwardTarget(arg string) (ForwardTarget, error) {
	t := ForwardTarget{URL: &url.URL{Scheme: "http"}}
	hostPort := arg
	if strings.Contains(arg, "://") {
		u, err := url.Parse(arg)
		if err != nil {
			return t, fmt.Errorf("target %q: %v", arg, err)
		}
		t.URL, hostPort = u, u.Host
		if u.Port() == "" {
			p, err := net.LookupPort("tcp", u.Scheme)
			if err != nil {
				return t, fmt.Errorf("target %q: no port, and %s has no usual one", arg, u.Scheme)
			}
			hostPort = net.JoinHostPort(u.Hostname(), strconv.Itoa(p))
		}
	} else if !strings.Contains(arg, ":") {
		hostPort = "localhost:" + arg
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return t, fmt.Errorf("target %q: want a URL, host:port or a port", arg)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return t, fmt.Errorf("target %q: port %q is not a number from 1 to 65535", arg, port)
	}
	t.Host, t.Port = host, n
	return t, nil
}

// At is the target's URL with its host and port changed to hostPort,
// where the forward is reached.
func (t ForwardTarget) At(hostPort string) string {
	u := *t.URL
	u.Host = hostPort
	return u.String()
}
