//go:build unix

package blockplugin

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// helloTimeout is how long a plugin has to answer hello, as in Rex.
var helloTimeout = 10 * time.Second

// Config is how to start a plugin.
type Config struct {
	// Command is the program and its arguments.
	Command []string
	// Env is added to the server's environment, such as REX_SERVER.
	Env []string
	// Hello is the first line the plugin reads. Start listens on its
	// DataEndpoint for the plugin's data connections.
	Hello Hello
	// OnMessage gets, in order and on the reading goroutine, each line the
	// plugin sends after its welcome that is not a reply: acks, block
	// actions and faults, data.closed, bye, and types this package does
	// not know.
	OnMessage func(Message)
}

// Plugin is a running plugin process.
type Plugin struct {
	cfg     Config
	cmd     *exec.Cmd
	ln      net.Listener
	to      *os.File // the plugin's fd 3
	welcome Welcome

	wmu sync.Mutex // one line at a time on to

	mu       sync.Mutex
	nextID   uint64
	pending  map[uint64]chan *Reply
	terms    map[string]chan net.Conn // by token
	started  chan Message             // the welcome, or the bye that refused
	welcomed bool
	bye      bool

	done  chan struct{}
	err   error  // why it ended, nil after bye; set before done closes
	state string // how the process exited
}

// Start starts a plugin, says hello and waits for its welcome.
func Start(cfg Config) (*Plugin, error) {
	if len(cfg.Command) == 0 {
		return nil, errors.New("a block plugin's program is missing")
	}
	ln, err := listenData(cfg.Hello.DataEndpoint)
	if err != nil {
		return nil, err
	}
	toR, toW, err := os.Pipe()
	if err != nil {
		ln.Close()
		return nil, err
	}
	fromR, fromW, err := os.Pipe()
	if err != nil {
		ln.Close()
		toR.Close()
		toW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		ln.Close()
		toR.Close()
		toW.Close()
		fromR.Close()
		fromW.Close()
		return nil, err
	}
	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Env = append(append(os.Environ(), cfg.Env...), "REX_PLUGIN_PIPES=3,4")
	cmd.ExtraFiles = []*os.File{toR, fromW}
	cmd.Stderr = errW
	err = cmd.Start()
	toR.Close()
	fromW.Close()
	errW.Close()
	if err != nil {
		ln.Close()
		toW.Close()
		fromR.Close()
		errR.Close()
		return nil, err
	}
	p := &Plugin{
		cfg: cfg, cmd: cmd, ln: ln, to: toW,
		pending: map[uint64]chan *Reply{}, terms: map[string]chan net.Conn{},
		started: make(chan Message, 1), done: make(chan struct{}),
	}
	go p.logStderr(errR)
	go p.serveData()
	go p.read(fromR)

	if err := p.send(&cfg.Hello); err != nil {
		p.kill()
		return nil, err
	}
	timer := time.NewTimer(helloTimeout)
	defer timer.Stop()
	var m Message
	select {
	case m = <-p.started:
	case <-p.done:
		select { // it may have answered before it exited
		case m = <-p.started:
		default:
			return nil, p.err
		}
	case <-timer.C:
		p.kill()
		return nil, fmt.Errorf("the plugin did not answer hello in time (%s)", helloTimeout)
	}
	if bye, ok := m.(*Bye); ok {
		p.kill()
		return nil, fmt.Errorf("the plugin refused to start: %s", bye.Reason)
	}
	p.welcome = *m.(*Welcome)
	if got, host := p.welcome.APIRevision, cfg.Hello.APIRevision; got > host {
		p.kill()
		return nil, fmt.Errorf("plugin protocol version mismatch: the host speaks API revisions 0..%d and the plugin chose %d (the plugin and Rex are probably different versions, so update Rex)", host, got)
	}
	return p, nil
}

// Welcome is the plugin's answer to hello.
func (p *Plugin) Welcome() Welcome { return p.welcome }

// Done is closed once the plugin has exited.
func (p *Plugin) Done() <-chan struct{} { return p.done }

// Err says why the plugin ended: nil when it said bye first.
func (p *Plugin) Err() error {
	<-p.done
	return p.err
}

// Send sends a message that has no reply, such as a block event.
func (p *Plugin) Send(m Message) error { return p.send(m) }

func (p *Plugin) send(m Message) error {
	line, err := Encode(m)
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err = p.to.Write(line)
	return err
}

// Request sends r with the next request id and waits for its reply: its
// result, or its *Error. The header's TimeoutMS, when set, also bounds the
// wait.
func (p *Plugin) Request(ctx context.Context, r Request) (json.RawMessage, error) {
	h := r.header()
	if h.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(h.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	ch := make(chan *Reply, 1)
	p.mu.Lock()
	p.nextID++
	h.ID = p.nextID
	p.pending[h.ID] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, h.ID)
		p.mu.Unlock()
	}()
	if err := p.send(r); err != nil {
		return nil, err
	}
	select {
	case rep := <-ch:
		if rep.Error != nil {
			return nil, rep.Error
		}
		return rep.Result, nil
	case <-ctx.Done():
		// shortcut: the request is not cancelled with a cancel message, whose causes are not recorded yet; send one when they are.
		return nil, ctx.Err()
	case <-p.done:
		return nil, p.ended()
	}
}

func (p *Plugin) ended() error {
	if p.err != nil {
		return p.err
	}
	return fmt.Errorf("the plugin exited (%s)", p.state)
}

// Shutdown asks the plugin to say bye and exit, and kills it when it has
// not within grace. It returns Err.
func (p *Plugin) Shutdown(grace time.Duration) error {
	p.send(&Shutdown{GraceMS: grace.Milliseconds()}) // it may be gone already
	select {
	case <-p.done:
	case <-time.After(grace):
		p.kill()
	}
	return p.Err()
}

// kill kills the process and waits for it to be done.
func (p *Plugin) kill() {
	p.cmd.Process.Kill()
	<-p.done
}

// read reads the plugin's lines until its pipe closes, then waits for the
// process.
func (p *Plugin) read(from *os.File) {
	sc := bufio.NewScanner(from)
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		m, err := Decode(sc.Bytes())
		if err != nil {
			slog.Warn("skipping a line from the plugin that could not be read", "plugin", p.cfg.Hello.Name, "error", err)
			continue
		}
		p.handle(m)
	}
	from.Close()
	// The pipe closed: give the process a moment to exit on its own.
	t := time.AfterFunc(time.Second, func() { p.cmd.Process.Kill() })
	werr := p.cmd.Wait()
	t.Stop()
	p.to.Close()
	p.ln.Close()
	p.state = p.cmd.ProcessState.String()
	var ee *exec.ExitError
	if werr != nil && !errors.As(werr, &ee) {
		p.state = werr.Error()
	}
	p.mu.Lock()
	if !p.bye {
		p.err = fmt.Errorf("the plugin closed its pipe without saying goodbye (%s)", p.state)
	}
	p.mu.Unlock()
	close(p.done)
}

func (p *Plugin) handle(m Message) {
	p.mu.Lock()
	welcomed := p.welcomed
	if r, ok := m.(*Reply); ok {
		ch := p.pending[r.ID]
		p.mu.Unlock()
		if ch == nil {
			slog.Warn("dropping a reply to a request that is not waiting", "plugin", p.cfg.Hello.Name, "id", r.ID)
			return
		}
		ch <- r
		return
	}
	if _, ok := m.(*Bye); ok {
		p.bye = true
	}
	_, isWelcome := m.(*Welcome)
	if !welcomed && (isWelcome || p.bye) {
		p.welcomed = true
		p.mu.Unlock()
		p.started <- m
		return
	}
	p.mu.Unlock()
	if welcomed && p.cfg.OnMessage != nil {
		p.cfg.OnMessage(m)
	}
}

// logStderr logs each line the plugin writes on its stderr, as Rex does.
func (p *Plugin) logStderr(r *os.File) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		slog.Info(sc.Text(), "plugin", p.cfg.Hello.Name, "stream", "stderr")
	}
}

// listenData listens on the socket of a plugin's data connections.
func listenData(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("the data stream socket path %q must be absolute", path)
	}
	if limit := len(syscall.RawSockaddrUnix{}.Path) - 1; len(path) > limit {
		return nil, fmt.Errorf("the data stream socket path %q is %d bytes, longer than the %d bytes this system allows for a Unix socket; use a shorter directory", path, len(path), limit)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return net.Listen("unix", path)
}

// serveData hands each data connection to the terminal waiting for its
// token.
func (p *Plugin) serveData() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.adopt(c)
	}
}

func (p *Plugin) adopt(c net.Conn) {
	var h [1 + tokenSize]byte
	c.SetReadDeadline(time.Now().Add(helloTimeout))
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != dataHeaderVersion {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	p.mu.Lock()
	ch := p.terms[string(h[1:])]
	delete(p.terms, string(h[1:]))
	p.mu.Unlock()
	if ch == nil {
		c.Close()
		return
	}
	ch <- c
}

// Terminal is a block's terminal UI: Read reads its output.
type Terminal struct {
	conn     net.Conn
	p        *Plugin
	blockID  string
	streamID uint64
	wmu      sync.Mutex
}

// OpenTerminal asks for a block's terminal UI with a token of its own,
// and waits for the plugin's data connection.
func (p *Plugin) OpenTerminal(ctx context.Context, open *TerminalOpen) (*Terminal, error) {
	if open.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(open.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	tok := make([]byte, tokenSize)
	rand.Read(tok)
	open.Token = base64.RawURLEncoding.EncodeToString(tok)
	ch := make(chan net.Conn, 1)
	p.mu.Lock()
	p.terms[string(tok)] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.terms, string(tok))
		p.mu.Unlock()
		select {
		case c := <-ch: // came too late
			c.Close()
		default:
		}
	}()
	if _, err := p.Request(ctx, open); err != nil {
		return nil, err
	}
	select {
	case c := <-ch:
		return &Terminal{conn: c, p: p, blockID: open.BlockID, streamID: open.StreamID}, nil
	case <-ctx.Done():
		return nil, errors.New("the plugin did not open the data stream in time")
	case <-p.done:
		return nil, p.ended()
	}
}

// Read reads the terminal UI's output.
func (t *Terminal) Read(b []byte) (int, error) { return t.conn.Read(b) }

// Input types b into the terminal UI.
func (t *Terminal) Input(b []byte) error { return t.frame(AppendTerminalInput(nil, b)) }

// Resize resizes the terminal UI.
func (t *Terminal) Resize(s TerminalSize) error { return t.frame(AppendTerminalResize(nil, s)) }

func (t *Terminal) frame(f []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.conn.Write(f)
	return err
}

// Close ends the terminal UI: its connection closes, then the plugin hears
// data.cancel, and answers with data.closed.
func (t *Terminal) Close() error {
	t.conn.Close()
	return t.p.send(&DataCancel{BlockID: t.blockID, StreamID: t.streamID, Cause: "other"})
}
