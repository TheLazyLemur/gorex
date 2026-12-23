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
	"strings"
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
	// not know. It may run before Start returns. It must not wait on the
	// plugin (Request, OpenTerminal, Shutdown, Err): only the goroutine it
	// runs on reads the plugin's answers.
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
	hello, err := Encode(&cfg.Hello)
	if err != nil {
		return nil, err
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
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so a kill reaches the processes it starts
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
	go p.run(fromR)

	timer := time.NewTimer(helloTimeout)
	defer timer.Stop()
	// Its answer or its exit says why a write fails; a plugin that does
	// not read hello is killed at the timeout, which ends the write.
	go p.write(hello, time.Time{})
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
		return nil, fmt.Errorf("the plugin did not answer hello in time (%s) (%s)", helloTimeout, p.state)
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

// Send sends a message that has no reply, such as a block event. It
// waits while the plugin's pipe is full.
func (p *Plugin) Send(m Message) error {
	line, err := Encode(m)
	if err != nil {
		return err
	}
	return p.write(line, time.Time{})
}

// write writes one line to the plugin by deadline, or with none when it is
// zero. A line cut short leaves nothing the plugin could read next, so the
// plugin is killed.
func (p *Plugin) write(line []byte, deadline time.Time) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.to.SetWriteDeadline(deadline)
	n, err := p.to.Write(line)
	if err != nil && n > 0 {
		p.killGroup()
	}
	return err
}

// Request sends r with the next request id, which it sets in r, and waits
// for its reply: its result, or its *Error. The header's TimeoutMS, when
// set, also bounds the wait. r must not be in two requests at once.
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
	id := p.nextID
	p.pending[id] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
	}()
	h.ID = id
	line, err := Encode(r)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := p.write(line, deadline); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		// The plugin closed its end: it is going, so say why.
		select {
		case <-p.done:
			return nil, p.ended()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case rep := <-ch:
		return rep.outcome()
	case <-ctx.Done():
		// shortcut: the request is not cancelled with a cancel message; send one (cause "deadline") when #312 needs it.
		return nil, ctx.Err()
	case <-p.done:
		select { // it may have answered before it exited
		case rep := <-ch:
			return rep.outcome()
		default:
			return nil, p.ended()
		}
	}
}

func (r *Reply) outcome() (json.RawMessage, error) {
	if r.Error != nil {
		return nil, r.Error
	}
	return r.Result, nil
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
	kill := time.AfterFunc(grace, p.killGroup) // also ends a write to a full pipe
	defer kill.Stop()
	p.Send(&Shutdown{GraceMS: grace.Milliseconds()}) // it may be gone already
	return p.Err()
}

// kill kills the process and waits for it to be done.
func (p *Plugin) kill() {
	p.killGroup()
	<-p.done
}

// killGroup kills the plugin and the processes it started, unless it is
// done.
func (p *Plugin) killGroup() {
	select {
	case <-p.done: // its group id may belong to someone else by now
	default:
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	}
}

// run reads the plugin's lines until it has exited and its pipe has
// closed, then says why it ended.
func (p *Plugin) run(from *os.File) {
	read := make(chan struct{})
	go func() { p.read(from); close(read) }()
	exited := make(chan error, 1)
	go func() { exited <- p.cmd.Wait() }()
	var werr error
	select {
	case <-read: // the pipe closed: give the process a moment to exit on its own
		select {
		case werr = <-exited:
		case <-time.After(time.Second):
			p.killGroup()
			werr = <-exited
		}
	case werr = <-exited: // it exited: give a process it started that holds the pipe a moment
		select {
		case <-read:
		case <-time.After(time.Second):
			p.killGroup()
			from.Close()
			<-read
		}
	}
	from.Close()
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

// read reads the plugin's lines until its pipe closes.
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
	if err := sc.Err(); err != nil && !errors.Is(err, os.ErrClosed) {
		slog.Warn("stopped reading the plugin", "plugin", p.cfg.Hello.Name, "error", err)
		p.killGroup() // nothing it says can be heard any more
	}
}

func (p *Plugin) handle(m Message) {
	p.mu.Lock()
	welcomed := p.welcomed
	if r, ok := m.(*Reply); ok {
		ch := p.pending[r.ID]
		delete(p.pending, r.ID) // one reply each: the channel holds it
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
		p.to.Close() // as Rex does: the plugin may read to the end before it exits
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

// logStderr logs each line the plugin writes on its stderr, as Rex does,
// and reads to the end so that the plugin never writes to a closed pipe.
func (p *Plugin) logStderr(r *os.File) {
	defer r.Close()
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadSlice('\n') // a longer line comes in pieces
		if len(line) > 0 {
			slog.Info(strings.TrimSuffix(string(line), "\n"), "plugin", p.cfg.Hello.Name, "stream", "stderr")
		}
		if err != nil && err != bufio.ErrBufferFull {
			return
		}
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
	os.Remove(path) // left by a server that did not stop cleanly
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveData hands each data connection to the terminal waiting for its
// token.
func (p *Plugin) serveData() {
	for {
		c, err := p.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // such as too many open files: the next may work
			slog.Warn("could not accept a plugin's data connection", "plugin", p.cfg.Hello.Name, "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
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
	defer p.mu.Unlock()
	ch := p.terms[string(h[1:])]
	delete(p.terms, string(h[1:]))
	if ch == nil {
		c.Close()
		return
	}
	ch <- c // under the lock, so that OpenTerminal giving up sees it; one per token, so it never waits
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
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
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
	return t.p.Send(&DataCancel{BlockID: t.blockID, StreamID: t.streamID, Cause: "other"})
}
