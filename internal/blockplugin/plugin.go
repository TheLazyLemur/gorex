//go:build unix

package blockplugin

import (
	"bufio"
	"bytes"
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
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

// outputGrace is how long the last of an exited plugin's output has to be
// read.
const outputGrace = 500 * time.Millisecond

// helloTimeout is how long a plugin has to answer hello, and byeGrace how
// long to exit once it said bye by itself, as in Rex.
var (
	helloTimeout = 10 * time.Second
	byeGrace     = 5 * time.Second
)

// Rex's limits on what a plugin says. A longer line of the protocol is
// skipped, which breaks the protocol as any line that cannot be used; at
// maxViolations within violationWindow the plugin is killed. Of its own
// output the log takes the start of each line, and no more than
// outputPerSecond.
const (
	maxLine         = 8 << 20
	maxViolations   = 20
	violationWindow = time.Minute
	maxWarnings     = 5 // of each kind that are logged
	maxOutputLine   = 8 << 10
	outputPerSecond = 16 << 10
)

// Plugin is a running plugin process.
type Plugin struct {
	cfg     Config
	cmd     *exec.Cmd
	ln      net.Listener
	to      *os.File // the plugin's fd 3
	welcome Welcome

	writing chan struct{} // holds a value while a line is written on to

	mu       sync.Mutex
	nextID   uint64
	pending  map[uint64]chan *Reply
	terms    map[string]chan net.Conn // by token
	streams  map[string]*Terminal     // each block's last, until the plugin tells of its end
	started  chan Message             // the welcome, or the bye that refused
	welcomed bool
	bye      bool

	done  chan struct{}
	err   error  // why it ended, nil after bye; set before done closes
	state string // how the process exited, set before done closes
	// reason is the bye's, set before done closes.
	reason string
	left   chan struct{} // closed at a bye after the welcome

	reaped atomic.Bool // the process was waited for, so its IDs may be another's

	// The reading goroutine's own.
	violations []time.Time
	warned     map[string]int // by message
	flooded    bool           // read once that goroutine ended
}

// Start starts a plugin, says hello and waits for its welcome; the plugin
// is killed when ctx ends first.
func Start(ctx context.Context, cfg Config) (*Plugin, error) {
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
	outR, outW, err := os.Pipe()
	if err != nil {
		ln.Close()
		toR.Close()
		toW.Close()
		fromR.Close()
		fromW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		ln.Close()
		toR.Close()
		toW.Close()
		fromR.Close()
		fromW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Dir = cfg.Hello.StateDir
	cmd.Env = append(slices.Clone(cfg.Env), "REX_PLUGIN_PIPES=3,4")
	cmd.ExtraFiles = []*os.File{toR, fromW}
	cmd.Stdout, cmd.Stderr = outW, errW
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so a kill reaches the processes it starts
	err = cmd.Start()
	toR.Close()
	fromW.Close()
	outW.Close()
	errW.Close()
	if err != nil {
		ln.Close()
		toW.Close()
		fromR.Close()
		outR.Close()
		errR.Close()
		return nil, err
	}
	p := &Plugin{
		cfg: cfg, cmd: cmd, ln: ln, to: toW,
		pending: map[uint64]chan *Reply{}, terms: map[string]chan net.Conn{}, streams: map[string]*Terminal{},
		started: make(chan Message, 1), done: make(chan struct{}), left: make(chan struct{}),
		writing: make(chan struct{}, 1), warned: map[string]int{},
	}
	if cfg.OnStart != nil {
		cfg.OnStart(cmd.Process.Pid)
	}
	go p.logOutput(outR, "stdout")
	go p.logOutput(errR, "stderr")
	go func() { // as Rex does: a process that left the group may hold them open
		<-p.done
		time.Sleep(outputGrace)
		outR.Close()
		errR.Close()
	}()
	go p.serveData()
	go p.run(fromR)

	timer := time.NewTimer(helloTimeout)
	defer timer.Stop()
	// Its answer or its exit says why a write fails; a plugin that does
	// not read hello is killed at the timeout, which ends the write.
	go p.write(context.Background(), hello)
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
		p.Kill()
		return nil, &ExitError{Msg: fmt.Sprintf("the plugin did not answer hello in time (%s)", helloTimeout), State: p.state}
	case <-ctx.Done():
		p.Kill()
		return nil, ctx.Err()
	}
	if bye, ok := m.(*Bye); ok {
		p.Kill()
		return nil, &RefusedError{Reason: bye.Reason}
	}
	p.welcome = *m.(*Welcome)
	if got, host := p.welcome.APIRevision, cfg.Hello.APIRevision; got > host {
		p.Kill()
		return nil, &RevisionError{Host: host, Plugin: got}
	}
	return p, nil
}

// Welcome is the plugin's answer to hello.
func (p *Plugin) Welcome() Welcome { return p.welcome }

// Done is closed once the plugin has exited.
func (p *Plugin) Done() <-chan struct{} { return p.done }

// Left is closed once a plugin that ran says bye, which it may do some time
// before it exits: it is killed when it has not in 5 s.
func (p *Plugin) Left() <-chan struct{} { return p.left }

// Err says why the plugin ended: nil when it said bye first.
func (p *Plugin) Err() error {
	<-p.done
	return p.err
}

// Exit waits for the plugin to end, and says how its process did, as "exit
// status 0", and the reason in its bye, if it gave one.
func (p *Plugin) Exit() (state, reason string) {
	<-p.done
	return p.state, p.reason
}

// Send sends a message that has no reply, such as a block event. It
// waits while the plugin's pipe is full.
func (p *Plugin) Send(m Message) error {
	line, err := Encode(m)
	if err != nil {
		return err
	}
	return p.write(context.Background(), line)
}

// write writes one line to the plugin by ctx's deadline, the wait for the
// line before it included: the plugin may not be reading that one. A line
// cut short leaves nothing the plugin could read next, so the plugin is
// killed.
func (p *Plugin) write(ctx context.Context, line []byte) error {
	select {
	case p.writing <- struct{}{}:
		defer func() { <-p.writing }()
	case <-ctx.Done():
	}
	if ctx.Err() != nil { // also when both were so: what ended it may have been written
		return ctx.Err()
	}
	deadline, _ := ctx.Deadline()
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
	late := false // the reply may still come, and breaks no rule then
	defer func() {
		if !late {
			p.mu.Lock()
			delete(p.pending, id)
			p.mu.Unlock()
		}
	}()
	h.ID = id
	line, err := Encode(r)
	if err != nil {
		return nil, err
	}
	if err := p.write(ctx, line); err != nil {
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
		cause := "abandoned"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			cause = "deadline"
		}
		late = true
		go p.Send(&Cancel{ID: id, Cause: cause}) // the plugin may not be reading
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

// Kill kills the plugin and the processes it started, and waits for it to
// be done.
func (p *Plugin) Kill() {
	p.killGroup()
	<-p.done
}

// killGroup kills the plugin and the processes it started, unless it has
// exited.
func (p *Plugin) killGroup() {
	if p.reaped.Load() {
		return
	}
	syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	p.cmd.Process.Kill() // it may have moved to another group
}

// run reads the plugin's lines until it has exited and its pipe has
// closed, then says why it ended.
func (p *Plugin) run(from *os.File) {
	read := make(chan struct{})
	go func() { p.read(from); close(read) }()
	exited := make(chan error, 1)
	go func() {
		err := p.cmd.Wait()
		// What it started ends with it. At once: a group with no process
		// left in it lets its ID go to another.
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		p.reaped.Store(true)
		exited <- err
	}()
	var werr error
	select {
	case <-read: // the pipe closed: give the process a moment to exit on its own
		select {
		case werr = <-exited:
		case <-time.After(time.Second):
			p.killGroup()
			werr = <-exited
		}
	case werr = <-exited: // it exited: a process that left its group may hold the pipe
		select {
		case <-read:
		case <-time.After(time.Second):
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
	switch {
	case p.flooded:
		p.err = &FloodError{}
	case !p.bye:
		p.err = &ExitError{Msg: "the plugin closed its pipe without saying goodbye", State: p.state}
	}
	p.mu.Unlock()
	close(p.done)
}

// read reads the plugin's lines until its pipe closes, or it broke the
// protocol too often.
func (p *Plugin) read(from *os.File) {
	defer func() {
		for msg, n := range p.warned {
			if n > maxWarnings {
				slog.Warn("left out repeats of a warning about the plugin", "plugin", p.cfg.Hello.Name, "warning", msg, "suppressed", n-maxWarnings)
			}
		}
	}()
	br := bufio.NewReaderSize(from, 64<<10)
	for !p.flooded {
		line, tooLong, err := readLine(br, maxLine)
		if err != nil {
			if err != io.EOF && !errors.Is(err, os.ErrClosed) {
				slog.Warn("stopped reading the plugin", "plugin", p.cfg.Hello.Name, "error", err)
				p.killGroup() // nothing it says can be heard any more
			}
			return
		}
		if len(line) == 0 {
			continue
		}
		var m Message
		if tooLong {
			err = fmt.Errorf("bad plugin protocol message: plugin protocol line too long: longer than %d bytes", maxLine)
		} else {
			// As the values that Decode reads itself: what it passes on as
			// JSON may go to clients, which end a connection for it.
			m, err = Decode(bytes.ToValidUTF8(line, []byte("\uFFFD")))
		}
		if err != nil {
			p.violation("skipping a line from the plugin that could not be read", "error", err)
			continue
		}
		p.handle(m)
	}
}

// readLine reads a line without its newline, of a longer one than limit
// the start alone. What follows the last newline is no line.
func readLine(br *bufio.Reader, limit int) (line []byte, tooLong bool, err error) {
	for {
		b, err := br.ReadSlice('\n')
		room := limit - len(line)
		if err == nil {
			b = b[:len(b)-1]
		}
		if len(b) > room {
			b, tooLong = b[:room], true
		}
		line = append(line, b...)
		if err != bufio.ErrBufferFull {
			return line, tooLong, err
		}
	}
}

// violation notes that the plugin broke the protocol, as msg says, and
// kills it when it did so too often.
func (p *Plugin) violation(msg string, args ...any) {
	if p.warned[msg]++; p.warned[msg] <= maxWarnings {
		slog.Warn(msg, append([]any{"plugin", p.cfg.Hello.Name}, args...)...)
	}
	now := time.Now()
	p.violations = append(slices.DeleteFunc(p.violations, func(at time.Time) bool { return now.Sub(at) > violationWindow }), now)
	if len(p.violations) >= maxViolations {
		p.flooded = true
		p.killGroup()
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
			p.violation("dropping a reply to a request that is not waiting", "id", r.ID)
			return
		}
		ch <- r
		return
	}
	if bye, ok := m.(*Bye); ok {
		if welcomed && !p.bye {
			close(p.left)
			time.AfterFunc(byeGrace, p.killGroup)
		}
		p.bye, p.reason = true, bye.Reason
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
	if isWelcome {
		p.violation("skipping a message the plugin should not have sent", "type", m.MessageType())
		return
	}
	if id, ok := aboutBlock(m); ok && !blockID.MatchString(id) {
		p.violation("skipping a line from the plugin that could not be read", "error", m.MessageType()+": the block ID is not one")
		return
	}
	if c, ok := m.(*DataClosed); ok {
		p.mu.Lock()
		if t := p.streams[c.BlockID]; t != nil && t.id == c.StreamID {
			delete(p.streams, c.BlockID)
			t.closed = c
			close(t.told)
		}
		p.mu.Unlock()
	}
	if welcomed && p.cfg.OnMessage != nil {
		p.cfg.OnMessage(m)
	}
}

// aboutBlock is the ID of the block a plugin's message is about, if it is
// about one.
func aboutBlock(m Message) (string, bool) {
	switch m := m.(type) {
	case *Ack:
		return m.BlockID, true
	case *BlockAction:
		return m.BlockID, true
	case *BlockFault:
		return m.BlockID, true
	case *DataClosed:
		return m.BlockID, true
	}
	return "", false
}

var blockID = regexp.MustCompile(`(?i)^block:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// escapes are the terminal control sequences in a plugin's output, whole
// or cut short.
var escapes = regexp.MustCompile("\x1b(?:\\[[0-?]*[ -/]*[@-~]?|[\\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[ -/]*[0-~])?")

// logOutput logs what the plugin writes on stdout or stderr, as Rex does: a
// record for each line, without its escape sequences, and no more than the
// log takes. It reads to the end, so that the plugin never writes to a
// closed or a full pipe.
func (p *Plugin) logOutput(r *os.File, stream string) {
	defer r.Close()
	log := slog.With("plugin", p.cfg.Hello.Name, "stream", stream)
	br := bufio.NewReader(r)
	var second time.Time // that the bytes logged count for
	logged, dropped := 0, 0
	tell := func() {
		if dropped > 0 {
			log.Warn("dropped plugin output because the plugin printed faster than the log takes", "lines", dropped, "bytes_per_second", outputPerSecond)
		}
		second, logged, dropped = time.Now(), 0, 0
	}
	for {
		line, _, err := readLine(br, maxOutputLine)
		if time.Since(second) >= time.Second {
			tell()
		}
		switch {
		case len(line) == 0:
		case logged+len(line) > outputPerSecond:
			dropped++
		default:
			logged += len(line)
			// The log may be shown in a terminal, which nothing left here drives.
			log.Info(strings.Map(func(r rune) rune {
				if unicode.IsControl(r) && r != '\t' {
					return ' '
				}
				return r
			}, escapes.ReplaceAllString(string(line), "")))
		}
		if err != nil {
			tell()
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

// closedGrace is how long after a data stream's connection ends the plugin
// has to say why, as in Rex, and cancelTime how long it has to read that the
// server ended one.
const (
	closedGrace = 2 * time.Second
	cancelTime  = time.Second
)

// ErrNotStarted is why OpenTerminal fails for a plugin that took too long.
var ErrNotStarted = errors.New("the plugin did not start the terminal UI in time")

// Terminal is a run of a block's terminal UI: Read reads its output.
type Terminal struct {
	conn    net.Conn
	p       *Plugin
	block   string
	id      uint64
	wmu     sync.Mutex
	read    atomic.Uint64
	told    chan struct{} // closed once closed, what the plugin says of the end, is set
	closed  *DataClosed
	stopped context.Context // done once Stop was called
	stop    context.CancelFunc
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
	t := &Terminal{p: p, block: open.BlockID, id: open.StreamID, told: make(chan struct{})}
	t.stopped, t.stop = context.WithCancel(context.Background())
	p.mu.Lock()
	last := p.streams[t.block]
	p.mu.Unlock()
	if last != nil { // one at a time, as Rex has it
		select {
		case <-last.told:
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errors.New("the plugin has not ended the last run of the terminal UI")
			}
			return nil, ctx.Err()
		case <-p.done:
			return nil, p.ended()
		}
	}
	p.mu.Lock()
	p.terms[string(tok)] = ch
	p.streams[t.block] = t
	p.mu.Unlock()
	refused := false
	defer func() {
		p.mu.Lock()
		delete(p.terms, string(tok))
		if refused && p.streams[t.block] == t {
			delete(p.streams, t.block)
		}
		p.mu.Unlock()
		select {
		case c := <-ch: // came too late
			c.Close()
		default:
		}
	}()
	_, err := p.Request(ctx, open)
	if err == nil {
		select {
		case t.conn = <-ch:
			return t, nil
		case <-ctx.Done():
			err = ctx.Err()
		case <-p.done:
			return nil, p.ended()
		}
	}
	refused = ctx.Err() == nil
	if !refused { // the plugin may still open it
		t.Cancel()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, ErrNotStarted
	}
	return nil, err
}

// Read reads the terminal UI's output.
func (t *Terminal) Read(b []byte) (int, error) {
	n, err := t.conn.Read(b)
	t.read.Add(uint64(n))
	return n, err
}

// Input types b into the terminal UI. It waits for the plugin to read, as
// Resize does.
func (t *Terminal) Input(b []byte) error { return t.frame(AppendTerminalInput(nil, b)) }

// Resize resizes the terminal UI.
func (t *Terminal) Resize(s TerminalSize) error { return t.frame(AppendTerminalResize(nil, s)) }

func (t *Terminal) frame(f []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.conn.Write(f)
	return err
}

// Stop ends the terminal UI's connection, without waiting. Cancel then tells
// the plugin, unless it is ending too.
func (t *Terminal) Stop() {
	t.stop()
	t.conn.Close()
}

// Cancel tells the plugin that the server ended the data stream.
func (t *Terminal) Cancel() error {
	line, err := Encode(&DataCancel{BlockID: t.block, StreamID: t.id, Cause: "other"})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cancelTime)
	defer cancel()
	return t.p.write(ctx, line)
}

// Closed is what the plugin says of the end of the terminal UI, whose
// connection has ended: an error when it broke the protocol. A stopped one
// is not waited for.
func (t *Terminal) Closed() (*DataClosed, error) {
	defer t.conn.Close()
	late := time.NewTimer(closedGrace)
	defer late.Stop()
	select {
	case <-t.stopped.Done():
		return nil, net.ErrClosed
	case <-t.told:
		c := t.closed
		if n := t.read.Load(); c.Count != n {
			return nil, fmt.Errorf("the plugin broke the data stream protocol: data.closed counted %d bytes, but %d arrived", c.Count, n)
		}
		return c, nil
	case <-late.C:
		return nil, errors.New("the plugin's connection for the stream ended without a reason")
	case <-t.p.done:
		return nil, t.p.ended()
	}
}
