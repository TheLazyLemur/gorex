package rexlua

import (
	"bufio"
	"bytes"
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lua "github.com/yuin/gopher-lua"

	"gorex/internal/blockplugin"
)

// A Lua module that rex.plugin names runs in a process of its own, a block
// plugin as any other: this is that process. All of its blocks share one Lua
// state, in which one function runs at a time, and each block has a queue,
// so that its callbacks run in order. What stops a module that runs away is
// Rex 1.1.0-preview.2's but for maxHeap.

const (
	// loadLimit is how long the file may take to load, callbackLimit how
	// long a callback may run, what it waits for apart, and drawLimit a
	// draw. A callback that runs out of time maxTimeouts times in a row ends
	// its block.
	loadLimit     = 8 * time.Second
	callbackLimit = time.Second
	drawLimit     = 250 * time.Millisecond
	maxTimeouts   = 3
	// maxEvents is how many of its session's events a block may have
	// waiting.
	maxEvents = 256
	// saveDelay is how long after a callback the block's state is looked at,
	// and saved if it changed, as Rex 1.1.0-preview.3 does: preview.2 saves
	// it only as the server stops, and loses it with a plugin that fails.
	saveDelay = 2 * time.Second
	// maxHeap is what the module's Lua may keep in memory. Rex has no limit.
	maxHeap = 1 << 30
)

// PluginOptions are what a Lua module's process is started with.
type PluginOptions struct {
	// Root is the directory modules are found in, and File the module's.
	Root, File string
	// In and Out are the plugin protocol's pipes, and Log where it reports.
	In  io.Reader
	Out io.Writer
	Log io.Writer
	// Host is what the module's calls reach.
	Host PluginHost
}

// stuckLimit is how long the Lua state may be held at a time, as Rex
// 1.1.0-preview.2 has it, which exits between 10 and 12.5 seconds.
const stuckLimit = callbackLimit + 10*time.Second

// heldLock is a lock that knows since when it is held.
type heldLock struct {
	sync.Mutex
	since atomic.Int64 // as elapsed says, 0 when it is free
}

var began = time.Now()

// elapsed is the time since the process began, without the computer's sleep.
func elapsed() int64 { return int64(time.Since(began)) }

func (l *heldLock) Lock() {
	l.Mutex.Lock()
	l.since.Store(elapsed())
}

func (l *heldLock) Unlock() {
	l.since.Store(0)
	l.Mutex.Unlock()
}

// stuck is whether it has been held for longer than limit.
func (l *heldLock) stuck(limit time.Duration) bool {
	since := l.since.Load()
	return since != 0 && elapsed()-since > int64(limit)
}

// luaPlugin is the process.
type luaPlugin struct {
	log  *slog.Logger
	name string // the file, as Lua's places name it
	data string // where a terminal UI's connections go

	// vm is held by what runs in the Lua state, r and L.
	vm heldLock
	r  *run
	L  *lua.LState
	// running is what holds it, as the log names it, where a block does.
	running atomic.Pointer[[]any]
	// members are the functions self has of its own.
	members map[string]*lua.LFunction
	// caller calls its first argument with the others.
	caller *lua.LFunction

	// out is what is yet to be written to the server.
	out struct {
		mu      sync.Mutex
		turn    sync.Cond // on each change
		unsent  []byte
		writing bool
	}

	mu     sync.Mutex
	blocks map[string]*luaBlock
	// calls end the block.calls that have not been answered.
	calls map[uint64]gocontext.CancelFunc

	// told is what the file was told of as it loads.
	told []Diagnostic
	// warned are the places told of a table's unknown fields.
	warned map[string]bool
	// file runs the timers of the file itself.
	file *worker
}

// RunPlugin runs a Lua module as a block plugin until the server ends it.
func RunPlugin(o PluginOptions) error {
	name, err := filepath.Rel(o.Root, o.File)
	if err != nil {
		name = o.File
	}
	noTime := func(_ []string, a slog.Attr) slog.Attr { // the server's log has the time
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	p := &luaPlugin{name: name, warned: map[string]bool{}, blocks: map[string]*luaBlock{}, calls: map[uint64]gocontext.CancelFunc{}, log: slog.New(slog.NewTextHandler(o.Log, &slog.HandlerOptions{ReplaceAttr: noTime}))}
	p.out.turn.L = &p.out.mu
	go p.write(o.Out)
	defer p.sent()
	p.file = newWorker(p, nil)
	in := bufio.NewReader(o.In)
	line, err := in.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("reading Rex's hello: %w", err)
	}
	m, err := blockplugin.Decode(line)
	if err != nil {
		return err
	}
	hello, ok := m.(*blockplugin.Hello)
	if !ok {
		return fmt.Errorf("Rex began with %s, not hello", m.MessageType())
	}
	p.data = hello.DataEndpoint
	p.running.Store(new([]any))
	go p.watch()

	p.r = &run{ctx: pluginLoad, main: name, dir: o.Root, host: o.Host, plugin: p}
	creators, err := p.load(o.File, hello.Settings)
	if err != nil {
		p.send(blockplugin.Bye{Reason: err.Error()})
		return nil
	}
	p.send(blockplugin.Welcome{APIRevision: hello.APIRevision, Version: hello.RexVersion, Creators: creators})
	p.file.start()
	if p.r.nListen > 0 {
		go func() {
			if err := o.Host.Listen(p.heard); err != nil {
				p.log.Warn("luablock: the file's rex.on handlers hear nothing", "error", err)
			}
		}()
	}
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			// The server is gone, and with it whom to tell.
			p.end(time.Second)
			return nil
		}
		m, err := blockplugin.Decode(line)
		if err != nil {
			p.log.Warn("skipping a line from Rex that could not be read", "error", err)
			continue
		}
		if down, ok := m.(*blockplugin.Shutdown); ok {
			grace := time.Duration(down.GraceMS) * time.Millisecond
			if grace <= 0 {
				grace = 10 * time.Second
			}
			p.end(grace * 9 / 10)
			p.send(blockplugin.Bye{Reason: "shutdown"})
			return nil
		}
		p.handle(m)
	}
}

// load runs the file and returns what the plugin offers.
func (p *luaPlugin) load(file string, settings json.RawMessage) ([]blockplugin.Creator, error) {
	src, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("luablock: %w", err)
	}
	r := p.r
	L := r.state()
	p.L = L
	p.members = selfMembers(L, p)
	if err := L.DoString("return function(f, ...) return f(...) end"); err != nil {
		panic(fmt.Sprintf("rexlua: %v", err))
	}
	p.caller = L.CheckFunction(-1)
	L.Pop(1)
	t, ok := fromJSON(L, settings).(*lua.LTable)
	if !ok {
		t = L.NewTable()
	}
	L.SetField(L.GetGlobal("rex"), "settings", t)
	over := time.AfterFunc(loadLimit, func() {
		// The file may be in a Go function that cannot be stopped.
		p.log.Error("luablock: the plugin's file took too long to load. The plugin's process will exit", "file", p.name, "limit", loadLimit)
		os.Exit(1)
	})
	defer over.Stop()
	if bytes.HasPrefix(src, []byte("#")) { // such as #!/usr/bin/env lua
		src = append([]byte("--"), src...)
	}
	fn, err := L.Load(bytes.NewReader(src), p.name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.name, err)
	}
	L.Push(fn)
	if err := L.PCall(0, 0, nil); err != nil {
		var api *lua.ApiError
		if !errors.As(err, &api) {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
		why := fmt.Errorf("%s: %s", p.name, errorText(api.Object))
		p.log.Error("the plugin's file failed to load", "error", why.Error()+"\n"+api.StackTrace)
		return nil, why
	}
	r.endWork(0)
	creators := r.catalog()
	for _, d := range p.told {
		p.log.Warn(d.Message, "source", d.Source, "severity", d.Severity)
	}
	p.told = nil
	if len(creators) == 0 {
		return nil, errors.New("the plugin's block creators are not valid: the plugin offers no block creators")
	}
	r.ctx = pluginLater
	return creators, nil
}

// errorText is a value Lua raised as an error, as text.
func errorText(v lua.LValue) string {
	t, ok := v.(*lua.LTable)
	if !ok {
		if v.Type() == lua.LTFunction {
			return "(error object is a function value)"
		}
		return v.String()
	}
	if msg, ok := t.RawGetString("message").(lua.LString); ok && msg != "" {
		return string(msg)
	}
	return "(error object is a table value)"
}

// watch ends the process when what the module keeps in memory passes maxHeap,
// so that it cannot take the computer's, or when a callback is in a Go
// function that does not end: the server then starts the plugin again, as one
// that failed.
// shortcut: it looks ten times a second, so a module may pass the limit for that long; give Lua an allocator that counts if it does harm.
func (p *luaPlugin) watch() {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	for range time.Tick(100 * time.Millisecond) {
		if p.vm.stuck(stuckLimit) {
			p.log.Error("luablock: a callback is stuck in a call that cannot be stopped. The plugin's process will exit, and Rex will restart it and restore its blocks", *p.running.Load()...)
			os.Exit(1)
		}
		if metrics.Read(sample); sample[0].Value.Uint64() < maxHeap {
			continue
		}
		runtime.GC()
		if metrics.Read(sample); sample[0].Value.Uint64() < maxHeap {
			continue
		}
		p.log.Error("luablock: the plugin's file keeps too much in memory. The plugin's process will exit", "limit", "1 GiB")
		os.Exit(1)
	}
}

// runs notes what is about to run, of a block or, for nil, of the file.
func (p *luaPlugin) runs(b *luaBlock, what string) {
	attrs := []any{"callback", what}
	if b != nil {
		attrs = []any{"callback", b.typ.name + ": " + what, "block_type", b.typ.name, "block", b.id}
	}
	p.running.Store(&attrs)
}

// report logs what the file is told of; what it is told while it loads
// comes once it has, with how bad each is.
func (p *luaPlugin) report(d Diagnostic) {
	if p.r.ctx == pluginLoad {
		p.told = append(p.told, d)
		return
	}
	p.log.Warn(d.Message, "source", d.Source)
}

// maxUnsent is how much of what the plugin says may wait for the server to
// read it; the callback that says more waits.
const maxUnsent = 16 << 20

// send queues a message for the server.
func (p *luaPlugin) send(m blockplugin.Message) {
	line, err := blockplugin.Encode(m)
	if err != nil {
		panic(fmt.Sprintf("rexlua: %s does not encode: %v", m.MessageType(), err))
	}
	o := &p.out
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.unsent) > maxUnsent {
		o.turn.Wait()
	}
	o.unsent = append(o.unsent, line...)
	o.turn.Broadcast()
}

// write writes what is queued. A write that fails means the server is gone,
// which the reading side finds too.
func (p *luaPlugin) write(w io.Writer) {
	o := &p.out
	o.mu.Lock()
	for {
		for o.writing = false; len(o.unsent) == 0; {
			o.turn.Broadcast()
			o.turn.Wait()
		}
		b := o.unsent
		o.unsent, o.writing = nil, true
		o.turn.Broadcast()
		o.mu.Unlock()
		w.Write(b)
		o.mu.Lock()
	}
}

// sent waits until the server has all that was said.
func (p *luaPlugin) sent() {
	o := &p.out
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.unsent) > 0 || o.writing {
		o.turn.Wait()
	}
}

func (p *luaPlugin) reply(id uint64, result json.RawMessage) {
	if len(result) > blockplugin.MaxLine-1024 {
		p.tooLarge(id)
		return
	}
	p.send(blockplugin.Reply{ID: id, Result: result})
}

func (p *luaPlugin) refuse(id uint64, code, format string, args ...any) {
	why := &blockplugin.Error{Code: code, Message: fmt.Sprintf(format, args...)}
	if len(why.Message) > blockplugin.MaxLine/6-1024 { // a character may take six in JSON
		if raw, err := json.Marshal(why); err != nil || len(raw) > blockplugin.MaxLine-1024 {
			p.tooLarge(id)
			return
		}
	}
	p.send(blockplugin.Reply{ID: id, Error: why})
}

// tooLarge answers in place of what does not fit in a message.
func (p *luaPlugin) tooLarge(id uint64) {
	p.refuse(id, "too_large", "too large: the result is larger than one message can carry")
}

// block is a block the plugin has; a request for another is refused.
func (p *luaPlugin) block(request uint64, id string) *luaBlock {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.blocks[id]
	if b == nil && request != 0 {
		p.refuse(request, "not_found", "not found: the plugin has no block %s", id)
	}
	return b
}

func (p *luaPlugin) handle(m blockplugin.Message) {
	switch m := m.(type) {
	case *blockplugin.Ping:
		p.reply(m.ID, nil)
	case *blockplugin.BlockCreate:
		p.create(m.ID, m.SessionID, m.BlockID, m.Creator, m.Flavor, m.Options, false, nil)
	case *blockplugin.BlockRestore:
		state := p.savedState(m.Dir, m.Flavor)
		p.create(m.ID, m.SessionID, m.BlockID, m.Creator, m.Flavor, m.Options, true, state)
	case *blockplugin.BlockCall:
		if b := p.block(m.ID, m.BlockID); b != nil {
			b.call(m)
		}
	case *blockplugin.BlockSnapshot:
		if b := p.block(m.ID, m.BlockID); b != nil {
			go b.snapshot(m)
		}
	case *blockplugin.BlockClose:
		if b := p.block(m.ID, m.BlockID); b != nil {
			go b.close(m)
		}
	case *blockplugin.BlockEvent:
		p.send(blockplugin.Ack{BlockID: m.BlockID, Seq: m.Seq})
		if b := p.block(0, m.BlockID); b != nil {
			b.event(m.Event)
		}
	case *blockplugin.TerminalOpen:
		if b := p.block(m.ID, m.BlockID); b != nil {
			go b.openUI(m)
		}
	case *blockplugin.DataCancel:
		if b := p.block(0, m.BlockID); b != nil {
			b.cancelUI(m.StreamID)
		}
	case *blockplugin.Cancel:
		p.mu.Lock()
		if stop := p.calls[m.ID]; stop != nil {
			stop()
		}
		p.mu.Unlock()
	case *blockplugin.Unknown:
		// A request of a newer server, which waits for an answer.
		var h blockplugin.RequestHeader
		if json.Unmarshal(m.Raw, &h) == nil && h.ID != 0 {
			p.refuse(h.ID, "unsupported", "unsupported: this plugin does not know %q", m.Type)
		}
	}
}

// savedState is the state a block left in dir, nil for none. One that is no
// table is told of, and left out.
func (p *luaPlugin) savedState(dir, flavor string) json.RawMessage {
	if dir == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		p.log.Warn("luablock: the saved state cannot be read, so the block starts empty", "flavor", flavor, "error", err)
		return nil
	}
	v, _ := decodeJSON(b)
	switch v.(type) {
	case map[string]any, []any:
		// Rex 1.1.0-preview.2 writes a list and does not take it back, which
		// loses it.
		return b
	}
	p.log.Warn("luablock: the saved state is not a JSON object, so the block starts empty", "flavor", flavor)
	return nil
}

// create makes a block for a block.create, or for a block.restore from its
// state.
func (p *luaPlugin) create(id uint64, session, block, creator, flavor string, options json.RawMessage, restore bool, state json.RawMessage) {
	i := slices.IndexFunc(p.r.types, func(t *blockType) bool { return t.creator == creator && t.flavor == flavor })
	switch {
	case i < 0 && !restore:
		p.refuse(id, "not_found", "not found: block creator %q has no flavor %q", creator, flavor)
		return
	case i < 0:
		p.refuse(id, "invalid_input", "unknown flavor %q", flavor)
		return
	}
	t := p.r.types[i]
	if len(options) == 0 || string(options) == "null" {
		options = json.RawMessage("{}")
	}
	if options[0] != '{' {
		p.refuse(id, "invalid_input", "options must be an object")
		return
	}
	if t.options != nil {
		if err := t.options.check(options); err != nil {
			p.refuse(id, "invalid_input", "options: %v", err)
			return
		}
	}
	b := &luaBlock{p: p, id: block, session: session, typ: t, timeouts: map[string]int{}, redraw: make(chan struct{}, 1)}
	b.worker = newWorker(p, b)
	p.vm.Lock()
	b.makeSelf(options, state)
	b.saved, _ = b.state()
	p.vm.Unlock()
	p.mu.Lock()
	if p.blocks[block] != nil {
		p.mu.Unlock()
		p.refuse(id, "conflict", "conflict: the plugin already has %s", block)
		return
	}
	p.blocks[block] = b
	p.mu.Unlock()
	p.reply(id, nil)
	b.push(&job{what: "create", fn: t.create})
	b.start()
}

// end closes every block, as the server does, and waits for that, for
// within at most.
func (p *luaPlugin) end(within time.Duration) {
	p.mu.Lock()
	var all []*luaBlock
	for _, b := range p.blocks {
		all = append(all, b)
	}
	clear(p.blocks)
	p.mu.Unlock()
	p.file.stop()
	over := time.After(within)
	for _, b := range all {
		go b.finish()
	}
	for _, b := range all {
		select {
		case <-b.closed:
		case <-over:
			return
		}
	}
}

// heard queues the file's own handlers of an event of the server's.
func (p *luaPlugin) heard(e Event) {
	var named struct {
		ClientID string `json:"client_id"`
	}
	json.Unmarshal(e.Fields, &named) // without one it stays empty
	for _, l := range p.r.listening(e.Names) {
		p.file.push(&job{what: "rex.on handler at " + l.at, fn: l.fn, event: true, session: e.SessionID, args: func(L *lua.LState) []lua.LValue {
			ctx, ev := p.r.actArgs(L, e.Fields, Scope{SessionID: e.SessionID, BlockID: e.BlockID, ClientID: named.ClientID}, "event")
			return []lua.LValue{ctx, ev}
		}})
	}
}

// job is a callback that waits to run.
type job struct {
	// what names it where it fails, as methods.m, and fn is it, nil for a
	// job that only does the rest.
	what string
	fn   *lua.LFunction
	args func(L *lua.LState) []lua.LValue
	// session is what the calls of the file's callback are for, if any; a
	// block's are for its own.
	session string
	// ctx ends the callback; without one the worker's does.
	ctx gocontext.Context
	// before is run first, with the worker's lock held, and reports whether
	// the callback is to run still; after last.
	before func() bool
	after  func()
	// done takes what a method returned, or how it failed, with the Lua
	// state held; without one a failure shows on the block's screen.
	done func(out []lua.LValue, f *failure)
	// key is whether a key called it, which clears the failure shown, and
	// event whether one of the session's events did, of which only so many
	// wait.
	key, event bool
}

// failure is how a callback failed: what, as methods.m, why and where.
type failure struct {
	what, msg, trace string
	// timeout is whether it ran out of time, and canceled whether it was
	// ended from outside.
	timeout, canceled bool
}

// worker runs the callbacks of a block, or of the file, in order.
type worker struct {
	p *luaPlugin
	b *luaBlock // nil for the file's

	ctx  gocontext.Context
	stop gocontext.CancelFunc
	// closed is closed as the worker has run its last job.
	closed chan struct{}

	mu     sync.Mutex
	jobs   []*job
	events int // of the session's, among jobs
	warned bool
	more   chan struct{}
	timers map[*luaTimer]bool
	// last is set once no other job is taken.
	last bool
}

func newWorker(p *luaPlugin, b *luaBlock) *worker {
	ctx, stop := gocontext.WithCancel(gocontext.Background())
	return &worker{p: p, b: b, ctx: ctx, stop: stop, closed: make(chan struct{}), more: make(chan struct{}, 1), timers: map[*luaTimer]bool{}}
}

func (w *worker) start() { go w.loop() }

// push adds a job, unless the worker ends.
func (w *worker) push(j *job) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last {
		return false
	}
	if j.event {
		if w.events == maxEvents {
			i := slices.IndexFunc(w.jobs, func(j *job) bool { return j.event })
			w.jobs = slices.Delete(w.jobs, i, i+1)
			w.events--
			if !w.warned {
				w.warned = true
				if w.b == nil {
					w.p.log.Warn("luablock: events arrive faster than the file's rex.on handlers run, so the oldest ones are dropped")
				} else {
					w.p.log.Warn("luablock: session events arrive faster than the block handles them, so the oldest ones are dropped", "block_type", w.b.typ.name, "block", w.b.id)
				}
			}
		}
		w.events++
	}
	w.jobs = append(w.jobs, j)
	w.wake()
	return true
}

func (w *worker) wake() {
	select {
	case w.more <- struct{}{}:
	default:
	}
}

// finishWith makes j the last job, in place of those that wait, which it
// returns.
func (w *worker) finishWith(j *job) (dropped []*job) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last {
		return nil
	}
	w.last = true
	dropped, w.jobs = w.jobs, []*job{j}
	w.wake()
	return dropped
}

func (w *worker) loop() {
	defer close(w.closed)
	for {
		w.mu.Lock()
		var j *job
		if len(w.jobs) > 0 {
			j = w.jobs[0]
			w.jobs = w.jobs[1:]
			if j.event {
				w.events--
			}
		}
		last := w.last && len(w.jobs) == 0
		run := j != nil && (j.before == nil || j.before())
		w.mu.Unlock()
		if run {
			w.run(j)
		}
		switch {
		case last && j != nil:
			w.stopTimers()
			return
		case j == nil:
			select {
			case <-w.more:
			case <-w.ctx.Done():
				if w.b == nil {
					w.stopTimers()
					return
				}
				// A block's last job is to come.
				<-w.more
			}
		}
	}
}

// run runs a job's callback and deals with how it went.
func (w *worker) run(j *job) {
	b := w.b
	if j.key {
		b.setFailed(nil)
	}
	if j.fn != nil {
		w.p.vm.Lock()
		out, f := w.callback(j)
		if j.done != nil {
			j.done(out, f)
		}
		w.p.vm.Unlock()
		if f != nil {
			w.failed(j, f)
		} else if b != nil {
			b.timeouts[j.what] = 0
		}
		if b != nil {
			b.ran()
		}
	}
	if j.after != nil {
		j.after()
	}
}

// failed reports a callback that failed.
func (w *worker) failed(j *job, f *failure) {
	b, log := w.b, w.p.log
	switch {
	case f.canceled:
		return
	case b == nil && f.timeout:
		log.Warn("luablock: "+j.what+" was stopped", "error", fmt.Sprintf("it ran for more than %v", callbackLimit), "traceback", f.trace)
		return
	case b == nil:
		log.Warn("luablock: "+j.what+" failed", "error", f.msg, "traceback", f.trace)
		return
	}
	attrs := []any{"block_type", b.typ.name, "block", b.id}
	msg := f.msg
	if f.timeout {
		msg = fmt.Sprintf("%s: %s: %v", b.typ.name, j.what, gocontext.DeadlineExceeded)
		f.msg = fmt.Sprintf("it ran for more than %v", callbackLimit)
	}
	log.Warn("luablock: callback failed", append(attrs, "error", msg, "traceback", f.trace)...)
	if j.done == nil {
		b.setFailed(f)
	}
	if !f.timeout {
		return
	}
	if b.timeouts[j.what]++; b.timeouts[j.what] < maxTimeouts {
		return
	}
	why := fmt.Sprintf("the block was stopped because it ran out of time %d times in a row. The last time, in %s, it ran for more than %v", maxTimeouts, j.what, callbackLimit)
	log.Error("luablock: block stopped after repeated timeouts", append(attrs, "error", why)...)
	w.p.send(blockplugin.BlockFault{BlockID: b.id, Message: why, Stack: f.trace})
	go b.drop()
}

// callback runs a job's function in a coroutine, which pauses to wait, the
// Lua state then free for others. The state is held as it is called and as
// it returns.
func (w *worker) callback(j *job) ([]lua.LValue, *failure) {
	p, r, L := w.p, w.p.r, w.p.L
	ctx := j.ctx
	if ctx == nil {
		ctx = w.ctx
	}
	if ctx.Err() != nil {
		return nil, &failure{canceled: true}
	}
	co, _ := L.NewThread()
	scope := Scope{SessionID: j.session}
	var in []lua.LValue
	if w.b != nil {
		scope = Scope{SessionID: w.b.session, BlockID: w.b.id}
		in = append(in, w.b.self)
	}
	if j.args != nil {
		in = append(in, j.args(L)...)
	}
	p.runs(w.b, j.what)
	work{host: r.host, scope: scope, thread: co}.restore(r)
	idle := work{host: r.host}
	defer idle.restore(r)
	defer r.endWork(0)
	fn, left := j.fn, callbackLimit
	if fn.IsG { // a coroutine starts with a function of Lua's
		fn, in = p.caller, append([]lua.LValue{fn}, in...)
	}
	for {
		seg, cancel := gocontext.WithTimeout(ctx, left)
		co.SetContext(seg)
		began := time.Now()
		st, err, out := L.Resume(co, fn, in...)
		left -= time.Since(began)
		late := seg.Err() != nil && ctx.Err() == nil
		cancel()
		switch {
		case st == lua.ResumeError:
			f := &failure{what: j.what, timeout: late, canceled: ctx.Err() != nil}
			f.msg, f.trace = callbackError(err, false)
			return nil, f
		case st == lua.ResumeOK:
			return out, nil
		}
		wait := r.paused
		r.paused = nil
		if wait == nil {
			panic("rexlua: a callback paused with nothing to wait for")
		}
		held := r.save()
		idle.restore(r)
		if w.b != nil {
			w.b.changed()
			w.b.saveSoon()
		}
		p.vm.Unlock()
		pauseUntil(ctx, wait)
		p.vm.Lock()
		p.runs(w.b, j.what)
		held.restore(r)
		if ctx.Err() != nil {
			return nil, &failure{canceled: true}
		}
		if fn, in = nil, nil; wait.values != nil {
			in = wait.values(co)
		}
	}
}

// pauseUntil waits out a callback's pause, until ctx ends.
func pauseUntil(ctx gocontext.Context, p *pause) {
	done := p.done
	if done == nil {
		slept := make(chan struct{})
		t := time.AfterFunc(p.sleep, func() { close(slept) })
		defer t.Stop()
		done = slept
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// callbackError is an error of the Lua state as Rex reports one: its text,
// draw's as it is and a callback's tidied, and where it happened, a place to
// a line.
func callbackError(err error, draw bool) (msg, trace string) {
	var api *lua.ApiError
	if !errors.As(err, &api) {
		return err.Error(), ""
	}
	outer := "function 'callback'"
	msg = errorText(api.Object)
	if draw {
		outer = "main chunk"
	} else if _, ok := api.Object.(*lua.LTable); ok {
		msg = strings.TrimSpace(msg)
	} else {
		msg = strings.Join(strings.Fields(msg), " ")
	}
	var lines []string
	for _, line := range strings.Split(api.StackTrace, "\n") {
		switch line = strings.TrimSpace(line); line {
		case "", "stack traceback:", "[G]: ?":
		default:
			for _, chunk := range []string{"in main chunk", "in corountine"} {
				if place, ok := strings.CutSuffix(line, chunk); ok {
					line = place + "in " + outer
				}
			}
			lines = append(lines, line)
		}
	}
	// Of a deep stack the innermost and outermost few are given.
	if i := slices.Index(lines, "..."); i >= 0 && len(lines)-i > 5 {
		lines = slices.Delete(lines, i+1, len(lines)-4)
	}
	return msg, strings.Join(lines, "\n")
}

// luaTimer is a timer of a block's, or of the file's.
type luaTimer struct {
	w     *worker
	what  string
	fn    *lua.LFunction
	every time.Duration
	next  time.Time
	due   *time.Timer
}

// startTimer is self:after(seconds, fn) and self:every(seconds, fn), and
// the same of rex, whose arguments are at from.
func (w *worker) startTimer(L *lua.LState, name string, from int, every bool) int {
	d := seconds(L, name, "seconds", from)
	if every && d == 0 {
		L.RaiseError("%s: seconds must be greater than zero, got 0", name)
	}
	fn, ok := L.Get(from + 1).(*lua.LFunction)
	if !ok {
		L.RaiseError("%s: fn must be a function, got %s", name, L.Get(from+1).Type())
	}
	t := &luaTimer{w: w, what: "timer made at " + w.p.r.where(L), fn: fn}
	if every {
		t.every = max(d, time.Millisecond) // a quicker one would only keep the process busy
	}
	w.mu.Lock()
	full := len(w.timers) >= maxTimers
	if !full {
		w.timers[t] = true
		t.next = time.Now().Add(d)
		t.due = time.AfterFunc(d, t.fire)
	}
	w.mu.Unlock()
	if full {
		of := "block"
		if w.b == nil {
			of = "script"
		}
		L.RaiseError("%s: too many timers: a %s may have at most %d at once", name, of, maxTimers)
	}
	ud := L.NewUserData()
	ud.Value = t
	meta := L.NewTypeMetatable("rex.timer")
	if meta.RawGetString("__index") == lua.LNil {
		methods := L.NewTable()
		methods.RawSetString("stop", L.NewFunction(func(L *lua.LState) int {
			ud, _ := L.Get(1).(*lua.LUserData)
			var t *luaTimer
			if ud != nil {
				t, _ = ud.Value.(*luaTimer)
			}
			if t == nil {
				L.RaiseError("stop must be called on a timer, as t:stop()")
			}
			t.w.mu.Lock()
			defer t.w.mu.Unlock()
			delete(t.w.timers, t)
			t.due.Stop()
			return 0
		}))
		meta.RawSetString("__index", methods)
	}
	L.SetMetatable(ud, meta)
	L.Push(ud)
	return 1
}

// fire queues the timer's callback. One that repeats is due again at the
// first multiple of its time after the callback has ended.
func (t *luaTimer) fire() {
	w := t.w
	w.push(&job{what: t.what, fn: t.fn, before: func() bool {
		active := w.timers[t]
		if t.every == 0 {
			delete(w.timers, t)
		}
		return active
	}, after: func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.timers[t] {
			t.next = t.next.Add((time.Since(t.next)/t.every + 1) * t.every)
			t.due.Reset(time.Until(t.next))
		}
	}})
}

func (w *worker) stopTimers() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for t := range w.timers {
		t.due.Stop()
	}
	clear(w.timers)
}

// pluginLibs makes the standard library's functions that would end the
// process, or read a stdin it has not, say so.
func (r *run) pluginLibs(L *lua.LState) {
	L.SetField(L.GetGlobal("os"), "exit", L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("os.exit: this script cannot end the program that runs it, so return or call error() instead")
		return 0
	}))
	noStdin(L, "")
	co := L.GetGlobal("coroutine").(*lua.LTable)
	yield := co.RawGetString("yield").(*lua.LFunction).GFunction
	co.RawSetString("yield", L.NewFunction(func(L *lua.LState) int {
		if L == r.thread {
			L.RaiseError("coroutine.yield: a callback cannot yield, only a coroutine that the callback creates can")
		}
		return yield(L)
	}))
}
