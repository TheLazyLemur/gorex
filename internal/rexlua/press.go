package rexlua

import (
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// layer returns the keymap's layer of what the file bound, removed and
// declared, and how many modes it names.
func (l *layer) layer() (bindings []Binding, removals []Removal, modes []Mode, modeCount int) {
	// A key bound to functions is bound once, where its latest is.
	latest := map[string]*Binding{}
	for _, b := range l.bindings {
		if b.fn != nil {
			latest[strings.Join(b.Keys, " ")] = b
		}
	}
	for _, b := range l.bindings {
		if b.fn == nil {
			bindings = append(bindings, *b)
		} else if latest[strings.Join(b.Keys, " ")] == b {
			fwd := *b
			fwd.Action, fwd.fn = Forward, nil
			bindings = append(bindings, fwd)
		}
	}
	removals = slices.Clone(l.removals)
	names := map[string]bool{}
	for _, m := range l.modes {
		modes = append(modes, *m)
		names[m.Name] = true
	}
	for _, b := range l.bindings {
		if b.Mode != "" {
			names[b.Mode] = true
		}
	}
	for _, r := range l.removals {
		if r.Mode != "" && len(r.Keys) > 0 {
			names[r.Mode] = true
		}
	}
	return bindings, removals, modes, len(names)
}

// Runtime runs the Lua functions a file bound to keys and the actions
// it defines, one at a time, in the state the file loaded in.
type Runtime struct {
	mu sync.Mutex
	L  *lua.LState
	r  *run
	// loaded are the keys bound to a function as the file loaded, which
	// alone reach a function bound later.
	loaded map[string]bool
	// closed is closed as the state starts to close, which ends the
	// action that runs in it.
	closed chan struct{}
	// timing is whether the timers' loop runs.
	timing bool
}

// newRuntime keeps the state of a file that loaded in r, its rex table
// made the one of later, in context later.
func newRuntime(L *lua.LState, r *run, later context) *Runtime {
	r.ctx = later
	r.releaseHeld()
	r.wake = make(chan struct{}, 1)
	L.SetGlobal("rex", r.rexTable(L))
	rt := &Runtime{L: L, r: r, loaded: map[string]bool{}, closed: make(chan struct{})}
	for _, b := range r.keys.bindings {
		if b.fn != nil && b.Mode == "" {
			rt.loaded[strings.Join(b.Keys, " ")] = true
		}
	}
	return rt
}

// close ends the action that runs in the state and lets the state go,
// once nothing else runs in it.
func (k *Runtime) close() {
	if k == nil {
		return
	}
	close(k.closed)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.r.endWork(0)
	k.L.Close()
	k.L = nil
}

// Press runs the functions bound to keys, each a sequence that may end
// with the key pressed, as the keyboard's layout spells it, by its place
// or by its name, the latest bound first, until one returns true, and reports
// whether one did. Each is called as fn(ctx, ev), the tables of the JSON
// objects ctx and ev, its calls reaching host for scope. It fails with
// the first function that raises an error, or that ctx ends while it
// runs.
func (k *Runtime) Press(ctx gocontext.Context, keys [][]string, ctxJSON, evJSON json.RawMessage, host Host, scope Scope) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var fns []*lua.LFunction
	for _, b := range slices.Backward(k.r.keys.bindings) {
		if b.fn != nil && b.Mode == "" && k.loaded[strings.Join(b.Keys, " ")] && slices.ContainsFunc(keys, func(ks []string) bool { return slices.Equal(ks, b.Keys) }) {
			fns = append(fns, b.fn)
		}
	}
	if len(fns) == 0 || k.L == nil {
		return false, nil
	}
	L, r := k.L, k.r
	limit := time.Duration(math.MaxInt64)
	if d, ok := ctx.Deadline(); ok {
		limit = time.Until(d)
	}
	work{host: host, scope: scope}.restore(r)
	defer work{}.restore(r)
	defer r.endWork(0)
	for _, fn := range fns {
		co, _ := L.NewThread()
		r.thread = co
		out, err := k.resume(ctx, co, fn, []lua.LValue{fromJSON(L, ctxJSON), fromJSON(L, evJSON)}, limit, "")
		if err != nil {
			return false, err
		}
		if len(out) > 0 && out[0] == lua.LTrue {
			return true, nil
		}
	}
	return false, nil
}

// ErrClosed is Act's error when the file's Lua closes, as a reload
// closes it, while the action runs.
var ErrClosed = errors.New("the configuration file was reloaded while the action ran")

// pause is what an action or key function yields to wait for, apart
// from a question: sleep, as rex.sleep waits, or until done is closed,
// then the values values gives. It counts against its time limit.
type pause struct {
	sleep  time.Duration
	done   <-chan struct{}
	values func(L *lua.LState) []lua.LValue
}

// Act runs the action name for scope, as origin asks, its calls reaching
// host, and returns its result as JSON, nil for none, and the client
// actions it queued. The action runs in a coroutine, for limit at most
// apart from the time a question rex.ui asks waits for its answer. While
// it waits, for an answer, rex.sleep or rex.exec, the file's Lua is free
// for other work. It fails with a *LuaError when the action raises one,
// gocontext.DeadlineExceeded past limit, ctx's error when ctx ends, and
// ErrClosed when the file's Lua closes while it runs.
func (k *Runtime) Act(ctx gocontext.Context, limit time.Duration, name string, args json.RawMessage, scope Scope, origin string, host Host) (json.RawMessage, []Queued, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	a := k.r.actions.find(name)
	if a == nil || k.L == nil {
		return nil, nil, fmt.Errorf("unknown action %q", name)
	}
	L, r := k.L, k.r
	co, _ := L.NewThread()
	ctxT, argsT := r.actArgs(L, args, scope, origin)
	queued := []Queued{}
	work{host: host, scope: scope, origin: origin, queued: &queued, depth: 1, base: 1, thread: co}.restore(r)
	defer work{}.restore(r)
	defer r.endWork(0)
	out, err := k.resume(ctx, co, a.run, []lua.LValue{ctxT, argsT}, limit, name)
	if err != nil {
		return nil, nil, err
	}
	return actResult(out[0], queued)
}

// resume runs fn(in...) in co, the coroutine of the running work, for
// limit at most apart from the time a question waits for its answer, and
// returns what fn returned. While it waits, for an answer to the question
// action asks, rex.sleep or rex.exec, the file's Lua is free for other
// work, what the work holds set aside meanwhile. k.mu is held as it is
// called and as it returns. It fails as Act does.
func (k *Runtime) resume(ctx gocontext.Context, co *lua.LState, fn *lua.LFunction, in []lua.LValue, limit time.Duration, action string) ([]lua.LValue, error) {
	ctx, stop := gocontext.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-k.closed:
			stop()
		case <-ctx.Done():
		}
	}()
	L, r := k.L, k.r
	left := limit
	for {
		seg, cancel := gocontext.WithTimeout(ctx, left)
		co.SetContext(seg)
		began := time.Now()
		st, err, out := L.Resume(co, fn, in...)
		left -= time.Since(began)
		segErr := seg.Err()
		cancel()
		switch {
		case st == lua.ResumeError && k.isClosed():
			return nil, ErrClosed
		case st == lua.ResumeError && ctx.Err() != nil:
			return nil, ctx.Err()
		case st == lua.ResumeError && segErr != nil:
			return nil, gocontext.DeadlineExceeded
		case st == lua.ResumeError:
			return nil, r.luaError(err)
		case st == lua.ResumeOK:
			return out, nil
		}
		q, p := r.asked, r.paused
		r.asked, r.paused = nil, nil
		if q == nil && p == nil {
			return nil, &LuaError{Message: "attempt to yield from outside a coroutine"}
		}
		w := r.save()
		// What it holds, its locks and programs among them, stays with it,
		// past the work that runs meanwhile.
		work{}.restore(r)
		k.mu.Unlock()
		var ans Answer
		expired := false
		if q != nil {
			ans = k.ask(ctx, w.host, action, q)
		} else {
			began := time.Now()
			expired = wait(ctx, p, left)
			left -= time.Since(began)
		}
		k.mu.Lock()
		w.restore(r)
		switch {
		case k.L == nil || k.isClosed():
			return nil, ErrClosed
		case expired:
			return nil, gocontext.DeadlineExceeded
		case p != nil && ctx.Err() != nil:
			return nil, ctx.Err()
		case q != nil:
			fn, in = nil, answerValues(co, q, ans)
		case p.values != nil:
			fn, in = nil, p.values(co)
		default:
			fn, in = nil, nil
		}
	}
}

// wait waits out an action's pause p, until ctx ends, and reports
// whether the action's time, left, ran out first.
func wait(ctx gocontext.Context, p *pause, left time.Duration) (expired bool) {
	limit := time.NewTimer(left)
	defer limit.Stop()
	var slept <-chan time.Time
	if p.done == nil {
		t := time.NewTimer(p.sleep)
		defer t.Stop()
		slept = t.C
	}
	select {
	case <-p.done:
	case <-slept:
	case <-ctx.Done():
	case <-limit.C:
		return true
	}
	return false
}

// isClosed reports whether the state has started to close.
func (k *Runtime) isClosed() bool {
	select {
	case <-k.closed:
		return true
	default:
		return false
	}
}

// ask puts an action's question to host, until ctx ends or the file's
// Lua closes.
func (k *Runtime) ask(ctx gocontext.Context, host Host, action string, q *asked) Answer {
	ctx, cancel := gocontext.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-k.closed:
			cancel()
		case <-ctx.Done():
		}
	}()
	return host.Prompt(ctx, action, q.prompt, q.timeout)
}

// work is what the run keeps for the work that runs in it, which an
// action that waits for an answer sets aside for the work that runs
// meanwhile.
type work struct {
	host    Host
	scope   Scope
	origin  string
	queued  *[]Queued
	depth   int
	base    int
	started []*command
	held    []*lockHandle
	thread  *lua.LState
}

func (r *run) save() work {
	return work{r.host, r.scope, r.origin, r.queued, r.depth, r.base, r.started, r.held, r.thread}
}

func (w work) restore(r *run) {
	r.host, r.scope, r.origin, r.queued, r.depth, r.base, r.started, r.held, r.thread = w.host, w.scope, w.origin, w.queued, w.depth, w.base, w.started, w.held, w.thread
}

// actResult is an action's result as JSON, nil for nothing or true.
func actResult(res lua.LValue, queued []Queued) (json.RawMessage, []Queued, error) {
	if res == lua.LNil || res == lua.LTrue {
		return nil, queued, nil
	}
	b, err := encodeJSON(res, false)
	if err != nil {
		return nil, nil, &LuaError{Message: "the action's result: " + err.Error()}
	}
	return b, queued, nil
}

// Handle runs the handlers rex.on set for the event, for its session,
// their calls reaching host, each for 5 seconds at most, and returns the
// errors they raised.
func (k *Runtime) Handle(e Event, host Host) []error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.L == nil {
		return nil
	}
	L := k.L
	k.r.host, k.r.scope = host, Scope{SessionID: e.SessionID, BlockID: e.BlockID}
	var errs []error
	for _, l := range k.r.listening(e.Names) {
		ctx, cancel := gocontext.WithTimeout(gocontext.Background(), 5*time.Second)
		L.SetContext(ctx)
		c := L.NewTable()
		c.RawSetString("session_id", lua.LString(e.SessionID))
		if e.BlockID != "" {
			c.RawSetString("block_id", lua.LString(e.BlockID))
		}
		if err := L.CallByParam(lua.P{Fn: l.fn, Protect: true}, c, fromJSON(L, e.Fields)); err != nil {
			errs = append(errs, k.r.luaError(err))
		}
		L.RemoveContext()
		cancel()
		k.r.endWork(0)
	}
	return errs
}

// Listens reports whether the file set handlers with rex.on.
func (k *Runtime) Listens() bool { return k != nil && k.r.nListen > 0 }

// ListensTo reports whether the file set a handler for an event known by
// names.
func (k *Runtime) ListensTo(names []string) bool {
	for _, name := range names {
		if len(k.r.listeners[name]) > 0 {
			return true
		}
	}
	return false
}

// timerLimit is how long a timer's callback may run, as in Rex.
const timerLimit = 5 * time.Second

// StartTimers starts to run the timers the file set with rex.after, and
// those its actions and timers set later, as they come due, one at a
// time, until the Runtime closes. Their calls reach host, for no scope; a
// callback that raises an error is told failed, and the rest still run.
// It does nothing when the timers run already, as a Runtime that is not
// the server's current one is never started.
func (k *Runtime) StartTimers(host Host, failed func(error)) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.timing || k.L == nil {
		return
	}
	k.timing = true
	go k.runTimers(host, failed)
}

// runTimers waits for the timer due first and runs it, until k closes.
func (k *Runtime) runTimers(host Host, failed func(error)) {
	for {
		k.mu.Lock()
		if k.L == nil {
			k.mu.Unlock()
			return
		}
		k.r.timers = slices.DeleteFunc(k.r.timers, func(t *timer) bool { return !t.active })
		var next *timer
		for _, t := range k.r.timers {
			if next == nil || t.due.Before(next.due) {
				next = t
			}
		}
		k.mu.Unlock()
		tm := time.NewTimer(time.Hour)
		if next != nil {
			tm.Reset(time.Until(next.due))
		}
		due := tm.C
		select {
		case <-k.closed:
			return
		case <-k.r.wake:
		case <-due:
			// Nothing waits an hour: with no timer due, it only comes round again.
			if next != nil {
				k.fire(next, host, failed)
			}
		}
		tm.Stop()
	}
}

// fire runs t's function, as the timer's callback, if t is still due.
func (k *Runtime) fire(t *timer, host Host, failed func(error)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.L == nil || !t.active || t.due.After(time.Now()) {
		return
	}
	t.active = false
	ctx, stop := gocontext.WithTimeout(gocontext.Background(), timerLimit)
	defer stop()
	go func() {
		select {
		case <-k.closed:
			stop()
		case <-ctx.Done():
		}
	}()
	L := k.L
	L.SetContext(ctx)
	defer L.RemoveContext()
	k.r.host, k.r.scope, k.r.inTimer = host, Scope{}, true
	// An action that waits for an answer leaves its own to the run meanwhile.
	k.r.queued, k.r.thread = nil, nil
	defer func() { k.r.inTimer = false }()
	defer k.r.endWork(0)
	ctxT := L.NewTable()
	ctxT.RawSetString("origin", lua.LString("timer"))
	if err := L.CallByParam(lua.P{Fn: t.fn, Protect: true}, ctxT); err != nil && !k.isClosed() {
		le := k.r.luaError(err).(*LuaError)
		if ctx.Err() == gocontext.DeadlineExceeded {
			// Rex keeps the position, then says why.
			if pos, ok := strings.CutSuffix(le.Message, ctx.Err().Error()); ok {
				le.Message = fmt.Sprintf("%sthe callback ran for longer than its limit of %s: %s", pos, timerLimit, ctx.Err())
			}
		}
		failed(le)
	}
}
