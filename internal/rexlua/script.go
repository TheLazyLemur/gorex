package rexlua

import (
	"bytes"
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// A script rex do runs is Lua in the CLI, calling the server through
// its host: its top level runs once, then its handlers as events come and
// its timers as they come due, one at a time, until nothing is left to
// wait for, it stops, or it is told to end.

// maxTimers is how many timers a script may have at once.
const maxTimers = 1024

// ScriptOptions are what a script runs with.
type ScriptOptions struct {
	// Source is the script, and Name what its places are named by: -e,
	// or its file as given. Dir is where it finds modules.
	Source []byte
	Name   string
	// Typed is the file as typed, which a warning or the last error names
	// it by; empty for -e and stdin.
	Typed string
	Dir   string
	// Args are rex.args, a JSON object, or nil for none.
	Args json.RawMessage
	// SessionID and BlockID are where it runs, empty when nowhere.
	SessionID, BlockID string
	// ClientID is rex.client_id, the client -C or REX_CLIENT names, empty
	// for none; the script's rex.client calls default to it.
	ClientID string
	Host     Host
	// Err is where diagnostics, logs and the errors of handlers and
	// timers go.
	Err io.Writer
	// FailFast ends the script at the first handler or timer that fails.
	FailFast bool
}

// Event is an event for a script's handlers.
type Event struct {
	// Names are those rex.on and rex.wait know it by.
	Names []string
	// SessionID and BlockID are where it happened, the block's for a
	// block's event alone.
	SessionID, BlockID string
	// Fields are ev, a JSON object.
	Fields json.RawMessage
	// Last ends the script once its handlers have run, as the session it
	// hears ends.
	Last bool
}

// Script is a script rex do runs.
type Script struct {
	r    *run
	L    *lua.LState
	opts ScriptOptions
	ctx  gocontext.Context
	end  gocontext.CancelFunc
	// stopped and code are what rex.stop asked for, and fatal an error
	// that ends the script wherever it is caught.
	stopped bool
	code    int
	fatal   error
	timers  []*timer
	// events are those that came but are not yet handled.
	mu     sync.Mutex
	events []Event
	more   chan struct{}
}

// timer is one of rex.after's or rex.every's.
type timer struct {
	due    time.Time
	every  time.Duration
	fn     *lua.LFunction
	active bool
}

// Stopped is a script that ended with rex.stop, or a fatal error, and
// the status rex do exits with.
type Stopped struct {
	Code int
	Err  error
}

func (s *Stopped) Error() string {
	if s.Err != nil {
		return s.Err.Error()
	}
	return fmt.Sprintf("stopped with status %d", s.Code)
}

func init() {
	bodies["rex.log"] = (*run).log
	bodies["rex.sleep"] = (*run).sleep
	bodies["rex.time_left"] = timeLeft
	bodies["rex.wait"] = (*run).wait
	bodies["rex.stop"] = (*run).stop
	bodies["rex.after"] = func(r *run, L *lua.LState) int { return r.startTimer(L, "rex.after", false) }
	bodies["rex.every"] = func(r *run, L *lua.LState) int { return r.startTimer(L, "rex.every", true) }
	bodies["rex.on"] = (*run).on
}

// NewScript makes a script, ready to run.
func NewScript(opts ScriptOptions) *Script {
	ctx, end := gocontext.WithCancel(gocontext.Background())
	s := &Script{opts: opts, ctx: ctx, end: end, more: make(chan struct{}, 1)}
	s.r = &run{ctx: scriptLoad, main: opts.Name, typed: opts.Typed, dir: opts.Dir, named: true, out: opts.Err, host: opts.Host, script: s,
		scope: Scope{SessionID: opts.SessionID, BlockID: opts.BlockID, ClientID: opts.ClientID}}
	s.L = s.r.state()
	s.L.SetContext(ctx)
	return s
}

// Close stops the programs the script started without detach, waits for
// them to end, and lets the script's Lua go.
func (s *Script) Close() {
	s.r.endWork(0)
	s.end()
	s.L.Close()
}

// Run runs the script's top level and returns what it returned, as JSON,
// nil when it returned nothing, nil or true. It fails with a *LuaError,
// or a *Stopped when the script stopped. Programs it started run until
// Close.
func (s *Script) Run() (json.RawMessage, error) {
	fn, err := s.L.Load(bytes.NewReader(s.opts.Source), s.opts.Name)
	if err != nil {
		d := s.r.errorDiagnostic(err)
		if d.Source != "" {
			return nil, &LuaError{Message: d.Source + ": " + d.Message}
		}
		return nil, &LuaError{Message: d.Message}
	}
	s.L.Push(fn)
	err = s.L.PCall(0, 1, nil)
	s.r.releaseHeld()
	if err := s.ended(err); err != nil {
		return nil, err
	}
	res := s.L.Get(-1)
	s.L.Pop(1)
	s.later()
	if res == lua.LNil || res == lua.LTrue {
		return nil, nil
	}
	b, err := encodeJSON(res, false)
	if err != nil {
		return nil, fmt.Errorf("encoding result: %w", err)
	}
	return b, nil
}

// later makes the rex table the one of the script once its top level
// has run.
func (s *Script) later() {
	s.r.ctx = scriptLater
	s.L.SetGlobal("rex", s.r.rexTable(s.L))
}

// ended is how Lua's work ended: nil, a *Stopped or a *LuaError.
func (s *Script) ended(err error) error {
	switch {
	case s.fatal != nil:
		return &Stopped{Code: 1, Err: errors.New(s.r.typedName(s.fatal.Error()))}
	case s.stopped:
		return &Stopped{Code: s.code}
	case err != nil:
		return &LuaError{Message: s.r.typedName(s.r.luaError(err).Error())}
	}
	return nil
}

// Handlers and Timers are how many handlers and active timers the
// script has.
func (s *Script) Handlers() int { return s.r.nListen }

func (s *Script) Timers() int { return countActive(s.timers) }

func countActive(timers []*timer) int {
	n := 0
	for _, t := range timers {
		if t.active {
			n++
		}
	}
	return n
}

// Deliver gives the script an event, from any goroutine.
func (s *Script) Deliver(e Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
	select {
	case s.more <- struct{}{}:
	default:
	}
}

// next takes the event that came first, if one has.
func (s *Script) next() (Event, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		return Event{}, false
	}
	e := s.events[0]
	s.events = s.events[1:]
	return e, true
}

// Serve runs the script's handlers as events come and its timers as
// they come due, until it has neither, it stops, end is closed or, but
// with FailFast, a handler or timer fails. It returns the status rex do
// exits with.
func (s *Script) Serve(end <-chan struct{}) int {
	for {
		if s.r.nListen == 0 && s.Timers() == 0 {
			return 0
		}
		if e, ok := s.next(); ok {
			if code, done := s.handle(e); done {
				return code
			}
			continue
		}
		var due <-chan time.Time
		if t := s.nextTimer(); t != nil {
			due = time.After(time.Until(t.due))
		}
		select {
		case <-end:
			return 0
		case <-s.more:
		case <-due:
			if code, done := s.fire(); done {
				return code
			}
		}
	}
}

// nextTimer is the active timer due first.
func (s *Script) nextTimer() *timer {
	var next *timer
	for _, t := range s.timers {
		if t.active && (next == nil || t.due.Before(next.due)) {
			next = t
		}
	}
	return next
}

// fire runs the timers that are due.
func (s *Script) fire() (int, bool) {
	now := time.Now()
	for _, t := range slices.Clone(s.timers) {
		if !t.active || t.due.After(now) {
			continue
		}
		if t.every > 0 {
			// Ticks missed while the script was busy are dropped.
			for !t.due.After(now) {
				t.due = t.due.Add(t.every)
			}
		} else {
			t.active = false
		}
		ctx := s.L.NewTable()
		ctx.RawSetString("origin", lua.LString("timer"))
		for k, v := range map[string]string{"session_id": s.opts.SessionID, "block_id": s.opts.BlockID, "client_id": s.opts.ClientID} {
			if v != "" {
				ctx.RawSetString(k, lua.LString(v))
			}
		}
		if code, done := s.work(t.fn, Scope{SessionID: s.opts.SessionID, BlockID: s.opts.BlockID, ClientID: s.opts.ClientID}, ctx); done {
			return code, true
		}
	}
	s.timers = slices.DeleteFunc(s.timers, func(t *timer) bool { return !t.active })
	return 0, false
}

// handle runs an event's handlers.
func (s *Script) handle(e Event) (int, bool) {
	for _, l := range s.r.listening(e.Names) {
		ctx := s.L.NewTable()
		ctx.RawSetString("origin", lua.LString("event"))
		ctx.RawSetString("session_id", lua.LString(e.SessionID))
		if e.BlockID != "" {
			ctx.RawSetString("block_id", lua.LString(e.BlockID))
		}
		if code, done := s.work(l.fn, Scope{SessionID: e.SessionID, BlockID: e.BlockID}, ctx, fromJSON(s.L, e.Fields)); done {
			return code, true
		}
	}
	return 0, e.Last
}

// work runs a handler or a timer's function for scope; a failure is
// printed, and ends the script with FailFast.
func (s *Script) work(fn *lua.LFunction, scope Scope, args ...lua.LValue) (int, bool) {
	saved, mark := s.r.scope, len(s.r.started)
	s.r.scope = scope
	err := s.L.CallByParam(lua.P{Fn: fn, Protect: true}, args...)
	s.r.scope = saved
	s.r.endWork(mark)
	var stopped *Stopped
	switch err := s.ended(err); {
	case errors.As(err, &stopped):
		if stopped.Err != nil {
			fmt.Fprintf(s.opts.Err, "Error: %v\n", stopped.Err)
		}
		return stopped.Code, true
	case err != nil:
		fmt.Fprintf(s.opts.Err, "Error: %v\n", err)
		if s.opts.FailFast {
			return 1, true
		}
	}
	return 0, false
}

// Act runs one of the script's actions, as rex do's --action does, and
// returns what it returned, as JSON, nil for nothing.
func (s *Script) Act(name string, args json.RawMessage, origin string) (json.RawMessage, error) {
	a := s.r.actions.find(name)
	if a == nil {
		return nil, fmt.Errorf("no action %q", name)
	}
	mark := len(s.r.started)
	res, _, err := s.r.act(s.L, a, args, s.r.scope, origin)
	s.r.endWork(mark)
	if err := s.ended(err); err != nil {
		return nil, err
	}
	if res == lua.LNil || res == lua.LTrue {
		return nil, nil
	}
	return encodeJSON(res, false)
}

// Actions are the names of the actions the script defines.
func (s *Script) Actions() []string {
	var out []string
	for _, a := range s.r.actions {
		out = append(out, a.Name)
	}
	return out
}

// log is rex.log([level, ]message...): to the CLI's stderr in a script, but
// debug, and otherwise to the server's log through the run's logger, with
// the line of the call. With two or more arguments the first is the level
// only if it is one of the four; the arguments, as tostring shows them,
// are joined by tabs.
func (r *run) log(L *lua.LState) int {
	level, from := "info", 1
	if L.GetTop() >= 2 {
		if s, ok := L.Get(1).(lua.LString); ok && slices.Contains([]string{"debug", "info", "warn", "error"}, string(s)) {
			level, from = string(s), 2
		}
	}
	parts := make([]string, 0, L.GetTop())
	for i := from; i <= L.GetTop(); i++ {
		parts = append(parts, L.ToStringMeta(L.Get(i)).String())
	}
	msg := strings.Join(parts, "\t")
	switch {
	case r.plugin != nil:
		var lv slog.Level
		lv.UnmarshalText([]byte(level))
		r.plugin.log.Log(gocontext.Background(), lv, msg)
	case r.out == nil:
		var lv slog.Level
		lv.UnmarshalText([]byte(level))
		r.logger.write(lv, r.where(L), msg)
	case level != "debug":
		// Each line of a message has its level, as Rex 1.1.0-preview.3 prints.
		for _, line := range messageLines(msg) {
			fmt.Fprintf(r.out, "%s: %s\n", level, line)
		}
	}
	return 0
}

// seconds reads a number of seconds, zero or more, as argument n of fn.
func seconds(L *lua.LState, fn, name string, n int) time.Duration {
	v, ok := L.Get(n).(lua.LNumber)
	switch {
	case !ok:
		L.RaiseError("%s: %s must be a number, got %s", fn, name, L.Get(n).Type())
	case v < 0 || math.IsNaN(float64(v)):
		L.RaiseError("%s: %s must be zero or more, got %v", fn, name, v)
	}
	return duration(v)
}

// duration is a number of seconds, zero or more, as a time.Duration, the
// longest one for a number past it, math.huge too, which is no limit.
func duration(seconds lua.LNumber) time.Duration {
	if float64(seconds) >= float64(math.MaxInt64)/float64(time.Second) {
		return math.MaxInt64
	}
	return time.Duration(float64(seconds) * float64(time.Second))
}

// sleep is rex.sleep(seconds): in a script it blocks; in the
// configuration file it pauses only the action or key function that
// calls it, which yields so that keys and other actions run meanwhile,
// and does nothing while the file loads.
func (r *run) sleep(L *lua.LState) int {
	d := seconds(L, "rex.sleep", "seconds", 1)
	switch {
	case r.ctx == configLoad || r.ctx == pluginLoad:
		r.warn(r.where(L), "rex.sleep does nothing while the file loads: it pauses only an action")
		return 0
	case r.ctx == pluginLater && r.thread == nil:
		L.RaiseError("rex.sleep: cannot pause here: outside an action or a callback")
	case (r.ctx == configLater || r.ctx == pluginLater) && r.thread != nil:
		if why := r.whyNoPause(L); why != "" {
			L.RaiseError("rex.sleep: cannot pause here: %s", why)
		}
		r.paused = &pause{sleep: d}
		return L.Yield()
	}
	// shortcut: outside an action or key function, as in a timer of the
	// file, it blocks the file's Lua; yield there too once timers run in
	// coroutines of their own.
	done := cancelled(L)
	if r.script != nil {
		done = r.script.ctx.Done()
	}
	defer L.PauseProfile()()
	select {
	case <-time.After(d):
	case <-done:
	}
	return 0
}

// timeLeft is rex.time_left(): the seconds the running work has left
// before its time limit, inf for none.
func timeLeft(_ *run, L *lua.LState) int {
	left := math.Inf(1)
	if ctx := L.Context(); ctx != nil {
		if d, ok := ctx.Deadline(); ok {
			left = time.Until(d).Seconds()
		}
	}
	L.Push(lua.LNumber(left))
	return 1
}

// stop is rex.stop([code]): the script ends at once, with code, even in
// a pcall, as each instruction after it raises an error.
func (r *run) stop(L *lua.LState) int {
	if _, ok := L.Get(1).(lua.LBool); ok {
		L.RaiseError("rex.stop: code must be an integer, got boolean")
	}
	return r.exit(L, "rex.stop")
}

// codes are what exit's functions take as a code.
var codes = map[string]string{"rex.stop": "an integer", "os.exit": "an integer or a boolean"}

// exit is rex.stop and, in a script, os.exit as Rex has it: the script
// ends with code, a 32-bit integer, or true for 0 and false for 1, even
// in a pcall, as each instruction after it raises an error.
func (r *run) exit(L *lua.LState, fn string) int {
	code := 0
	switch v := L.Get(1).(type) {
	case *lua.LNilType:
	case lua.LBool:
		if !v {
			code = 1
		}
	case lua.LNumber:
		if float64(v) != math.Trunc(float64(v)) || v < math.MinInt32 || v > math.MaxInt32 {
			L.RaiseError("%s: code must be %s, got %v", fn, codes[fn], v)
		}
		code = int(v)
	default:
		L.RaiseError("%s: code must be %s, got %s", fn, codes[fn], v.Type())
	}
	s := r.script
	// Whole, as Rex keeps it: the system keeps what it can of an exit
	// status, a byte on Unix and all 32 bits on Windows.
	s.stopped, s.code = true, code
	s.end()
	L.RaiseError("the script stopped")
	return 0
}

// startTimer is rex.after(seconds, fn) and rex.every(seconds, fn). In the
// configuration file, which has rex.after alone, the timers are the run's,
// run by its Runtime, and its errors are worded as Rex words them there.
func (r *run) startTimer(L *lua.LState, fn string, every bool) int {
	if r.plugin != nil {
		return r.plugin.file.startTimer(L, fn, 1, every)
	}
	s := r.script
	d := seconds(L, fn, "seconds", 1)
	if every && d == 0 {
		L.RaiseError("%s: seconds must be greater than zero, got 0", fn)
	}
	f, ok := L.Get(2).(*lua.LFunction)
	if !ok && s == nil {
		L.RaiseError("%s: fn must be a function, got %s", fn, L.Get(2).Type())
	} else if !ok {
		L.RaiseError("%s: fn is a function, not %s", fn, L.Get(2).Type())
	}
	timers := &r.timers
	if s != nil {
		timers = &s.timers
	}
	if countActive(*timers) >= maxTimers {
		if s == nil {
			L.RaiseError("%s: too many timers: a script may have at most %d at once", fn, maxTimers)
		}
		s.fatal = fmt.Errorf("%s: %s: too many timers: a script may have at most %d at once", r.where(L), fn, maxTimers)
		s.end()
		L.RaiseError("%v", s.fatal)
	}
	t := &timer{due: time.Now().Add(d), fn: f, active: true}
	if every {
		t.every = d
	}
	*timers = append(*timers, t)
	if r.wake != nil {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
	ud := L.NewUserData()
	methods := L.NewTable()
	L.SetField(methods, "cancel", L.NewFunction(func(L *lua.LState) int {
		t.active = false
		return 0
	}))
	L.SetField(methods, "active", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(t.active))
		return 1
	}))
	meta := L.NewTable()
	L.SetField(meta, "__index", methods)
	L.SetMetatable(ud, meta)
	L.Push(ud)
	return 1
}

// listener is a handler rex.on set, the nth.
type listener struct {
	fn *lua.LFunction
	n  int
	at string // where it was set
}

// on is rex.on(event, fn).
func (r *run) on(L *lua.LState) int {
	name, fn := L.CheckString(1), L.CheckFunction(2)
	if r.listeners == nil {
		r.listeners = map[string][]listener{}
	}
	r.listeners[name] = append(r.listeners[name], listener{fn, r.nListen, r.where(L)})
	r.nListen++
	return 0
}

// listening are the handlers of an event known by names, in the order
// Rex's run them: those set for its own names in the order they were
// set, then those set for block_event.
func (r *run) listening(names []string) []listener {
	var own, all []listener
	for _, name := range names {
		if name == "block_event" {
			all = append(all, r.listeners[name]...)
		} else {
			own = append(own, r.listeners[name]...)
		}
	}
	slices.SortFunc(own, func(a, b listener) int { return a.n - b.n })
	return append(own, all...)
}

// wait is rex.wait(event[, filter][, timeout]): the first event of that
// name that matches, as ev and ctx, or nil and "timeout". Events of other
// names wait for the handlers until it returns.
func (r *run) wait(L *lua.LState) int {
	v := L.Get(1)
	if v.Type() != lua.LTString && v.Type() != lua.LTNumber {
		L.RaiseError("rex.wait: the event's name is a string, not %s", v.Type())
	}
	name := lua.LVAsString(v)
	filter, timeoutAt := L.Get(2), 3
	if filter.Type() == lua.LTNumber {
		filter, timeoutAt = lua.LNil, 2
	}
	var limit <-chan time.Time
	if L.Get(timeoutAt) != lua.LNil {
		limit = time.After(seconds(L, "rex.wait", "timeout", timeoutAt))
	}
	s := r.script
	defer L.PauseProfile()()
	var kept []Event
	defer func() {
		s.mu.Lock()
		s.events = append(kept, s.events...)
		s.mu.Unlock()
	}()
	for {
		if e, ok := s.next(); ok {
			if !slices.Contains(e.Names, name) {
				kept = append(kept, e)
				continue
			}
			ev := fromJSON(L, e.Fields)
			ctx := L.NewTable()
			ctx.RawSetString("origin", lua.LString("event"))
			ctx.RawSetString("session_id", lua.LString(e.SessionID))
			if e.BlockID != "" {
				ctx.RawSetString("block_id", lua.LString(e.BlockID))
			}
			if matches(L, filter, ev, ctx) {
				L.Push(ev)
				L.Push(ctx)
				return 2
			}
			continue
		}
		select {
		case <-s.more:
		case <-limit:
			return failed(L, "timeout")
		case <-s.ctx.Done():
			L.RaiseError("the script stopped")
		}
	}
}

// matches tells whether ev passes filter: a table of fields it must
// have, or a function that returns true for it.
func matches(L *lua.LState, filter, ev, ctx lua.LValue) bool {
	switch f := filter.(type) {
	case *lua.LTable:
		ok := true
		f.ForEach(func(k, want lua.LValue) {
			if t, isT := ev.(*lua.LTable); !isT || !L.Equal(L.GetField(t, lua.LVAsString(k)), want) {
				ok = false
			}
		})
		return ok
	case *lua.LFunction:
		L.Push(f)
		L.Push(ev)
		L.Push(ctx)
		L.Call(2, 1)
		got := L.Get(-1) == lua.LTrue
		L.Pop(1)
		return got
	}
	return true
}
