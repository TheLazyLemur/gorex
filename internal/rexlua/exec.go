package rexlua

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	lua "github.com/yuin/gopher-lua"

	"gorex/internal/environ"
)

// rex.exec runs a program, no shell reading its arguments, and waits for
// it; rex.exec.start starts one and gives a handle to it. A program lasts
// as long as the work that started it, but one started with detach.

func init() {
	bodies["rex.exec"] = (*run).exec
	bodies["rex.exec.start"] = (*run).execStart
}

// execOptions are what rex.exec's options table may hold, and those
// rex.exec.start's may hold too.
var (
	execOptions  = []string{"cwd", "env", "clear_env", "stdin", "timeout", "stdout", "stderr", "text"}
	startOptions = []string{"detach"}
)

// command is a program started for Lua.
type command struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   [2]*bytes.Buffer
	keep  [2]bool
	feed  [2]*lua.LFunction
	// chunks are output for the functions in feed, which h:wait gives
	// them, and more tells of each.
	chunks  []chunk
	more    chan struct{}
	done    chan struct{}
	detach  bool
	text    bool
	mu      sync.Mutex
	timeout bool
	err     error
	// group is set when the program leads a process group of its own, or on
	// Windows has no part in this process's console.
	group bool
	// job is the handle of the program's job on Windows, 0 once closed,
	// which mu guards.
	job uintptr
}

// chunk is a piece of a program's output for a function that streams it.
type chunk struct {
	fn   *lua.LFunction
	data string
}

// signals are the signals rex.exec names, by number.
// shortcut: the signals every platform Go builds for names alone; add others when a script needs them.
var signals = map[syscall.Signal]string{
	syscall.SIGHUP: "SIGHUP", syscall.SIGINT: "SIGINT", syscall.SIGQUIT: "SIGQUIT", syscall.SIGILL: "SIGILL",
	syscall.SIGTRAP: "SIGTRAP", syscall.SIGABRT: "SIGABRT", syscall.SIGBUS: "SIGBUS", syscall.SIGFPE: "SIGFPE",
	syscall.SIGKILL: "SIGKILL", syscall.SIGSEGV: "SIGSEGV", syscall.SIGPIPE: "SIGPIPE", syscall.SIGALRM: "SIGALRM",
	syscall.SIGTERM: "SIGTERM",
}

// exec is rex.exec(argv[, opts]): the program's result once it ends, or
// nil and why it never ran.
func (r *run) exec(L *lua.LState) int {
	if r.ctx == pluginLater {
		if why := r.whyNoWait(L, ""); why != "" {
			L.RaiseError("rex.exec: cannot wait here: %s", why)
		}
	}
	c, msg := r.startCommand(L, "rex.exec", false)
	if c == nil {
		return failed(L, msg)
	}
	// An action or key function waits for it paused, as for rex.sleep,
	// where it can.
	if (r.ctx == configLater || r.ctx == pluginLater) && r.thread != nil && r.whyNoPause(L) == "" {
		r.paused = &pause{done: c.done, values: func(L *lua.LState) []lua.LValue { return []lua.LValue{c.result(L)} }}
		return L.Yield()
	}
	// shortcut: elsewhere in the configuration file, as in a timer, it blocks its
	// Lua while it waits, for the timer's 5 s at most; yield there too once
	// timers run in coroutines of their own.
	defer L.PauseProfile()()
	select {
	case <-c.done:
	case <-cancelled(L):
		c.stop()
		<-c.done
		L.RaiseError("%v", L.Context().Err())
	}
	L.Push(c.result(L))
	return 1
}

// cancelled is closed as L's context ends, nil, which never is, without
// one.
func cancelled(L *lua.LState) <-chan struct{} {
	if ctx := L.Context(); ctx != nil {
		return ctx.Done()
	}
	return nil
}

// execStart is rex.exec.start(argv[, opts]): a handle to the program, or
// nil and why it never ran.
func (r *run) execStart(L *lua.LState) int {
	c, msg := r.startCommand(L, "rex.exec.start", true)
	if c == nil {
		return failed(L, msg)
	}
	ud := L.NewUserData()
	ud.Value = c
	L.SetMetatable(ud, handleMeta(L, c))
	L.Push(ud)
	return 1
}

// startCommand starts the program of argv and opts, the arguments of fn,
// or says why it cannot; a configuration file, as it loads, reports why
// as a warning too, as Rex's does.
func (r *run) startCommand(L *lua.LState, fn string, start bool) (c *command, msg string) {
	defer func() {
		if c == nil && r.ctx == configLoad {
			r.warn(r.where(L), fn+": "+strings.TrimPrefix(msg, fn+": "))
		}
	}()
	if r.ctx == pluginLater && r.thread == nil {
		L.RaiseError("rex.exec: draw cannot run a command or wait for one. Run it in a callback, such as create, and draw the result")
	}
	argvT, ok := L.Get(1).(*lua.LTable)
	if !ok {
		return nil, fmt.Sprintf("%s: argv must be a table of strings, got %s", fn, L.Get(1).Type())
	}
	var argv []string
	for i := 1; i <= argvT.Len(); i++ {
		argv = append(argv, lua.LVAsString(argvT.RawGetInt(i)))
	}
	if len(argv) == 0 {
		return nil, fn + ": argv is empty, but it needs at least the program to run"
	}
	opts := L.NewTable()
	if v := L.Get(2); v != lua.LNil {
		t, ok := v.(*lua.LTable)
		if !ok {
			return nil, fmt.Sprintf("%s: options are a table, not %s", fn, v.Type())
		}
		opts = t
	}
	known := execOptions
	if start {
		known = slices.Concat(execOptions, startOptions)
	}
	var unknown []string
	opts.ForEach(func(k, _ lua.LValue) {
		if !slices.Contains(known, lua.LVAsString(k)) {
			unknown = append(unknown, lua.LVAsString(k))
		}
	})
	slices.Sort(unknown)
	for _, u := range unknown {
		r.warn(r.where(L), fmt.Sprintf("%s: option %q is not supported by this version of Rex and was ignored", fn, u))
	}
	c = &command{done: make(chan struct{}), more: make(chan struct{}, 1), text: runtime.GOOS == "windows"}
	cmd := exec.Command(argv[0], argv[1:]...)
	// In rex do a command stays in the terminal's foreground job, as Rex's:
	// it can read /dev/tty, and Ctrl-C reaches it.
	c.group = r.script == nil
	// A program the command left running holds its output open; as Rex's,
	// rex.exec returns soon after the command ends all the same.
	cmd.WaitDelay = time.Second
	env := os.Environ()
	if lua.LVAsBool(opts.RawGetString("clear_env")) {
		// Empty, not nil: a nil cmd.Env means the parent's environment.
		env = []string{}
	}
	if e := opts.RawGetString("env"); e != lua.LNil {
		t, ok := e.(*lua.LTable)
		if !ok {
			return nil, fmt.Sprintf("%s: env is a table, not %s", fn, e.Type())
		}
		var bad string
		set := map[string]string{}
		drop := func(name string) {
			env = slices.DeleteFunc(env, func(kv string) bool { _, ok := envValue(kv, name); return ok })
		}
		t.ForEach(func(k, v lua.LValue) {
			name := lua.LVAsString(k)
			switch v.Type() {
			case lua.LTString, lua.LTNumber:
				set[name] = lua.LVAsString(v)
			case lua.LTBool:
				drop(name)
				if v == lua.LTrue {
					bad = fmt.Sprintf("%s: env's %s is a string, or false to remove it, not true", fn, name)
				}
			default:
				bad = fmt.Sprintf("%s: env's %s is a string, or false to remove it, not %s", fn, name, v.Type())
			}
		})
		if bad != "" {
			return nil, bad
		}
		// After the removals, and in order of name: of two spellings of a
		// Windows name the last in order wins, as in Rex.
		for _, name := range slices.Sorted(maps.Keys(set)) {
			drop(name)
			env = append(env, name+"="+set[name])
		}
	}
	cmd.Env = env
	if d := opts.RawGetString("cwd"); d != lua.LNil {
		cmd.Dir = lua.LVAsString(d)
		if _, err := os.Stat(cmd.Dir); err != nil {
			return nil, fmt.Sprintf("%s: working directory: %v", argv[0], err)
		}
	}
	if !strings.ContainsAny(argv[0], `/\`) {
		path, err := lookPath(argv[0], env)
		if err != nil {
			return nil, err.Error()
		}
		// Err holds that the server's own PATH lacks it, where it does.
		cmd.Path, cmd.Err = path, nil
	}
	var timeout time.Duration
	if t := opts.RawGetString("timeout"); t != lua.LNil {
		n, ok := t.(lua.LNumber)
		switch {
		case !ok:
			return nil, fmt.Sprintf("%s: timeout is a number, not %s", fn, t.Type())
		case !(n > 0):
			return nil, fmt.Sprintf("%s: timeout must be more than zero, got %v", fn, n)
		}
		timeout = duration(n)
	}
	if v := opts.RawGetString("text"); v == lua.LFalse {
		c.text = false
	}
	switch in := opts.RawGetString("stdin"); {
	case in == lua.LNil:
	case in.Type() == lua.LTString:
		cmd.Stdin = strings.NewReader(lua.LVAsString(in))
	case in == lua.LTrue && start:
		w, err := cmd.StdinPipe()
		if err != nil {
			return nil, err.Error()
		}
		c.stdin = w
	default:
		return nil, fmt.Sprintf("%s: stdin is a string or true, not %s", fn, in.Type())
	}
	for i, name := range []string{"stdout", "stderr"} {
		v := opts.RawGetString(name)
		c.keep[i] = v != lua.LFalse
		if f, ok := v.(*lua.LFunction); ok && start {
			c.feed[i], c.keep[i] = f, false
		}
		if c.keep[i] || c.feed[i] != nil {
			c.out[i] = &bytes.Buffer{}
		}
	}
	cmd.Stdout, cmd.Stderr = c.writer(0), c.writer(1)
	c.detach = start && lua.LVAsBool(opts.RawGetString("detach"))
	if err := c.start(cmd); err != nil {
		return nil, fmt.Sprintf("%s: %v", argv[0], err)
	}
	c.cmd = cmd
	go func() {
		c.err = cmd.Wait()
		c.ended()
		close(c.done)
	}()
	if timeout > 0 {
		go c.stopAfter(timeout)
	}
	if !c.detach {
		r.started = append(r.started, c)
	}
	return c, ""
}

// lookPath finds a program in the PATH of env, the program's own, by the
// rules of environ.Find.
func lookPath(name string, env []string) (string, error) {
	var path, pathext string
	for _, kv := range env {
		if v, ok := envValue(kv, "PATH"); ok {
			path = v
		}
		if v, ok := envValue(kv, "PATHEXT"); ok {
			pathext = v
		}
	}
	for file := range environ.Find(name, path, pathext) {
		return file, nil
	}
	return "", fmt.Errorf("%s: executable file not found in PATH", name)
}

// envValue is the value kv, NAME=value, gives name; Windows's names are
// the same in any case.
func envValue(kv, name string) (string, bool) {
	k, v, _ := strings.Cut(kv, "=")
	return v, k == name || runtime.GOOS == "windows" && strings.EqualFold(k, name)
}

// writer is where output i goes: kept, given to a function, or dropped.
// shortcut: a function given the output is called while h:wait waits
// alone, not whenever the script is free; call it from the script's loop
// too if a script streams a command it never waits for.
func (c *command) writer(i int) io.Writer {
	if c.out[i] == nil {
		return nil
	}
	return writerFunc(func(p []byte) (int, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if fn := c.feed[i]; fn != nil {
			c.chunks = append(c.chunks, chunk{fn, string(p)})
			select {
			case c.more <- struct{}{}:
			default:
			}
			return len(p), nil
		}
		return c.out[i].Write(p)
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// stopAfter sends the program and those it started SIGTERM after d, and
// SIGKILL two seconds later, unless it has ended.
func (c *command) stopAfter(d time.Duration) {
	select {
	case <-c.done:
		return
	case <-time.After(d):
	}
	if c.exited() {
		return
	}
	c.mu.Lock()
	c.timeout = true
	c.mu.Unlock()
	if c.signal(syscall.SIGTERM) != nil {
		c.signal(syscall.SIGKILL)
	}
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		c.signal(syscall.SIGKILL)
	}
}

// stop ends the program and those it started, unless it has ended.
func (c *command) stop() { c.signal(syscall.SIGKILL) }

// result is the ended program's result table.
func (c *command) result(L *lua.LState) *lua.LTable {
	t := L.NewTable()
	code, signal := 0, ""
	var exit *exec.ExitError
	if errors.As(c.err, &exit) {
		code = exit.ExitCode()
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code, signal = -1, signals[ws.Signal()]
			if signal == "" {
				signal = fmt.Sprintf("signal %d", int(ws.Signal()))
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t.RawSetString("code", lua.LNumber(code))
	if signal != "" {
		t.RawSetString("signal", lua.LString(signal))
	}
	for i, name := range []string{"stdout", "stderr"} {
		if c.keep[i] {
			s := c.out[i].String()
			if c.text {
				s = strings.ReplaceAll(s, "\r\n", "\n")
			}
			t.RawSetString(name, lua.LString(s))
		}
	}
	if c.timeout {
		t.RawSetString("timed_out", lua.LTrue)
	}
	t.RawSetString("ok", lua.LBool(code == 0 && signal == "" && !c.timeout))
	return t
}

// handleMeta is the metatable of a handle rex.exec.start gives.
func handleMeta(L *lua.LState, c *command) *lua.LTable {
	methods := L.NewTable()
	L.SetField(methods, "wait", L.NewFunction(func(L *lua.LState) int {
		defer L.PauseProfile()()
		var limit <-chan time.Time
		if n, ok := L.Get(2).(lua.LNumber); ok {
			limit = time.After(time.Duration(float64(n) * float64(time.Second)))
		}
		for {
			c.mu.Lock()
			pending := c.chunks
			c.chunks = nil
			c.mu.Unlock()
			for _, ch := range pending {
				L.CallByParam(lua.P{Fn: ch.fn}, lua.LString(ch.data))
			}
			if len(pending) > 0 {
				continue
			}
			select {
			case <-c.more:
			case <-c.done:
				c.mu.Lock()
				left := len(c.chunks)
				c.mu.Unlock()
				if left == 0 {
					L.Push(c.result(L))
					return 1
				}
			case <-limit:
				return failed(L, "timeout")
			case <-cancelled(L):
				L.RaiseError("%v", L.Context().Err())
			}
		}
	}))
	L.SetField(methods, "write", L.NewFunction(func(L *lua.LState) int {
		if c.stdin == nil {
			return failed(L, "h:write: stdin is closed or was never open: start the command with stdin = true to write to it")
		}
		text, stdin, wrote := L.CheckString(2), c.stdin, make(chan error, 1)
		go func() {
			_, err := io.WriteString(stdin, text)
			wrote <- err
		}()
		select {
		case err := <-wrote:
			if err != nil {
				return failed(L, "h:write: "+err.Error())
			}
		case <-cancelled(L): // the program reads nothing
			c.stop()
			L.RaiseError("%v", L.Context().Err())
		}
		L.Push(lua.LTrue)
		return 1
	}))
	L.SetField(methods, "close_stdin", L.NewFunction(func(L *lua.LState) int {
		if c.stdin != nil {
			c.stdin.Close()
			c.stdin = nil
		}
		return 0
	}))
	L.SetField(methods, "kill", L.NewFunction(func(L *lua.LState) int {
		// As Rex: Windows has no signals, so any kill, whatever it names,
		// terminates the program.
		if runtime.GOOS == "windows" {
			if err := c.signal(syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return failed(L, "h:kill: "+err.Error())
			}
			L.Push(lua.LTrue)
			return 1
		}
		sig := syscall.SIGTERM
		switch v := L.Get(2).(type) {
		case lua.LNumber:
			sig = syscall.Signal(int(v))
		case lua.LString:
			found := false
			for s, name := range signals {
				if name == string(v) || name == "SIG"+string(v) {
					sig, found = s, true
				}
			}
			if !found {
				return failed(L, fmt.Sprintf("h:kill: unknown signal %q", string(v)))
			}
		}
		if err := c.signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return failed(L, "h:kill: "+err.Error())
		}
		L.Push(lua.LTrue)
		return 1
	}))
	L.SetField(methods, "running", L.NewFunction(func(L *lua.LState) int {
		select {
		case <-c.done:
			L.Push(lua.LFalse)
		default:
			L.Push(lua.LTrue)
		}
		return 1
	}))
	meta := L.NewTable()
	L.SetField(meta, "__index", L.NewFunction(func(L *lua.LState) int {
		if L.CheckString(2) == "pid" {
			L.Push(lua.LNumber(c.cmd.Process.Pid))
			return 1
		}
		L.Push(methods.RawGetString(L.CheckString(2)))
		return 1
	}))
	return meta
}

// endWork stops the programs started since the work began, at mark,
// but those started with detach, and waits for them to end, and frees
// the locks it took.
func (r *run) endWork(mark int) {
	r.releaseHeld()
	var stopped []*command
	for _, c := range r.started[mark:] {
		if !c.exited() {
			c.stop()
			stopped = append(stopped, c)
		}
	}
	for _, c := range stopped {
		<-c.done
	}
	r.started = r.started[:mark]
}
