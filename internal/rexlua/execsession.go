package rexlua

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	lua "github.com/yuin/gopher-lua"
)

// rex.exec.session runs a program in a terminal of its own on the
// session's server, which may be another host's, and waits for it, as
// Rex's: the terminal is a detached block, read and closed once the
// program ends.

func init() {
	bodies["rex.exec.session"] = (*run).execSession
}

// sessionExecOptions are what rex.exec.session's options table may hold.
var sessionExecOptions = []string{"block", "cwd", "env", "interactive", "max_bytes", "timeout"}

// nilBlock is the ID Rex reads as no block.
const nilBlock = "block:00000000-0000-0000-0000-000000000000"

// sessionRunner is the script /bin/sh runs in the terminal, Rex's own: it
// clears what the login shell printed, sets and unsets the variables
// counted by its first argument, and runs the program, looking one whose
// name starts with a dash up on PATH, where exec would take it for an
// option.
const sessionRunner = `\printf '\033[H\033[2J\033[3J'; rex_n=$1; \shift; while \[ "$rex_n" -gt 0 ]; do case $1 in *=*) \command export "$1";; *) \command unset -v "$1";; esac; \shift; rex_n=$((rex_n - 1)); done; case $1 in -*) rex_n=$1; \shift; rex_p=$PATH:; while \[ -n "$rex_p" ]; do rex_d=${rex_p%%:*}; rex_d=${rex_d:-.}; rex_p=${rex_p#*:}; if \[ -f "$rex_d/$rex_n" ] && \[ -x "$rex_d/$rex_n" ]; then \exec "$rex_d/$rex_n" "$@"; fi; done; \command printf '%s: %s: not found\n' "$0" "$rex_n" >&2; \exit 127;; esac; \exec "$@"`

// sessionEnv is what the program's environment has unless env says
// otherwise, so that no pager waits for keys nobody presses.
var sessionEnv = map[string]any{"GIT_PAGER": "cat", "PAGER": "cat"}

// The terminal's polls of its program back off from the first wait to
// the longest, as Rex's do.
const (
	firstPoll   = 25 * time.Millisecond
	longestPoll = 250 * time.Millisecond
)

// execSession is rex.exec.session(argv[, opts]): the program's result
// once it ends and nil, or nil and why it never ran.
func (r *run) execSession(L *lua.LState) int {
	const fn = "rex.exec.session"
	fail := func(format string, args ...any) int {
		msg := fn + ": " + fmt.Sprintf(format, args...)
		if r.ctx == configLoad {
			r.warn(r.where(L), msg)
		}
		return failed(L, msg)
	}
	argvT, ok := L.Get(1).(*lua.LTable)
	if !ok {
		return fail("argv must be a table of strings, got %s", L.Get(1).Type())
	}
	named := false
	argvT.ForEach(func(k, _ lua.LValue) { named = named || k.Type() != lua.LTNumber })
	if named {
		return fail("argv must be a list of strings, not a table with names")
	}
	var argv []string
	for i := 1; i <= argvT.Len(); i++ {
		switch v := argvT.RawGetInt(i); v.Type() {
		case lua.LTString, lua.LTNumber:
			argv = append(argv, lua.LVAsString(v))
		default:
			return fail("argv item %d must be a string, got %s", i, v.Type())
		}
	}
	if len(argv) == 0 {
		return fail("argv is empty, but it needs at least the program to run")
	}
	opts := L.NewTable()
	if v := L.Get(2); v != lua.LNil {
		t, ok := v.(*lua.LTable)
		if !ok {
			return fail("options must be a table, got %s", v.Type())
		}
		opts = t
	}
	var unknown []string
	opts.ForEach(func(k, _ lua.LValue) {
		if !slices.Contains(sessionExecOptions, lua.LVAsString(k)) {
			unknown = append(unknown, lua.LVAsString(k))
		}
	})
	slices.Sort(unknown)
	for _, u := range unknown {
		r.warn(r.where(L), fmt.Sprintf("%s: option %q is not supported by this version of Rex and was ignored", fn, u))
	}
	cwd := ""
	switch v := opts.RawGetString("cwd"); v.Type() {
	case lua.LTNil:
	case lua.LTString:
		cwd = lua.LVAsString(v)
	default:
		return fail("cwd must be a string, got %s", v.Type())
	}
	env := maps.Clone(sessionEnv)
	switch e := opts.RawGetString("env"); e.Type() {
	case lua.LTNil:
	case lua.LTTable:
		bad := ""
		e.(*lua.LTable).ForEach(func(k, v lua.LValue) {
			name, ok := k.(lua.LString)
			switch {
			case bad != "":
			case !ok || name == "" || strings.Contains(string(name), "="):
				bad = fmt.Sprintf("env key %s must be a variable name", lua.LVAsString(k))
			case v.Type() == lua.LTString || v.Type() == lua.LTNumber:
				env[string(name)] = lua.LVAsString(v)
			case v == lua.LFalse:
				env[string(name)] = nil
			default:
				bad = fmt.Sprintf("env %s must be a string, or false to unset it", name)
			}
		})
		if bad != "" {
			return fail("%s", bad)
		}
	default:
		return fail("env must be a table, got %s", e.Type())
	}
	interactive := false
	switch v := opts.RawGetString("interactive"); v.Type() {
	case lua.LTNil:
	case lua.LTBool:
		interactive = lua.LVAsBool(v)
	default:
		return fail("interactive must be a boolean, got %s", v.Type())
	}
	var timeout time.Duration
	switch t := opts.RawGetString("timeout"); t.Type() {
	case lua.LTNil:
	case lua.LTNumber:
		if n := t.(lua.LNumber); !(n > 0) {
			return fail("timeout must be more than zero, got %v", n)
		}
		timeout = duration(t.(lua.LNumber))
	default:
		return fail("timeout must be a number, got %s", t.Type())
	}
	maxBytes := 0
	switch v := opts.RawGetString("max_bytes"); v.Type() {
	case lua.LTNil:
	case lua.LTNumber:
		n := float64(v.(lua.LNumber))
		if n != math.Trunc(n) || n < 1 || n > math.MaxInt32 {
			return fail("max_bytes must be a whole number from 1 to %d, got %v", math.MaxInt32, v)
		}
		maxBytes = int(n)
	default:
		return fail("max_bytes must be a number, got %s", v.Type())
	}
	blockID := ""
	if v := opts.RawGetString("block"); v != lua.LNil {
		if t, ok := v.(*lua.LTable); ok {
			v = t.RawGetString("id")
		}
		id, ok := v.(lua.LString)
		if !ok {
			return fail("block must be a block ID or a table with an id field, got %s", v.Type())
		}
		if msg := IDError("block", string(id)); msg != "" {
			return fail("block: %s", msg)
		}
		blockID = CanonicalID("block", string(id))
	}
	if r.ctx == configLoad {
		return fail("this script cannot make API calls, so it cannot create a terminal")
	}
	if r.scope.SessionID == "" {
		return fail("there is no session to run the command in. Call it from an action or from a handler for a session event")
	}

	call := func(method string, args, out any) error {
		b, err := json.Marshal(args)
		if err != nil {
			return err
		}
		raw, err := r.reach(r.scope.Server, fn, method, b)
		if err != nil || out == nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}
	// A block's program's directory is where the command starts, unless
	// cwd says. The all-zero ID, which Rex reads as no block, is not asked.
	if blockID != "" && cwd == "" && blockID != nilBlock {
		var p struct {
			Foreground *struct {
				CWD string `json:"cwd"`
			} `json:"foreground"`
		}
		err := call("block.method", struct {
			SessionID string   `json:"session_id"`
			BlockID   string   `json:"block_id"`
			Method    string   `json:"method"`
			Args      struct{} `json:"args"`
		}{r.scope.SessionID, blockID, "process", struct{}{}}, &p)
		if err != nil {
			return failed(L, fmt.Sprintf("reading the working directory of %s: %v", blockID, err))
		}
		if p.Foreground != nil {
			cwd = p.Foreground.CWD
		}
	}
	var version struct {
		Platform string `json:"platform"`
	}
	if err := call("server.version", struct{}{}, &version); err != nil {
		return fail("%v", err)
	}
	// On a Windows host, as Rex does there, the terminal runs the command
	// itself. Elsewhere its shell runs sessionRunner, which sets the
	// variables again after the login shell's startup files may have
	// changed them.
	command := argv
	if !strings.HasPrefix(version.Platform, "windows") {
		names := slices.Sorted(maps.Keys(env))
		command = []string{"/bin/sh", "-c", sessionRunner, "rex-run", fmt.Sprint(len(names))}
		for _, name := range names {
			if v, ok := env[name].(string); ok {
				command = append(command, name+"="+v)
			} else {
				command = append(command, name)
			}
		}
		command = append(command, argv...)
	}
	type size struct {
		Columns int `json:"columns"`
		Rows    int `json:"rows"`
	}
	type exit struct {
		OnCompletion bool `json:"on_completion"`
	}
	var made struct {
		BlockID string `json:"block_id"`
	}
	err := call("session.new_block", struct {
		SessionID string `json:"session_id"`
		Flavor    string `json:"flavor"`
		Options   any    `json:"options"`
		Label     string `json:"label"`
	}{r.scope.SessionID, "com.superlogical.terminal.shell", struct {
		Command     []string       `json:"command"`
		Cwd         string         `json:"cwd,omitempty"`
		Env         map[string]any `json:"env"`
		Interactive bool           `json:"interactive,omitempty"`
		Size        size           `json:"size"`
		Exit        exit           `json:"exit"`
	}{command, cwd, env, interactive, size{250, 50}, exit{false}}, "exec"}, &made)
	if err != nil {
		return failed(L, fmt.Sprintf("creating a terminal to run %s: %v", argv[0], err))
	}
	if made.BlockID == "" {
		return fail("session.new_block gave no block ID")
	}
	type at struct {
		SessionID string `json:"session_id"`
		BlockID   string `json:"block_id"`
	}
	block := at{r.scope.SessionID, made.BlockID}
	defer call("block.close", block, nil)
	method := func(name string, args, out any) error {
		return call("block.method", struct {
			at
			Method string `json:"method"`
			Args   any    `json:"args"`
		}{block, name, args}, out)
	}

	var deadline <-chan time.Time
	if timeout > 0 {
		deadline = time.After(timeout)
	}
	code, timedOut := 0, false
	defer L.PauseProfile()()
	for wait := firstPoll; ; wait = min(wait*3/2, longestPoll) {
		select {
		case <-time.After(wait):
		case <-deadline:
			code, timedOut = -1, true
		case <-cancelled(L):
			L.RaiseError("%v", L.Context().Err())
		}
		if timedOut {
			break
		}
		var p struct {
			LastExit *struct {
				ExitCode int `json:"exit_code"`
			} `json:"last_exit"`
		}
		if err := method("process", struct{}{}, &p); err != nil {
			return fail("%v", err)
		}
		if p.LastExit != nil {
			code = p.LastExit.ExitCode
			break
		}
	}
	// Asking for one byte more than max_bytes shows whether any was cut.
	// A reply is measured as JSON, so what comes may be shorter than that
	// with more to read, which blob_read gives.
	const maxPart = 983040
	want := maxPart
	if maxBytes > 0 {
		want = maxBytes + 1
	}
	var text struct {
		Content string `json:"content"`
		ID      uint64 `json:"id"`
	}
	if err := method("format", struct {
		Trim     bool `json:"trim"`
		Unwrap   bool `json:"unwrap"`
		MaxBytes int  `json:"max_bytes"`
	}{true, true, min(want, maxPart)}, &text); err != nil {
		return fail("%v", err)
	}
	for maxBytes > 0 && text.ID != 0 && len(text.Content) < want {
		var part struct {
			Data string `json:"data"`
			EOF  bool   `json:"eof"`
		}
		if err := method("blob_read", struct {
			ID       uint64 `json:"id"`
			Offset   int    `json:"offset"`
			MaxBytes int    `json:"max_bytes"`
		}{text.ID, len(text.Content), min(want, maxPart)}, &part); err != nil {
			return fail("%v", err)
		}
		if part.EOF || part.Data == "" {
			text.ID = 0
		}
		text.Content += part.Data
	}
	t := L.NewTable()
	t.RawSetString("code", lua.LNumber(code))
	t.RawSetString("ok", lua.LBool(code == 0 && !timedOut))
	t.RawSetString("output", lua.LString(text.Content))
	if timedOut {
		t.RawSetString("timed_out", lua.LTrue)
	}
	if maxBytes > 0 && len(text.Content) > maxBytes {
		n := maxBytes
		for !utf8.RuneStart(text.Content[n]) {
			n--
		}
		t.RawSetString("output", lua.LString(text.Content[:n]))
		t.RawSetString("truncated", lua.LTrue)
	}
	L.Push(t)
	L.Push(lua.LNil)
	return 2
}
