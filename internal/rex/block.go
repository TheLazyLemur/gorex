//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gorex/internal/environ"
	"gorex/internal/programresume"

	"go.mitchellh.com/libghostty"
)

// scrollback is how many bytes of output a terminal keeps above its
// screen, as in Rex.
const scrollback = 64 << 20

// maxContinuation is the most of an unfinished escape sequence a
// terminal keeps, so that a snapshot taken in the middle of one carries
// it, and a client decoding the snapshot finishes it with what follows.
const maxContinuation = 64 << 10

// block is one block of the server's: a terminal, a tunnel or an
// onboarding walkthrough. The server's lock may be held when taking mu,
// and evMu may be taken with or without mu held. Fields marked "server
// lock" are guarded by the server's mu.
type block struct {
	id      string
	creator *blockCreator
	flavor  string
	shell   string // what to call the program it started
	created time.Time
	p       *pty    // nil for a block that runs no program of its own
	tui     *termUI // what draws on the terminal of a block that has one and no p
	opts    BlockOptions
	// availability is why the block can't take calls or input now, nil
	// while it can; under the server's mu.
	availability *Availability

	mu sync.Mutex
	// vt is the block's screen, which outlives its program and goes as
	// the block closes.
	vt *libghostty.Terminal
	// holding: a message waits for the terminal to reach ground, and
	// heldVT is what of the server's waits to go into vt then.
	holding bool
	heldVT  []byte
	kitty   kittyRewriter
	streams map[*stream]struct{}
	resync  *time.Timer // a full-screen program's resync after a resize

	closed bool // vt is freed
	exited bool
	keep   bool // the block stays open after the exit
	code   int
	why    string

	cols, rows   int
	cellW, cellH int    // in pixels, 8×16 until a client says
	sizeOwner    string // the owner as the size was last set

	done  chan struct{} // closed once the program exits
	ended chan struct{} // closed once the block closes after that

	titleBy, pwdBy  *processRef // who set the title, and reported the directory
	progress        bool        // some is shown
	results, copies *blobs
	status          map[string]*statusRecord // OSC 7501 records by ID
	reports         uint64                   // OSC 7501 reports read

	token       string // OSC 7577's signing token; "" when no sessions are kept to resume
	resume      []*resumeRecord
	resumeSent  string // the resume list last reported
	detectTried int    // the foreground no detect rule matched, last looked at
	fgSince     time.Time
	resumeSeq   []byte // a partial OSC 7577 report
	resumeTail  []byte // bytes that may start one
	fgChain     []int  // the foreground and its parents, as last seen
	rules       *atomic.Pointer[ruleSet]

	theme  Theme
	themes map[*ctrl]Theme // server lock

	pressed, unfocused bool
	gesture            *libghostty.SelectionGesture
	selecting          bool
	pressAt            [2]int // row and column
	clicked            string // the link under the press

	owner          *ctrl              // server lock
	line           []claim            // server lock: latest last
	desired        map[*ctrl]termSize // server lock
	lostBy, lostTo *ctrl              // server lock: an owner whose connection dropped, and who holds it meanwhile

	evMu     sync.Mutex
	events   []blockEvt
	clearing []string // IDs a clear-all removed, until it is known whether a reset did
	held     map[string]*held
	wake     chan struct{} // wakes the server's watch

	// The watch's alone.
	procGen   uint64
	procLast  string
	procGone  bool
	portsSent portsOut // the last ports_changed

	active atomic.Int64 // when the program last printed or was typed to, or started, in Unix nanoseconds

	reprocess atomic.Bool // asks the watch for a process_changed

	portsMu   sync.Mutex // one ports scan at a time
	portsSeen portsSeen  // under portsMu

	pipes    map[string]pipe         // under mu
	uploads  map[string]*uploadBatch // under mu
	reserved map[string]int64        // under mu

	tun       *tun
	lastOwner string // server lock
	walk      *walkthrough
	fsDir     string // an fs block's working directory
	plug      *pluginBlock
	far       *farBlock
}

// newBlock starts a terminal block's program on a pseudo-terminal.
func newBlock(id string, o BlockOptions, sock, binDir, term string) (*block, error) {
	// The size is checked before the program is looked for, as in Rex.
	cols, rows, cellW, cellH := 80, 24, 8, 16
	if o.Size != nil {
		sz, err := o.Size.check()
		if err != nil {
			return nil, apiErr(CodeBadRequest, "validating shell options: %v", err)
		}
		cols, rows = sz.cols, sz.rows
		if sz.cellW > 0 {
			cellW, cellH = sz.cellW, sz.cellH
		}
	}
	dir := o.Dir
	if dir == "" || !canEnter(dir) {
		dir, _ = os.UserHomeDir()
	}
	env := blockEnv(id, o, loginShell(), dir, sock, binDir, term)
	path, argv, name, err := o.program(dir, env)
	if err != nil {
		return nil, err
	}
	if o.token != "" {
		env = append(env, programresume.TokenVar+"="+o.token)
	}
	if j := o.job; j != nil {
		kind := shellKind(path)
		if jargv, jenv, err := j.prepare(path, slices.Clone(argv), env); err != nil {
			log.Printf("rex: not resuming %s in block %s, starting a shell: %v (shell %s)", j.program, id, err, kind)
		} else {
			argv, env = jargv, jenv
			log.Printf("rex: resuming %s in block %s by rule %s, as a job of %s", j.program, id, j.rule, kind)
		}
	}
	p, err := startPTY(id, path, argv, dir, env, cols, rows)
	if err != nil {
		return nil, err
	}
	if o.InitialInput != "" {
		p.write([]byte(o.InitialInput))
	}
	s := &block{
		id: id, shell: name, created: time.Now(), p: p, opts: o, token: o.token,
		streams: map[*stream]struct{}{}, results: newBlobs(5 * time.Minute), copies: newBlobs(time.Minute),
		cols: cols, rows: rows, cellW: cellW, cellH: cellH,
		done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1),
	}
	vt, err := newVT(cols, rows)
	if err == nil {
		if err = vt.Resize(uint16(cols), uint16(rows), uint32(cellW), uint32(cellH)); err != nil {
			vt.Close()
		}
	}
	if err == nil {
		if terr := o.Theme.check(); terr != nil {
			vt.Close()
			err = apiErr(CodeInternal, "creating terminal: setting terminal default colors: %v", terr)
		}
	}
	if err != nil {
		p.hangup()
		return nil, err
	}
	s.vt, s.theme = vt, o.Theme
	s.applyTheme()
	s.setEffects()

	read := make(chan struct{})
	go func() {
		defer close(read)
		s.read()
	}()
	go func() {
		code, why := p.wait()
		// macOS's /usr/bin/login hides a login program's real status, so
		// any quick exit of one counts as failing.
		failed := code != 0 || runtime.GOOS == "darwin" && strings.HasPrefix(argv[0], "-")
		keep := o.Exit.keepsOpen(failed, time.Since(s.created))
		// Let the reader take what the program printed last.
		select {
		case <-read:
		case <-time.After(150 * time.Millisecond):
			p.close()
			<-read
		}
		s.mu.Lock()
		s.exited, s.keep, s.code, s.why = true, keep, code, why
		// Nothing reaches ground any more: held messages go now, before
		// the exit's.
		s.release()
		s.endStatus("child_exited")
		for st := range s.streams {
			st.message(exitMsg{Type: "child_exited", ExitCode: code})
		}
		s.mu.Unlock()
		s.sendLast("child_exited", childExited{ExitCode: code, Error: why})
		close(s.done)
	}()
	return s, nil
}

// setEffects has the terminal tell the block what its program does. The
// effects run while the terminal reads output, with the server's lock
// and s.mu held, so none may take either.
func (s *block) setEffects() {
	vt := s.vt
	vt.SetEffectTitleChanged(func(t *libghostty.Terminal) {
		s.titleBy = s.foregroundRef()
		title, _ := t.Title()
		s.send("title_changed", titleChanged{Title: title, Owner: s.titleBy})
	})
	vt.SetEffectPwdChanged(func(t *libghostty.Terminal) {
		s.pwdBy = s.foregroundRef()
		pwd, _ := t.Pwd()
		s.send("pwd_changed", pwdChanged{Pwd: pwd, Owner: s.pwdBy})
	})
	vt.SetEffectBell(func(*libghostty.Terminal) { s.send("bell", bellRung{}) })
	vt.SetEffectDesktopNotification(func(_ *libghostty.Terminal, n libghostty.TerminalDesktopNotification) {
		s.send("desktop_notification", desktopNotification{Title: n.Title, Body: n.Body})
	})
	vt.SetEffectProgressReport(func(_ *libghostty.Terminal, r libghostty.TerminalProgressReport) {
		if p := progressOf(r); p.State != "remove" || s.progress { // which every reset removes
			s.progress = p.State != "remove"
			s.send("progress_report", p)
		}
	})
	vt.SetEffectClipboardWrite(func(_ *libghostty.Terminal, w libghostty.ClipboardWrite) libghostty.ClipboardWriteReply {
		for _, c := range w.Contents {
			if !strings.HasPrefix(c.MIME, "text/plain") {
				continue
			}
			if data := c.Data; len(data) > 0 {
				// Kept for reading in parts only when the event goes out.
				s.send("clipboard_written", func() any { return copiedPayload(data, s.copies.keep(data), nil) })
			}
			break
		}
		return libghostty.ClipboardWriteReply{Result: libghostty.ClipboardWriteSuccess}
	})
	vt.SetEffectProgramStatus(func(_ *libghostty.Terminal, r libghostty.ProgramStatus) {
		if s.tui == nil { // which has no processes to report on
			s.reportStatus(r)
		}
	})

	// The server answers the program's queries itself, in order. A
	// program that does not read its input must not stall the block, so
	// the replies queue and, once the queue is full, are dropped.
	if s.tui != nil {
		vt.SetEffectWritePty(func(_ *libghostty.Terminal, data []byte) { s.tui.reply(bytes.Clone(data)) })
	} else {
		replies := make(chan []byte, 64)
		vt.SetEffectWritePty(func(_ *libghostty.Terminal, data []byte) {
			select {
			case replies <- bytes.Clone(data):
			default:
			}
		})
		go func() {
			for {
				select {
				case r := <-replies:
					s.p.write(r)
				case <-s.done:
					return
				}
			}
		}()
	}
	vt.SetEffectXtversion(func(*libghostty.Terminal) string { return "rex " + Version })
	vt.SetEffectSize(func(t *libghostty.Terminal) (libghostty.SizeReportSize, bool) {
		cols, _ := t.Cols()
		rows, _ := t.Rows()
		return libghostty.SizeReportSize{Columns: cols, Rows: rows, CellWidth: uint32(s.cellW), CellHeight: uint32(s.cellH)}, true
	})
	vt.SetEffectColorScheme(func(*libghostty.Terminal) (libghostty.ColorScheme, bool) {
		if s.theme.light() {
			return libghostty.ColorSchemeLight, true
		}
		return libghostty.ColorSchemeDark, true
	})
	vt.SetEffectSemanticPrompt(func(_ *libghostty.Terminal, e libghostty.TerminalSemanticPrompt) {
		if e.Kind == libghostty.SemanticPromptStart && e.PromptKind == libghostty.PromptPrimary {
			s.endStatus("prompt")
		}
	})
	vt.SetEffectReset(func(*libghostty.Terminal) {
		s.titleBy, s.pwdBy = nil, nil
		s.evMu.Lock()
		if s.clearing != nil {
			s.queue(blockEvt{"program_status_removed", statusRemoved{IDs: s.clearing, Reason: "reset"}})
			s.clearing = nil
		}
		s.evMu.Unlock()
	})
}

// progressOf is a progress report as Rex sends it.
func progressOf(r libghostty.TerminalProgressReport) progressReport {
	states := map[libghostty.TerminalProgressState]string{libghostty.TerminalProgressStateSet: "set",
		libghostty.TerminalProgressStateIndeterminate: "indeterminate", libghostty.TerminalProgressStatePause: "pause",
		libghostty.TerminalProgressStateError: "error", libghostty.TerminalProgressStateRemove: "remove"}
	p := progressReport{State: states[r.State]}
	if r.Progress >= 0 {
		v := uint8(r.Progress)
		p.Progress = &v
	}
	return p
}

// program returns the program a block's options start: path its file,
// argv its arguments as it sees them, name what to call it, in dir with
// env, the block's own.
func (o BlockOptions) program(dir string, env []string) (path string, argv []string, name string, err error) {
	shell := func() string {
		if o.Shell != "" {
			return o.Shell
		}
		if sh, _ := lookup(env, "SHELL"); sh != "" {
			return sh
		}
		return "sh"
	}
	shellCommand := func(cmd []string) (string, []string, string, error) { return shellCommand(cmd, dir, env) }
	switch {
	case len(o.Command) > 0 && len(o.Args) > 0:
		return "", nil, "", apiErr(CodeBadRequest, "validating shell options: command and args are mutually exclusive")
	case o.Shell == "none":
		if len(o.Command) == 0 {
			return "", nil, "", apiErr(CodeBadRequest, "shell none starts command, and there is none")
		}
		path, argv, name, err = shellCommand(slices.Clone(o.Command))
		if err == nil && (o.Login == nil || *o.Login) && runtime.GOOS != "windows" {
			// shortcut: a login program is marked by its argv[0] alone; on macOS Rex runs it under /usr/bin/login, which then leads the terminal's foreground, until the server finds a foreground's directory and name past a wrapper.
			argv[0] = "-" + filepath.Base(argv[0])
		}
		return path, argv, name, err
	case len(o.Args) > 0:
		return shellCommand(append([]string{shell()}, o.Args...))
	case len(o.Command) > 0 && runtime.GOOS != "windows":
		// The shell reads its startup files, then becomes the program.
		args := []string{shell()}
		if filepath.Base(args[0]) == "nu" {
			return nuCommand(args[0], o, dir, env)
		}
		if o.Login == nil || *o.Login {
			args = append(args, "-l")
		}
		if o.Interactive {
			args = append(args, "-i")
		}
		if filepath.Base(args[0]) == "fish" {
			path, argv, _, err = shellCommand(append(append(args, "-c", `exec "$@"`, "rex"), o.Command...))
		} else {
			// The program is set as the arguments after the startup files run, which may themselves set --.
			set := make([]string, len(o.Command))
			for i, w := range o.Command {
				set[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
			}
			// As Rex does, with each name a backslash keeps from an alias, and exec given no option or modifier of zsh's to read in the program's name.
			run := `\exec -- "$@"`
			if filepath.Base(args[0]) == "zsh" {
				run = `\builtin \unsetopt posix_builtins; \exec \command -- "$@"`
			}
			path, argv, _, err = shellCommand(append(args, "-c", `\builtin \set -- `+strings.Join(set, " ")+"; "+run, "rex"))
		}
		return path, argv, filepath.Base(o.Command[0]), err
	case len(o.Command) > 0:
		// On Windows a command starts itself, not through the shell, as in Rex.
		return shellCommand(o.Command)
	case o.Shell == "":
		return defaultCommand(dir, env)
	}
	path, argv, name, err = shellCommand([]string{o.Shell})
	if err == nil && (o.Login == nil || *o.Login) && runtime.GOOS != "windows" {
		argv[0] = "-" + filepath.Base(o.Shell) // a login shell, as terminal apps start it
	}
	return path, argv, name, err
}

// nuTrampoline runs its arguments as a program, each after a byte that
// keeps nushell from reading it as a flag or a value, true or null say:
// nushell has no "$@".
const nuTrampoline = `def --wrapped main [_, p: string, ...a: string] { exec ($p | str substring --utf-8-bytes 1..) ...($a | str substring --utf-8-bytes 1..) }`

// nuTrampolines holds, by nushell's path, whether it runs nuTrampoline,
// probed once as Rex does: an older nushell runs no main for --commands.
var nuTrampolines sync.Map

// nuCommand returns the program o's command runs through the nushell sh,
// started directly when sh does not run nuTrampoline, as in Rex.
func nuCommand(sh string, o BlockOptions, dir string, env []string) (path string, argv []string, name string, err error) {
	if sh, err = lookPath(sh, dir, env); err != nil {
		return "", nil, "", err
	}
	runs, probed := nuTrampolines.Load(sh)
	if !probed {
		// A nushell that hangs fails the probe rather than holding up the block.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, sh, "--no-config-file", "--no-std-lib", "--commands", nuTrampoline, "--", "x/bin/echo", "xrex-nu-probe", "x*").Output()
		cancel()
		runs = err == nil && string(out) == "rex-nu-probe *\n"
		nuTrampolines.Store(sh, runs)
	}
	if !runs.(bool) {
		log.Printf("rex: %s runs no trampoline, starting %s directly", sh, o.Command[0])
		return shellCommand(o.Command, dir, env)
	}
	args := []string{sh}
	if o.Login == nil || *o.Login {
		args = append(args, "--login")
	}
	args = append(args, "--commands", nuTrampoline, "--")
	for _, w := range o.Command {
		args = append(args, "x"+w)
	}
	path, argv, _, err = shellCommand(args, dir, env)
	return path, argv, filepath.Base(o.Command[0]), err
}

// shellCommand returns the program cmd runs in dir with env, and what to
// call it. As in Rex, a program given by a bare name sees the path it was
// found at as its name.
func shellCommand(cmd []string, dir string, env []string) (path string, argv []string, name string, err error) {
	path, err = lookPath(cmd[0], dir, env)
	if err != nil {
		return "", nil, "", err
	}
	argv = cmd
	if filepath.Base(cmd[0]) == cmd[0] {
		argv = append([]string{path}, cmd[1:]...)
	}
	return path, argv, exeName(cmd[0]), nil
}

// lookPath is the file that runs for the program name in dir with env: a
// bare name's is the one env's PATH finds, any other's is there from dir.
func lookPath(name, dir string, env []string) (string, error) {
	if name == "" || filepath.Base(name) == name {
		path, _ := lookup(env, "PATH")
		pathext, _ := lookup(env, "PATHEXT")
		for file := range environ.Find(name, path, pathext) {
			return file, nil
		}
		return "", fmt.Errorf("executable %q not found in PATH %q", name, path)
	}
	if !filepath.IsAbs(name) && filepath.VolumeName(name) == "" && !os.IsPathSeparator(name[0]) {
		name = filepath.Join(dir, name)
	}
	return exec.LookPath(name)
}

// newVT makes a terminal of the server's.
func newVT(cols, rows int) (*libghostty.Terminal, error) {
	t, err := libghostty.NewTerminal(libghostty.WithSize(uint16(cols), uint16(rows)),
		libghostty.WithMaxScrollbackBytes(scrollback), libghostty.WithContinuationMaxBytes(maxContinuation),
		// Rex's terminals cluster graphemes from the start, and answer
		// XTGETTCAP's TN with xterm-256color.
		libghostty.WithModeDefault(libghostty.NewMode(2027, false), true), libghostty.WithTerminfoName("xterm-256color"))
	if err != nil {
		return nil, err
	}
	if err := setKittyGraphics(t); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// foregroundRef names the process in the terminal's foreground, which a
// terminal UI's has none of.
func (s *block) foregroundRef() *processRef {
	if s.p == nil {
		return nil
	}
	pid := s.p.foreground()
	if pid <= 0 {
		return nil
	}
	// One that exited before its name was read is not told, as in Rex.
	name := inspect(pid).name
	if name == "" {
		return nil
	}
	return &processRef{PID: pid, Name: name}
}

// serverVars are what starts a Rex server tells it, and its test timers:
// the server's alone, so Rex's terminals never inherit them, though an
// option still sets them.
var serverVars = []string{"REX_SERVER_LOG_PATH", "REX_SERVER_READY_FD", "REX_SERVER_READY_PATH", "REX_SERVER_START_DEADLINE",
	"REX_SERVER_START_LOCK_FD", "REX_SERVER_START_LOCK_HELD", "REX_CGROUP_DELEGATED", "REX_TEST_IDLE_SUSPEND_TIMEOUT",
	"REX_TEST_KEEPALIVE_INTERVAL", "REX_TEST_KEEPALIVE_TIMEOUT", "REX_TEST_MAX_CLIENT_BACKLOG_BYTES", "REX_TEST_RECONNECT_GRACE",
	"REX_TEST_STALLED_CLIENT_TIMEOUT"}

// blockEnv is the environment of a block's program: the server's, with
// the options applied, then stripped of what another terminal set, then
// Rex's own variables. Windows's names are the same in any case, so there
// a variable keeps the spelling it was first set in, and setting it again
// in another, as PATH does Windows's Path, replaces its value.
func blockEnv(id string, o BlockOptions, shell, dir, sock, binDir, term string) []string {
	key := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	var keys []string // in the order first set
	names, vals := map[string]string{}, map[string]string{}
	set := func(k, v string) {
		if _, ok := vals[key(k)]; !ok {
			keys = append(keys, key(k))
			names[key(k)] = k
		}
		vals[key(k)] = v
	}
	unset := func(k string) {
		k = key(k)
		if _, ok := vals[k]; ok {
			delete(vals, k)
			keys = slices.DeleteFunc(keys, func(x string) bool { return x == k })
		}
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		set(k, v)
	}
	for _, kv := range systemEnv() {
		k, v, _ := strings.Cut(kv, "=")
		if _, ok := vals[key(k)]; !ok {
			set(k, v)
		}
	}
	// Before the options, so that an env option still sets or removes it, as in Rex.
	for _, k := range serverVars {
		unset(k)
	}
	if sock != "" {
		// A server listening on TCP alone passes on the REX_SERVER it was started with, as Rex's does.
		set("REX_SERVER", Endpoint(sock))
	}
	if o.agentSock != "" {
		set("SSH_AUTH_SOCK", o.agentSock)
	}
	for _, k := range slices.Sorted(maps.Keys(o.Env)) {
		if v := o.Env[k]; v != nil {
			set(k, *v)
		} else {
			unset(k)
		}
	}
	if len(o.PathPrepend) > 0 {
		set("PATH", strings.Join(append(slices.Clone(o.PathPrepend), vals["PATH"]), string(os.PathListSeparator)))
	}
	// Stripped after the options, so that no option can set them.
	for _, k := range slices.Clone(keys) {
		switch k {
		case "TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION", "TERM_SESSION_ID", "TMUX", "TMUX_PANE", "STY",
			"TERMINFO", "LC_TERMINAL", "LC_TERMINAL_VERSION", "WINDOWID", "COLUMNS", "LINES", "SHLVL", "OLDPWD", "_", programresume.TokenVar,
			// No Rex terminal gets REX_SESSION, and REX_BIN_DIR names GoRex's
			// own CLI or none; Rex's other variables are passed on, as Rex's.
			"REX_SESSION", "REX_BIN_DIR":
			unset(k)
			continue
		}
		for _, prefix := range []string{"ITERM_", "GHOSTTY_", "KITTY_", "VSCODE_", "WEZTERM_", "ALACRITTY_", "GOREX_", "MYGO_"} {
			if strings.HasPrefix(k, prefix) {
				unset(k)
				break
			}
		}
	}
	if lang := defaultLang(); lang != "" && vals["LANG"] == "" && vals["LC_ALL"] == "" && vals["LC_CTYPE"] == "" {
		set("LANG", lang)
	}
	set("TERM", term)
	set("COLORTERM", "truecolor")
	set("TERM_PROGRAM", "rex")
	set("TERM_PROGRAM_VERSION", Version)
	set("REX_BLOCK", id)
	if binDir != "" {
		set("REX_BIN_DIR", binDir)
		set("PATH", binDir+string(os.PathListSeparator)+vals["PATH"])
	}
	if vals["BROWSER"] == "" && os.Getenv("REX_BROWSER") != "off" && binDir != "" {
		if _, err := exec.LookPath(filepath.Join(binDir, "rex-open")); err == nil {
			set("BROWSER", "rex-open")
		}
	}
	set("PWD", dir)
	if runtime.GOOS != "windows" {
		set("SHELL", shell)
	}
	env := make([]string, len(keys))
	for i, k := range keys {
		env[i] = names[k] + "=" + vals[k]
	}
	return env
}

// read gives the terminal and the streams what the program prints, until
// the pseudo-terminal closes or the program goes.
func (s *block) read() {
	buf := make([]byte, 64<<10)
	for {
		n, err := s.p.read(buf)
		if n > 0 {
			s.draw(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// draw gives the terminal and the streams what the block's program or its
// terminal UI printed. Neither scanResume, the rewriter nor the streams keep
// p: each copies what it holds past the call.
func (s *block) draw(p []byte) {
	s.active.Store(time.Now().UnixNano())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.scanResume(p)
	for _, seg := range s.kitty.rewrite(p) {
		if seg.out == nil {
			s.feed(seg.vt)
		} else {
			s.feedApart(seg.vt, seg.out)
		}
	}
}

// feed gives the terminal and the streams what the program printed.
// While messages are held, it stops where the terminal reaches ground,
// between the program's escape sequences and characters, and sends them
// there.
func (s *block) feed(p []byte) {
	for len(p) > 0 && s.holding {
		stop, err := s.vt.VTWriteUntil(p, libghostty.TerminalBoundaryGround)
		if err != nil {
			panic(err) // only a boundary libghostty lacks fails
		}
		for st := range s.streams {
			st.push(p[:stop.Consumed])
		}
		p = p[stop.Consumed:]
		if stop.Reached != 0 {
			s.release()
		}
	}
	if len(p) > 0 {
		s.vt.VTWrite(p)
		for st := range s.streams {
			st.push(p)
		}
	}
	s.evMu.Lock()
	s.flushClearing()
	s.evMu.Unlock()
}

// feedApart gives the terminal vt and the streams out, one whole Kitty
// graphics command each (kittyRewriter), after which the terminal is at
// ground.
func (s *block) feedApart(vt, out []byte) {
	s.vt.VTWrite(vt)
	for st := range s.streams {
		st.push(out)
	}
	if s.holding {
		s.release()
	}
	s.evMu.Lock()
	s.flushClearing()
	s.evMu.Unlock()
}

// inject gives the terminal and its streams sequences of the server's
// own where the terminal is at ground, now or once the program's output
// reaches it.
// shortcut: a stream opened while sequences are held starts from a snapshot without them and never gets them; until a clear lands in the middle of a program's escape sequence while a window attaches.
func (s *block) inject(p []byte) {
	if s.atGround() {
		s.vt.VTWrite(p)
		for st := range s.streams {
			st.push(p)
		}
		return
	}
	s.heldVT = append(s.heldVT, p...)
	for st := range s.streams {
		st.held = append(st.held, p...)
	}
	s.holding = true
}

// release gives the terminal what it holds and the streams the
// messages they hold.
func (s *block) release() {
	if len(s.heldVT) > 0 && !s.closed {
		s.vt.VTWrite(s.heldVT)
	}
	s.heldVT = nil
	for st := range s.streams {
		st.push(st.held)
		st.held = nil
	}
	s.holding = false
}

// atGround reports whether a message may go into the streams now: the
// terminal is between the program's sequences, or the program is gone.
func (s *block) atGround() bool {
	if s.exited {
		return true
	}
	ground, err := s.vt.VTGround()
	if err != nil {
		panic(err) // libghostty always has this
	}
	return ground
}

// input types p into the program, unless it has exited.
func (s *block) input(p []byte) {
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if exited {
		return
	}
	s.active.Store(time.Now().UnixNano())
	if s.tui != nil {
		s.tui.input(p)
	} else {
		s.p.write(p)
	}
}

// resize sizes the terminal in cells and its cells in pixels, cellW 0
// keeping the cells' size, and reports whether anything changed.
func (s *block) resize(cols, rows, cellW, cellH int) bool {
	s.mu.Lock()
	if cellW == 0 {
		cellW, cellH = s.cellW, s.cellH
	}
	cells := cols != s.cols || rows != s.rows
	changed := cells || cellW != s.cellW || cellH != s.cellH
	s.cols, s.rows, s.cellW, s.cellH = cols, rows, cellW, cellH
	if changed && !s.closed {
		if err := s.vt.Resize(uint16(cols), uint16(rows), uint32(cellW), uint32(cellH)); err != nil {
			panic(err) // the API checked the size
		}
		for st := range s.streams {
			st.message(s.resizeMsg())
		}
		// Only the last of a burst of resizes resyncs.
		if s.resync == nil {
			s.resync = time.AfterFunc(resyncDelay, s.resyncScreen)
		} else {
			s.resync.Reset(resyncDelay)
		}
	}
	exited := s.exited
	s.mu.Unlock()
	if s.p != nil && cells && !exited {
		s.p.resize(cols, rows)
	}
	return changed
}

// resyncDelay is how long after the last resize a full-screen program's
// screen is sent again.
const resyncDelay = 150 * time.Millisecond

// resyncScreen sends the streams a full-screen program's screen again.
// A window resizes its own terminal as it draws while the program's
// output for the old size is still on its way, and a full-screen program,
// redrawing only what changed, can leave that screen garbled; a shell's
// scrollback reflows alike on both sides and needs nothing.
func (s *block) resyncScreen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.streams) == 0 {
		return
	}
	if screen, err := s.vt.ActiveScreen(); err != nil || screen != libghostty.ScreenAlternate {
		return
	}
	msg := append([]byte("\x1b[?1049h\x1b[H\x1b[2J"), formatVT(s.vt)...)
	for st := range s.streams {
		st.insert(msg)
	}
}

// applySize sizes the terminal as a client asked, owner being the
// block's owner then, and tells the session the size the client's is,
// by whom when who is set; without who, only when it changed.
func (s *block) applySize(sz termSize, owner, client string, who *principal) {
	s.mu.Lock()
	s.sizeOwner = owner
	s.mu.Unlock()
	if !s.resize(sz.cols, sz.rows, sz.cellW, sz.cellH) && who == nil {
		return
	}
	if s.tui != nil {
		s.tui.resize(s.uiSize())
	}
	s.mu.Lock()
	ev := sizeChanged{Columns: uint32(s.cols), Rows: uint32(s.rows), CellWidth: uint32(s.cellW), CellHeight: uint32(s.cellH), Owner: &client, Principal: who}
	s.mu.Unlock()
	s.send("size_changed", ev)
}

// resizeMsg is the stream's message of the block's size.
func (s *block) resizeMsg() resizeMsg {
	m := resizeMsg{Type: "resize", Cols: s.cols, Rows: s.rows, CellW: s.cellW, CellH: s.cellH}
	if s.sizeOwner != "" {
		owner := s.sizeOwner
		m.Owner = &owner
	}
	return m
}

// kill ends the block: a terminal's program is hung up, and killed if it
// outlives that by a second, which leaves the block to the server's watch
// to free once the program has gone.
func (s *block) kill() {
	switch {
	case s.tun != nil:
		s.tun.close()
		s.end()
		return
	case s.plug != nil:
		s.closePlugin()
		return
	case s.far != nil:
		s.far.close(s)
		return
	case s.walk != nil || s.fsDir != "" || s.creator == audio:
		select {
		case <-s.done:
		default:
			close(s.done)
		}
		s.end()
		return
	}
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if !exited {
		s.p.hangup()
	}
	select {
	case <-s.done:
		s.end()
	case <-time.After(time.Second):
		s.p.kill()
	}
}

// end frees a block whose program has exited, as the block closes: its
// streams end and its terminal goes.
func (s *block) end() {
	select {
	case <-s.done:
	default:
		panic("ending a block whose program runs")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.ended)
	for st := range s.streams {
		st.finish(4000, "block closed", true)
	}
	if s.vt == nil { // a tunnel's, onboarding, fs or audio block, a plugin's that draws nothing, or a host's
		return
	}
	if s.gesture != nil {
		s.gesture.Close(s.vt)
	}
	s.vt.Close()
	if s.p != nil {
		s.p.close()
	}
}

// keepsOpen reports whether a terminal stays open once its program
// exited, failing or not, after running for ran, as Rex decides: always
// when on_completion is false, otherwise only after a failure no longer
// than quick_exit_threshold_ms, so that its error stays to be read.
func (o *ExitOptions) keepsOpen(failed bool, ran time.Duration) bool {
	onCompletion, quick := true, uint32(250)
	if o != nil && o.OnCompletion != nil {
		onCompletion = *o.OnCompletion
	}
	if o != nil && o.QuickExitThreshold != nil {
		quick = *o.QuickExitThreshold
	}
	return !onCompletion || failed && ran <= time.Duration(quick)*time.Millisecond
}

// dir returns the working directory of the program in the foreground,
// or of the block's own when that cannot be read, and the size.
func (s *block) dir() (dir string, cols, rows int) {
	s.mu.Lock()
	cols, rows, exited := s.cols, s.rows, s.exited
	s.mu.Unlock()
	if exited {
		return "", cols, rows
	}
	if fg := s.p.foreground(); fg > 0 {
		dir = inspect(fg).dir
	}
	if dir == "" {
		dir = inspect(s.p.pid()).dir
	}
	return dir, cols, rows
}
