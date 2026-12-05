//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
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

// block is a terminal block: pseudo-terminal of the server and its shell.
type block struct {
	id string
	// creator made the block, from flavor.
	creator *blockCreator
	flavor  string
	shell   string
	created time.Time
	p       *pty
	// opts are the options it started with, to start it again.
	opts BlockOptions
	// fontSize is the size of its text, 0 for each client's setting;
	// the server's lock guards it.
	fontSize float64

	mu sync.Mutex
	// vt is the block's screen, kept by libghostty as Rex keeps it: a
	// stream starts with a snapshot of it. It outlives the program, and
	// is closed, as closed then says, once the block closes. holding is
	// set while a stream holds messages for the next time vt is at ground.
	vt      *libghostty.Terminal
	holding bool
	heldVT  []byte
	kitty   kittyRewriter
	streams map[*stream]struct{}
	resync  *time.Timer
	closed  bool
	// exited is set once the program exits, with its code and why; keep
	// is then set when its exit leaves the block open, by its exit
	// options.
	exited     bool
	keep       bool
	code       int
	why        string
	cols, rows int
	// cellW and cellH are a cell's size in pixels, Rex's 8 by 16 until a
	// client gives one; sizeOwner is the block's owner when its size was
	// set.
	cellW, cellH int
	sizeOwner    string
	// done is closed once the program exits, and ended once the block
	// closes after it.
	done, ended chan struct{}
	// titleBy and pwdBy are the processes that set the title and
	// reported the directory; results and copies keep format's results
	// and what programs copied, to read in parts.
	titleBy, pwdBy  *processRef
	results, copies *blobs
	// status holds the records programs reported with OSC 7501, by id.
	status map[string]*statusRecord
	// token signs the OSC 7577 reports of the terminal's programs, empty
	// when the server keeps no sessions to resume; resume are their
	// records, newest first, and resumeSent the list the last event told.
	// resumeSeq is a report read so far, resumeTail what may start one,
	// fgChain the foreground and its parents as the watch saw them last,
	// and rules the server's trust rules.
	token      string
	resume     []*resumeRecord
	resumeSent string
	// detectTried is the foreground process no detect rule named, the
	// last the server looked at, so that it looks again only when the
	// foreground, the program it runs or the rules change.
	detectTried int
	// fgSince is when the foreground process the watch saw last began
	// to lead the terminal.
	fgSince               time.Time
	resumeSeq, resumeTail []byte
	fgChain               []int
	rules                 *atomic.Pointer[ruleSet]
	// theme is the terminal's colours; themes, the server's, under its
	// lock, the colours each client asked for.
	theme  Theme
	themes map[*ctrl]Theme
	// pressed is set while a mouse button is down, and unfocused once
	// a focus event took the focus away.
	pressed, unfocused bool
	// gesture makes the selection with the mouse: selecting while the
	// left button that started it is down, selected the text it holds,
	// pressAt the row and column of the press, and clicked the link
	// there.
	gesture   *libghostty.SelectionGesture
	selecting bool
	selected  []byte
	pressAt   [2]int
	clicked   string

	// owner is the client whose size the terminal takes, line the
	// clients that claimed it, the latest last, and desired the size each
	// client asked for. lostBy is the owner whose connection dropped,
	// which gets the block back as it reconnects while lostTo still owns
	// it. They are the server's, under its lock.
	owner          *ctrl
	line           []claim
	desired        map[*ctrl]termSize
	lostBy, lostTo *ctrl

	// events wait for the server's watch of the block, which wake wakes,
	// to send them; evMu guards them, under b.mu or not. procGen and
	// procLast are what the last process_changed said, and procGone
	// whether the last poll found the foreground exited, the watch's alone.
	evMu   sync.Mutex
	events []blockEvt
	// clearing are the records a clear of every record removed, until
	// what follows tells whether a full reset did it.
	clearing []string
	held     map[string]*held
	wake     chan struct{}
	procGen  uint64
	procLast string
	procGone bool
	// reprocess asks the watch for a process_changed, as a client starts
	// receiving the terminal's output.
	reprocess atomic.Bool
	// pipes are the byte streams tickets were issued for, by reference,
	// and uploads the batches of files being uploaded, by ID; b.mu guards
	// them.
	pipes   map[string]pipe
	uploads map[string]*uploadBatch
	// tun is a tunnel block's state, nil for a terminal, which has p and
	// vt; lastOwner, the server's, is the client that owned it last.
	tun       *tun
	lastOwner string
	// walk is an onboarding block's state; it runs no program either.
	walk *walkthrough
}

func newBlock(id string, o BlockOptions, sock, binDir, term string) (*block, error) {
	path, argv, name, err := o.program()
	if err != nil {
		return nil, err
	}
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
	// As Rex's: home, for a folder the server may not enter, as well as
	// one that is not there.
	if dir == "" || !canEnter(dir) {
		dir, _ = os.UserHomeDir()
	}
	// SHELL is the account's login shell whatever the block runs, as in Rex.
	shell := path
	if o.Shell != "" || len(o.Args) > 0 || len(o.Command) > 0 {
		shell = loginShell()
	}
	env := blockEnv(id, o, shell, dir, sock, binDir, term)
	if o.token != "" {
		env = append(env, programresume.TokenVar+"="+o.token)
	}
	if j := o.job; j != nil {
		kind := shellKind(path)
		if a, e, err := j.prepare(kind, slices.Clone(argv), env); err != nil {
			log.Printf("rex: not resuming %s in block %s, starting a shell: %v (shell %s)", j.program, id, err, kind)
		} else {
			argv, env = a, e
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
		cols: cols, rows: rows, cellW: cellW, cellH: cellH, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1),
	}
	vt, err := newVT(cols, rows)
	if err == nil {
		err = vt.Resize(uint16(cols), uint16(rows), uint32(s.cellW), uint32(s.cellH))
	}
	if err == nil {
		if err = o.Theme.check(); err != nil {
			err = apiErr(CodeInternal, "creating terminal: setting terminal default colors: %v", err)
		}
	}
	if err != nil {
		p.hangup()
		return nil, err
	}
	s.vt, s.theme = vt, o.Theme
	s.applyTheme()
	// The callbacks run as the terminal reads output, under s.mu.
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
		s.send("progress_report", progressOf(r))
	})
	vt.SetEffectClipboardWrite(func(_ *libghostty.Terminal, w libghostty.ClipboardWrite) libghostty.ClipboardWriteReply {
		for _, c := range w.Contents {
			if strings.HasPrefix(c.MIME, "text/plain") {
				// An empty copy clears the clipboard, which Rex does not tell.
				// A copy the throttle skips is not kept, as in Rex.
				if data := c.Data; len(data) > 0 {
					s.send("clipboard_written", func() any { return copiedPayload(data, s.copies.keep(data), nil) })
				}
				break
			}
		}
		return libghostty.ClipboardWriteReply{Result: libghostty.ClipboardWriteSuccess}
	})
	vt.SetEffectProgramStatus(func(_ *libghostty.Terminal, r libghostty.ProgramStatus) { s.reportStatus(r) })
	// The server answers the programs' queries, as Rex's does, so that no
	// client's terminal needs to: in order, and not under s.mu, as a
	// program that does not read would hold it. One that leaves a queue
	// of answers unread loses the later ones.
	replies := make(chan []byte, 64)
	go func() {
		for {
			select {
			case data := <-replies:
				p.write(data)
			case <-s.done:
				return
			}
		}
	}()
	vt.SetEffectWritePty(func(_ *libghostty.Terminal, data []byte) {
		select {
		case replies <- bytes.Clone(data):
		default:
		}
	})
	// As Rex's, the terminal names itself rex, and has 8 by 16 pixel cells
	// until a client tells their size.
	vt.SetEffectXtversion(func(*libghostty.Terminal) string { return "rex " + Version })
	vt.SetEffectSize(func(t *libghostty.Terminal) (libghostty.SizeReportSize, bool) {
		cols, _ := t.Cols()
		rows, _ := t.Rows()
		return libghostty.SizeReportSize{Rows: rows, Columns: cols, CellWidth: uint32(s.cellW), CellHeight: uint32(s.cellH)}, true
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
	read := make(chan struct{})
	go func() {
		s.read()
		close(read)
	}()
	go func() {
		code, why := p.wait()
		// On macOS Rex runs a login program under /usr/bin/login, which
		// hides its exit status, so any quick exit of one counts as failing.
		failed := code != 0 || runtime.GOOS == "darwin" && strings.HasPrefix(argv[0], "-")
		keep := o.Exit.keepsOpen(failed, time.Since(s.created))
		// What it printed last is still to read; then hang up whatever
		// else holds the terminal, as terminal apps do.
		select {
		case <-read:
		case <-time.After(150 * time.Millisecond):
			p.close()
			<-read
		}
		s.mu.Lock()
		// Nothing more will reach ground, so held messages go now, before
		// the last one. The streams stay open, as the block may.
		s.exited, s.keep, s.code, s.why = true, keep, code, why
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
// argv its arguments as it sees them, name what to call it.
func (o BlockOptions) program() (path string, argv []string, name string, err error) {
	// Looked up only where it is used: reading the account's takes a while.
	shell := func() string {
		if o.Shell != "" {
			return o.Shell
		}
		if sh := loginShell(); sh != "" {
			return sh
		}
		return "sh"
	}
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
		if o.Login == nil || *o.Login {
			args = append(args, "-l")
		}
		if o.Interactive {
			args = append(args, "-i")
		}
		path, argv, _, err = shellCommand(append(append(args, "-c", `exec "$@"`, "rex"), o.Command...))
		return path, argv, filepath.Base(o.Command[0]), err
	case len(o.Command) > 0:
		// shortcut: on Windows a command starts itself, not through the shell; until a Windows user needs the shell's startup files.
		return shellCommand(o.Command)
	case o.Shell == "":
		return shellCommand(nil)
	}
	path, argv, name, err = shellCommand([]string{o.Shell})
	if err == nil && (o.Login == nil || *o.Login) && runtime.GOOS != "windows" {
		argv[0] = "-" + filepath.Base(o.Shell) // a login shell, as terminal apps start it
	}
	return path, argv, name, err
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

// foregroundRef names the process in the terminal's foreground.
func (s *block) foregroundRef() *processRef {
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

// blockEnv returns the environment of a block's program: the server's
// with the options' changes, without what other terminals set, and what
// terminal apps set, as Rex sets them, TERM term, binDir first on PATH
// when there is one.
func blockEnv(id string, o BlockOptions, shell, dir, sock, binDir, term string) []string {
	vars := map[string]string{}
	var order []string
	set := func(k, v string) {
		if _, ok := vars[k]; !ok {
			order = append(order, k)
		}
		vars[k] = v
	}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		set(k, v)
	}
	// As Rex's on Linux: what /etc/environment sets and the server lacks.
	for _, kv := range systemEnv() {
		k, v, _ := strings.Cut(kv, "=")
		if _, ok := vars[k]; !ok {
			set(k, v)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(o.Env)) {
		if v := o.Env[k]; v != nil {
			set(k, *v)
		} else {
			delete(vars, k)
		}
	}
	if len(o.PathPrepend) > 0 {
		set("PATH", strings.Join(append(slices.Clone(o.PathPrepend), vars["PATH"]), string(os.PathListSeparator)))
	}
	for k := range vars {
		switch {
		case k == "TERM", k == "COLORTERM", k == "TERM_PROGRAM", k == "TERM_PROGRAM_VERSION",
			k == "TERM_SESSION_ID", k == "TMUX", k == "TMUX_PANE", k == "STY", k == "WINDOWID",
			k == "COLUMNS", k == "LINES", k == "SHLVL", k == "OLDPWD", k == "_",
			strings.HasPrefix(k, "ITERM_"), strings.HasPrefix(k, "GHOSTTY_"), strings.HasPrefix(k, "KITTY_"),
			strings.HasPrefix(k, "VSCODE_"), strings.HasPrefix(k, "WEZTERM_"), strings.HasPrefix(k, "ALACRITTY_"),
			strings.HasPrefix(k, "GOREX_"), strings.HasPrefix(k, "MYGO_"), strings.HasPrefix(k, "REX_"),
			k == programresume.TokenVar:
			delete(vars, k)
		}
	}
	if lang := defaultLang(); lang != "" && vars["LANG"] == "" && vars["LC_ALL"] == "" && vars["LC_CTYPE"] == "" {
		set("LANG", lang)
	}
	set("TERM", term)
	set("COLORTERM", "truecolor")
	set("TERM_PROGRAM", "rex")
	set("TERM_PROGRAM_VERSION", Version)
	set("REX_BLOCK", id)
	set("REX_SERVER", Endpoint(sock))
	if binDir != "" {
		set("REX_BIN_DIR", binDir)
		set("PATH", binDir+string(os.PathListSeparator)+vars["PATH"])
	}
	// As in Rex, programs open links on the client's machine through
	// rex-open, unless BROWSER is set already or the server's REX_BROWSER
	// is off. A Rex whose CLI has no rex-open beside it sets none.
	if vars["BROWSER"] == "" && os.Getenv("REX_BROWSER") != "off" && binDir != "" {
		if _, err := exec.LookPath(filepath.Join(binDir, "rex-open")); err == nil {
			set("BROWSER", "rex-open")
		}
	}
	set("PWD", dir)
	if runtime.GOOS != "windows" {
		set("SHELL", shell)
	}
	var env []string
	for _, k := range order {
		if v, ok := vars[k]; ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (s *block) read() {
	buf := make([]byte, 64<<10)
	for {
		n, err := s.p.read(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			s.mu.Lock()
			s.scanResume(data)
			for _, seg := range s.kitty.rewrite(data) {
				if seg.out == nil {
					s.feed(seg.vt)
				} else {
					s.feedApart(seg.vt, seg.out)
				}
			}
			s.mu.Unlock()
		}
		if err != nil {
			return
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

func (s *block) input(p []byte) {
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if !exited {
		s.p.write(p)
	}
}

// resize sets the size of the terminal, in cells and of its cells in
// pixels, cellW and cellH 0 keeping its cells' size, and reports whether
// it changed.
func (s *block) resize(cols, rows, cellW, cellH int) bool {
	s.mu.Lock()
	if cellW == 0 {
		cellW, cellH = s.cellW, s.cellH
	}
	cells := cols != s.cols || rows != s.rows
	changed := cells || cellW != s.cellW || cellH != s.cellH
	s.cols, s.rows, s.cellW, s.cellH = cols, rows, cellW, cellH
	exited := s.exited
	if changed && !s.closed {
		if err := s.vt.Resize(uint16(cols), uint16(rows), uint32(s.cellW), uint32(s.cellH)); err != nil {
			panic(err) // the API checked the size
		}
		for st := range s.streams {
			st.message(s.resizeMsg())
		}
		// Once the program drew its screen at the new size, the windows
		// get it again.
		if s.resync == nil {
			s.resync = time.AfterFunc(resyncDelay, s.resyncScreen)
		} else {
			s.resync.Reset(resyncDelay)
		}
	}
	s.mu.Unlock()
	if cells && !exited {
		s.p.resize(cols, rows)
	}
	return changed
}

// resyncDelay is how long after the last resize the screen of a
// full-screen program is sent again.
const resyncDelay = 150 * time.Millisecond

// resyncScreen sends the windows the screen of a full-screen program as
// the block has it. A window resizes its terminal as it draws, and the
// block as the request reaches it, while the program's output is on its
// way: what the program drew for one size may land in a screen of
// another, which full-screen programs, redrawing only what changed, do
// not mend. Shells' scrollback reflows alike in both and needs nothing.
func (s *block) resyncScreen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.streams) == 0 {
		return
	}
	if screen, _ := s.vt.ActiveScreen(); screen != libghostty.ScreenAlternate {
		return
	}
	// Clear the alternate screen the window shows, then draw it anew.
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

// kill hangs up the block, which ends its programs within a second, and
// waits a little for it to end, then frees it; one that takes longer is
// freed by its watch.
func (s *block) kill() {
	if s.tun != nil {
		s.tun.close()
		s.end()
		return
	}
	if s.walk != nil {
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
	if s.p == nil { // a tunnel's or onboarding block's
		return
	}
	if s.gesture != nil {
		s.gesture.Close(s.vt)
	}
	s.vt.Close()
	s.p.close()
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
// or of the shell when that cannot be read, and the block's size.
func (s *block) dir() (dir string, cols, rows int) {
	s.mu.Lock()
	cols, rows, exited := s.cols, s.rows, s.exited
	s.mu.Unlock()
	if exited {
		return "", cols, rows
	}
	pid := s.p.pid()
	if fg := s.p.foreground(); fg > 0 {
		dir = inspect(fg).dir
	}
	if dir == "" {
		dir = inspect(pid).dir
	}
	return dir, cols, rows
}
