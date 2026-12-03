//go:build darwin || linux || windows

package rex

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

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
	id      string
	shell   string
	created time.Time
	p       *pty
	// opts are the options it started with, to start it again.
	opts BlockOptions

	mu sync.Mutex
	// vt is the block's screen, kept by libghostty as Rex keeps it: a
	// stream starts with a snapshot of it. It is closed once the program
	// exits. holding is set while a stream holds messages for the next
	// time vt is at ground.
	vt         *libghostty.Terminal
	holding    bool
	heldVT     []byte
	streams    map[*stream]struct{}
	resync     *time.Timer
	exited     bool
	code       int
	cols, rows int
	// cellW and cellH are a cell's size in pixels, Rex's 8 by 16 until a
	// client gives one; sizeOwner is the block's owner when its size was
	// set.
	cellW, cellH int
	sizeOwner    string
	done         chan struct{}
	// titleBy and pwdBy are the processes that set the title and
	// reported the directory; results and copies keep format's results
	// and what programs copied, to read in parts.
	titleBy, pwdBy  *processRef
	results, copies *blobs
	// theme is the terminal's colours; themes, the server's, under its
	// lock, the colours each client asked for.
	theme  Theme
	themes map[*ctrl]Theme
	// pressed is set while a mouse button is down, and unfocused once
	// a focus event took the focus away.
	pressed, unfocused bool

	// owner is the client whose size the terminal takes, line the
	// clients that claimed it, the latest last, and desired the size each
	// client asked for. lostBy is the owner whose connection dropped,
	// which gets the block back as it reconnects while lostTo still owns
	// it. They are the server's, under its lock.
	owner          *ctrl
	line           []claim
	desired        map[*ctrl]termSize
	lostBy, lostTo *ctrl
}

func newBlock(id string, o BlockOptions, sock string) (*block, error) {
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
	if st, err := os.Stat(dir); dir == "" || err != nil || !st.IsDir() {
		dir, _ = os.UserHomeDir()
	}
	shell := path
	if o.Shell == "none" || len(o.Args) > 0 || len(o.Command) > 0 {
		shell = userShell(o.Shell)
	}
	env := blockEnv(id, o, shell, dir, sock)
	p, err := startPTY(path, argv, dir, env, cols, rows)
	if err != nil {
		return nil, err
	}
	if o.InitialInput != "" {
		p.write([]byte(o.InitialInput))
	}
	s := &block{
		id: id, shell: name, created: time.Now(), p: p, opts: o,
		streams: map[*stream]struct{}{}, results: newBlobs(5 * time.Minute), copies: newBlobs(time.Minute),
		cols: cols, rows: rows, cellW: cellW, cellH: cellH, done: make(chan struct{}),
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
	vt.SetEffectTitleChanged(func(*libghostty.Terminal) { s.titleBy = s.foregroundRef() })
	vt.SetEffectPwdChanged(func(*libghostty.Terminal) { s.pwdBy = s.foregroundRef() })
	vt.SetEffectClipboardWrite(func(_ *libghostty.Terminal, w libghostty.ClipboardWrite) libghostty.ClipboardWriteReply {
		for _, c := range w.Contents {
			if strings.HasPrefix(c.MIME, "text/plain") {
				s.copies.keep(c.Data)
				break
			}
		}
		return libghostty.ClipboardWriteReply{Result: libghostty.ClipboardWriteSuccess}
	})
	vt.SetEffectReset(func(*libghostty.Terminal) { s.titleBy, s.pwdBy = nil, nil })
	read := make(chan struct{})
	go func() {
		s.read()
		close(read)
	}()
	go func() {
		code := p.wait()
		// What it printed last is still to read; then hang up whatever
		// else holds the terminal, as terminal apps do.
		select {
		case <-read:
		case <-time.After(150 * time.Millisecond):
			p.close()
			<-read
		}
		s.mu.Lock()
		// The block closes as its program exits. Nothing more will reach
		// ground, so held messages go now, before the last one.
		s.exited, s.code = true, code
		s.release()
		for st := range s.streams {
			st.message(exitMsg{Type: "child_exited", ExitCode: code})
			st.finish(4000, "block closed", true)
		}
		s.vt.Close()
		s.mu.Unlock()
		close(s.done)
	}()
	return s, nil
}

// program returns the program a block's options start: path its file,
// argv its arguments as it sees them, name what to call it.
func (o BlockOptions) program() (path string, argv []string, name string, err error) {
	shell := o.Shell
	for _, sh := range []string{os.Getenv("SHELL"), "sh"} {
		if shell == "" {
			shell = sh
		}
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
		return shellCommand(append([]string{shell}, o.Args...))
	case len(o.Command) > 0 && runtime.GOOS != "windows":
		// The shell reads its startup files, then becomes the program.
		args := []string{shell}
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
	path, argv, name, err = shellCommand([]string{shell})
	if err == nil && (o.Login == nil || *o.Login) && runtime.GOOS != "windows" {
		argv[0] = "-" + filepath.Base(shell) // a login shell, as terminal apps start it
	}
	return path, argv, name, err
}

// newVT makes a terminal of the server's: what it would answer programs
// is dropped, as the clients' terminals answer them.
func newVT(cols, rows int) (*libghostty.Terminal, error) {
	return libghostty.NewTerminal(libghostty.WithSize(uint16(cols), uint16(rows)),
		libghostty.WithMaxScrollbackBytes(scrollback), libghostty.WithContinuationMaxBytes(maxContinuation),
		// Rex's terminals cluster graphemes from the start.
		libghostty.WithModeDefault(libghostty.NewMode(2027, false), true))
}

// foregroundRef names the process in the terminal's foreground.
func (s *block) foregroundRef() *processRef {
	pid := s.p.foreground()
	if pid <= 0 {
		return nil
	}
	return &processRef{PID: pid, Name: inspect(pid).name}
}

// userShell returns the shell a block's SHELL names: the one its options
// name, else the user's.
func userShell(shell string) string {
	if shell != "" && shell != "none" {
		return shell
	}
	if sh := os.Getenv("SHELL"); sh != "" {
		return sh
	}
	path, _, _, _ := shellCommand(nil)
	return path
}

// blockEnv returns the environment of a block's program: the server's
// with the options' changes, without what other terminals set, and what
// terminal apps set, as Rex sets them.
func blockEnv(id string, o BlockOptions, shell, dir, sock string) []string {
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
			strings.HasPrefix(k, "GOREX_"), strings.HasPrefix(k, "MYGO_"), strings.HasPrefix(k, "REX_"):
			delete(vars, k)
		}
	}
	if vars["LANG"] == "" && vars["LC_ALL"] == "" && vars["LC_CTYPE"] == "" {
		set("LANG", "en_US.UTF-8")
	}
	set("TERM", "xterm-256color")
	set("COLORTERM", "truecolor")
	set("TERM_PROGRAM", "GoRex")
	set("TERM_PROGRAM_VERSION", Version)
	set("REX_BLOCK", id)
	set("REX_SERVER", endpoint(sock))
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
			s.feed(data)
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
	if len(s.heldVT) > 0 && !s.exited {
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
	if changed && !exited {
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
	if s.exited || len(s.streams) == 0 {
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
// block's owner then.
func (s *block) applySize(sz termSize, owner string) {
	s.mu.Lock()
	s.sizeOwner = owner
	s.mu.Unlock()
	s.resize(sz.cols, sz.rows, sz.cellW, sz.cellH)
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

// kill hangs up the block and waits a little for it to end.
func (s *block) kill() {
	s.mu.Lock()
	exited := s.exited
	s.mu.Unlock()
	if !exited {
		s.p.hangup()
	}
	select {
	case <-s.done:
	case <-time.After(time.Second):
		s.p.kill()
	}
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
