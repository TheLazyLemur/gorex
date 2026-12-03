//go:build darwin || linux || windows

package rex

import (
	"os"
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

func newBlock(id string, o BlockOptions) (*block, error) {
	path, argv, name, err := shellCommand(o.Command)
	if err != nil {
		return nil, err
	}
	cols, rows := o.Cols, o.Rows
	if cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	dir := o.Dir
	if dir == "" {
		dir, _ = os.UserHomeDir()
	}
	env := blockEnv(id, o.Env)
	p, err := startPTY(path, argv, dir, env, cols, rows)
	if err != nil {
		return nil, err
	}
	s := &block{
		id: id, shell: name, created: time.Now(), p: p, opts: o,
		streams: map[*stream]struct{}{},
		cols:    cols, rows: rows, cellW: 8, cellH: 16, done: make(chan struct{}),
	}
	// What the terminal would answer programs is dropped: the clients'
	// terminals answer them.
	vt, err := libghostty.NewTerminal(libghostty.WithSize(uint16(cols), uint16(rows)),
		libghostty.WithMaxScrollbackBytes(scrollback), libghostty.WithContinuationMaxBytes(maxContinuation),
		// Rex's terminals cluster graphemes from the start.
		libghostty.WithModeDefault(libghostty.NewMode(2027, false), true))
	if err == nil {
		err = vt.Resize(uint16(cols), uint16(rows), uint32(s.cellW), uint32(s.cellH))
	}
	if err != nil {
		p.hangup()
		return nil, err
	}
	s.vt = vt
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

// blockEnv returns the environment of a block's shell: the server's,
// without what other terminals set, and what terminal apps set.
func blockEnv(id string, extra []string) []string {
	var env []string
	hasLang := false
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case k == "TERM", k == "COLORTERM", k == "TERM_PROGRAM", k == "TERM_PROGRAM_VERSION",
			k == "TERM_SESSION_ID", k == "TMUX", k == "TMUX_PANE", k == "STY", k == "WINDOWID",
			k == "COLUMNS", k == "LINES", k == "SHLVL", k == "OLDPWD", k == "PWD", k == "_",
			strings.HasPrefix(k, "ITERM_"), strings.HasPrefix(k, "GHOSTTY_"), strings.HasPrefix(k, "KITTY_"),
			strings.HasPrefix(k, "VSCODE_"), strings.HasPrefix(k, "WEZTERM_"), strings.HasPrefix(k, "ALACRITTY_"),
			strings.HasPrefix(k, "GOREX_"), strings.HasPrefix(k, "MYGO_"):
			continue
		case k == "LANG" || k == "LC_ALL" || k == "LC_CTYPE":
			hasLang = true
		}
		env = append(env, kv)
	}
	env = append(env,
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"TERM_PROGRAM=GoRex",
		"TERM_PROGRAM_VERSION=0.1.0",
		"REX_BLOCK="+id,
	)
	if !hasLang {
		env = append(env, "LANG=en_US.UTF-8")
	}
	return append(env, extra...)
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

// release sends the streams the messages they hold.
func (s *block) release() {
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

// resize sets the size of the terminal and reports whether it changed.
func (s *block) resize(cols, rows int) bool {
	s.mu.Lock()
	changed := cols != s.cols || rows != s.rows
	s.cols, s.rows = cols, rows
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
	if changed && !exited {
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
	if sz.cellW > 0 {
		s.cellW, s.cellH = sz.cellW, sz.cellH
	}
	s.sizeOwner = owner
	s.mu.Unlock()
	s.resize(sz.cols, sz.rows)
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
