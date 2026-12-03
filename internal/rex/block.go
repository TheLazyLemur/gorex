//go:build darwin || linux || windows

package rex

import (
	"bytes"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/plugins/terminal"
)

// scrollback is about how many bytes of output a block keeps above its
// screen, for the windows that attach to it.
const scrollback = 8 << 20

// block is a terminal block: pseudo-terminal of the server and its shell.
type block struct {
	id      string
	shell   string
	created time.Time
	p       *pty
	// opts are the options it started with, to start it again.
	opts BlockOptions

	mu sync.Mutex
	// vt is the block's screen, kept by the terminal emulator of the
	// app's terminals without a view: a window attaching gets a snapshot
	// of it at its size, as the block shows it now.
	vt         *terminal.Terminal
	vtIn       *io.PipeWriter
	streams    map[*stream]struct{}
	resync     *time.Timer
	exited     bool
	code       int
	cols, rows int
	// cellW and cellH are a cell's size in pixels, 0 when no client said;
	// sizeOwner is the block's owner when its size was set.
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
		cols:    cols, rows: rows, done: make(chan struct{}),
	}
	// The emulator's Conn reads nothing, and what it would answer programs
	// is dropped: the windows' terminals answer them.
	pr, pw := io.Pipe()
	vt, err := terminal.New(terminal.Options{Conn: discard{pr}, Scrollback: scrollback})
	if err != nil {
		p.hangup()
		return nil, err
	}
	vt.Resize(cols, rows)
	s.vt, s.vtIn = vt, pw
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
		s.exited, s.code = true, code
		// The block closes as its program exits.
		for st := range s.streams {
			st.message(exitMsg{Type: "child_exited", ExitCode: code})
			st.finish(4000, "block closed", true)
		}
		s.mu.Unlock()
		close(s.done)
		s.vtIn.Close()
		s.vt.Close()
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
			s.vt.Feed(data)
			// shortcut: Rex's messages go between reads, which may split a program's escape sequence; libghostty finds safe places in unit 8.
			for st := range s.streams {
				st.push(data)
			}
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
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
	if changed {
		s.vt.Resize(cols, rows)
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
	snap := s.vt.Snapshot()
	if !bytes.Contains(snap, []byte("\x1b[?1049h")) {
		return
	}
	// Clear the alternate screen the window shows, then draw it anew.
	msg := append([]byte("\x1b[?1049h\x1b[H\x1b[2J"), snap...)
	for st := range s.streams {
		st.push(msg)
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

// discard is the Conn of a block's emulator: it reads from a pipe that
// closes with the block, and drops what it writes.
type discard struct{ r *io.PipeReader }

func (d discard) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d discard) Write(p []byte) (int, error) { return len(p), nil }
func (d discard) Close() error                { return d.r.Close() }
