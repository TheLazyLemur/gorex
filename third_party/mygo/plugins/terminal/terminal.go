// Package terminal is a terminal for MyGo's native UI: a view that runs a
// shell, or any program, in a pseudo-terminal, with the terminal emulator
// of Ghostty, libghostty-vt, and draws it with package ui.
//
//	term, err := terminal.New(terminal.Options{})
//	...
//	mygo.NewWindow(mygo.WindowOptions{Title: "Terminal", Content: ui.View(func(c ui.Frame) {
//		terminal.View(c, term).Fill()
//	})})
//
// It does what terminals do: colors, styles and Unicode (wide characters,
// emoji, grapheme clusters), the scrollback with reflow on resize, the
// alternate screen of full-screen programs, the keyboard as legacy
// sequences or the Kitty keyboard protocol, mouse reporting, bracketed
// paste, focus reports, synchronized output, hyperlinks (OSC 8), titles,
// the working directory (OSC 7) and the clipboard (OSC 52). Selecting with
// the pointer copies as Ghostty does: a drag selects cells, a double click
// words and a triple click lines; Option (macOS) or Alt drags a rectangle.
//
// libghostty-vt is a native library loaded at run time, with no cgo: `mygo
// build` and `mygo dev` put the build this package binds into the app, and
// programs run without them, as with `go run` and `go test`, download it
// once into the user's cache. See LibraryPath.
package terminal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo/plugins/terminal/internal/pty"
	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// Options configure a terminal.
type Options struct {
	// Command is the program the terminal runs and its arguments. Empty
	// runs the user's shell as a login shell, as terminal apps do: $SHELL,
	// else /bin/zsh on macOS and /bin/sh elsewhere; PowerShell on Windows.
	Command []string
	// Dir is the working directory of the program: the user's home
	// directory when empty.
	Dir string
	// Env adds to the environment of the program, as "KEY=value". The
	// terminal sets TERM=xterm-256color and COLORTERM=truecolor, and LANG
	// to a UTF-8 locale when no locale is set, as when the app starts from
	// the Finder.
	Env []string
	// Conn connects the terminal to something other than a program, such
	// as a remote shell: what the terminal reads from it shows, and what
	// is typed is written to it. Command, Dir and Env are then ignored. A
	// Conn with a method Resize(cols, rows int) error is told the size.
	Conn io.ReadWriteCloser
	// NoAnswers keeps the terminal from answering programs' queries, of
	// the cursor's position, the device's attributes, colors and the
	// like, for a Conn whose other end answers them itself.
	NoAnswers bool

	// Font is the font of the text: the system's monospaced font at 13
	// DIPs when zero.
	Font Font
	// Theme sets the colors, and DarkTheme those in dark windows when set,
	// as Ghostty's theme = light:…,dark:… does (GhosttyTheme returns
	// Ghostty's themes). Without either, the terminal follows the window's
	// light or dark appearance, with LightTheme and DarkTheme.
	Theme, DarkTheme *Theme
	// Cursor is the shape of the cursor, which programs may change unless
	// ForceCursor, and NoBlink keeps it from blinking unless a program
	// asks it to. BlinkInterval is how long it shows, and hides, as it
	// blinks: 600 ms when zero.
	Cursor        CursorStyle
	NoBlink       bool
	BlinkInterval time.Duration
	ForceCursor   bool
	// Scrollback is about how many bytes of output the terminal keeps above
	// the screen: 10 MB when zero, none when negative.
	Scrollback int
	// OptionAsAlt makes Option on macOS, or only its left or right key,
	// the Alt key of programs (Meta), rather than the key that types
	// accented letters and symbols, as Ghostty's macos-option-as-alt.
	OptionAsAlt OptionAsAlt
	// Selection is how selecting text behaves and looks.
	Selection Selection
	// AnchorBottom puts the grid at the bottom of the view, the room left
	// over above it, rather than at the top.
	AnchorBottom bool
	// Transparent leaves the terminal's background undrawn, so that what
	// is under the view shows through, as the window's material or an
	// element's translucent background, as Ghostty's background-opacity
	// does: cells with a background color of their own still draw it.
	// Give the theme the background the view shows on, which the text
	// under a block cursor takes.
	Transparent bool
	// Contrast is the least contrast ratio text keeps with its
	// background, from 1 to 21, as Ghostty's minimum-contrast: text with
	// less draws in black or white, whichever reads better. 0 or 1 leaves
	// text as programs color it.
	Contrast float32
	// ThemePalette draws text programs color in RGB, or with colors 16 to
	// 255, in the nearest of the theme's 16 colors.
	ThemePalette bool
	// DisplayP3 takes the theme's colors, and those programs color text
	// and backgrounds with, from the palette or in RGB, as Display P3's
	// rather than sRGB's, as Ghostty's window-colorspace = display-p3: a
	// window drawing a wide gamut shows them more saturated, every other
	// the nearest sRGB color (ui.P3).
	DisplayP3 bool

	// OnTitle, OnExit, OnBell and OnNotify run on a goroutine of the
	// terminal when a program sets the title, when the program (or Conn)
	// ends, when it rings the bell, and when it asks for a desktop
	// notification (OSC 9, OSC 777). Calls to the terminal are safe in
	// them.
	OnTitle  func(title string)
	OnExit   func(code int)
	OnBell   func()
	OnNotify func(title, body string)

	// Input, when set, takes what is typed, pasted, clicked, scrolled and
	// focused in the terminal's views, and what Send and Paste send, as
	// events, in place of the bytes the terminal would write for them: it
	// sends them on, to be encoded where the program runs. It runs on the
	// goroutine of the input, the UI's for a view's, in the order of the
	// input, and must not call the terminal.
	Input func(Event)

	// UnsafePaste, when set, takes a paste that could run commands before
	// the user sees it, in place of pasting it: one with a line break, if
	// the program does not bracket pastes, or with the end of a bracket
	// (Ghostty's rule). It calls paste to paste it anyway. It runs on the
	// goroutine of the paste, the UI's for a view's.
	UnsafePaste func(text string, paste func())
	// OnPaste, when set, runs as a view pastes (Command+V, the Paste
	// menu, a middle click), before it reads the clipboard's text, on the
	// main thread, and reports whether it took the paste, as an app
	// pasting the clipboard's files does.
	OnPaste func() bool
	// OnClick takes a Command+click (Control+click elsewhere) on a link
	// or on text that may name a file, on the main thread, and reports
	// whether it took it; else the click selects. It is where the
	// terminal's links open: without it, a link opens with the system's
	// handler and paths are not looked for.
	OnClick func(Click) bool
	// LinkMenu adds items for the link or the paths under the pointer to
	// the context menu, before the terminal's own, on the main thread.
	LinkMenu func(m *ui.Menu, at Click)
}

// Click is what a Command+click, or the context menu, is on: the cell's
// hyperlink (OSC 8), else a URL printed there, else what its text may
// name as a file, longest first (PathsAt), for the app to look for.
type Click struct {
	URL      string
	Paths    []Path
	Row, Col int  // the cell's, in the viewport
	Shift    bool // Shift was held too
}

// Event is input for the program, as Options.Input takes it. Type is key,
// paste, mouse, wheel or focus: a key is Key, as Ghostty's key encoder
// takes it, text sent a key's Text with no key; a paste is Text; a mouse
// button pressed, released or moved is Mouse, Button (Ghostty's numbering)
// and Mods at the cell X, Y; a turn of the wheel a row up (Rows -1) or
// down with Mods at X, Y; the focus gained or lost Focused.
type Event struct {
	Type    string
	Key     KeyEvent
	Text    string
	Mouse   MouseAction
	Button  int
	Mods    Mods
	X, Y    int
	Rows    int
	Focused bool
}

// KeyEvent, Mods and MouseAction are Ghostty's, as Event carries them.
type (
	KeyEvent    = vt.KeyEvent
	Mods        = vt.Mods
	MouseAction = vt.MouseAction
)

// input hands an event to Options.Input, or writes b, its encoding.
func (t *Terminal) input(e Event, b []byte) {
	if t.opts.Input != nil {
		t.opts.Input(e)
		return
	}
	if len(b) > 0 {
		t.in.push(append([]byte(nil), b...))
	}
}

// CursorStyle is the shape of the cursor.
type CursorStyle int

const (
	CursorBlock CursorStyle = iota
	CursorBar
	CursorUnderline
)

// OptionAsAlt is which Option keys of macOS are programs' Alt key.
type OptionAsAlt int

const (
	OptionComposes OptionAsAlt = iota
	OptionAlt
	OptionLeftAlt
	OptionRightAlt
)

// alt reports whether Option, the right one when right, is Alt.
func (o OptionAsAlt) alt(right bool) bool {
	return o == OptionAlt || o == OptionLeftAlt && !right || o == OptionRightAlt && right
}

// Terminal is a terminal emulator and the program it runs. Its methods are
// safe from any goroutine.
type Terminal struct {
	opts Options
	in   inputQueue

	// mu guards the emulator, which the reader changes and frames read.
	mu   sync.Mutex
	term *vt.Terminal
	size gridSize
	// want is the size the view asks for, and screen the columns and rows
	// Conn's end has, when SetScreenSize gave them: size is the
	// emulator's, want's with screen's columns and rows.
	want    gridSize
	screen  [2]int
	events  events
	closed  bool
	clipOut []string // what programs copied, for the view to write
	// src is the program's pseudo-terminal, or Conn: nil until the
	// program starts, from launch, its options.
	src    io.ReadWriteCloser
	proc   *pty.PTY
	launch *pty.Options
	timer  *time.Timer // starts the program when no view does

	srcOnce sync.Once
	srcErr  error
	// connMu guards the size Conn is told, from a goroutine at a time.
	connMu   sync.Mutex
	connSize gridSize
	connBusy bool

	// rmu guards what frames draw from: the render state, which a
	// program's synchronized update (mode 2026) holds.
	rmu       sync.Mutex
	rs        *vt.RenderState
	held      bool
	heldSince time.Time

	draw atomic.Pointer[func()] // asks for a frame of the view
	// edge is the background a program painted along the screen's top
	// and bottom rows, as the view last drew them (EdgeBackground).
	edge     atomic.Pointer[ui.Color]
	done     chan struct{}
	doneOnce sync.Once
	code     atomic.Int64

	// curTheme is the view's theme, for the program's questions; t.mu
	// guards it. v is the view's state, on the main thread.
	curTheme *Theme
	v        *view
	// marks are the spans the app highlights, under t.mu.
	marks []Mark
	// images are what the view shows of the program's images; the view
	// reads them from the emulator, on the main thread.
	images images
}

// gridSize is the size of the screen in cells and of a cell in pixels.
type gridSize struct{ cols, rows, cellW, cellH int }

// events are what a program did while the reader wrote its output, for
// the callbacks, which run once the lock is released.
type events struct {
	title  bool
	bells  int
	notify [][2]string
}

// New makes a terminal running opts.Command, or connected to opts.Conn.
// The program starts once a view shows the terminal, at the size of the
// view, or half a second later at 80×24 when none does.
func New(opts Options) (*Terminal, error) {
	if err := Load(); err != nil {
		return nil, err
	}
	opts.Font.Features = append([]string(nil), opts.Font.Features...)
	t := &Terminal{opts: opts, done: make(chan struct{})}
	t.size = gridSize{80, 24, 8, 16}
	var err error
	effects := vt.Effects{
		Bell:         func() { t.events.bells++ },
		TitleChanged: func() { t.events.title = true },
		RenderHold:   t.renderHold,
		Clipboard: func(text string, primary bool) bool {
			if !primary {
				t.clipOut = append(t.clipOut, text)
				t.redraw()
			}
			return !primary
		},
		Size: func() (int, int, int, int) { return t.size.cols, t.size.rows, t.size.cellW, t.size.cellH },
		Dark: func() bool { return t.curTheme == nil || t.curTheme.dark() },
		Notify: func(title, body string) {
			t.events.notify = append(t.events.notify, [2]string{title, body})
		},
	}
	if !opts.NoAnswers {
		effects.WritePTY = func(p []byte) { t.in.push(append([]byte(nil), p...)) }
	}
	t.term, err = vt.NewTerminal(80, 24, effects)
	if err != nil {
		return nil, err
	}
	t.term.SetTerminfoName("xterm-256color")
	// Grapheme clusters take the cells of their width, as in Ghostty:
	// emoji with modifiers and joined emoji take two.
	t.term.SetModeDefault(vt.ModeGraphemes, true)
	switch {
	case opts.Scrollback < 0:
		t.term.SetScrollback(0)
	case opts.Scrollback > 0:
		t.term.SetScrollback(opts.Scrollback)
	default:
		t.term.SetScrollback(10 << 20)
	}
	t.term.SetDefaultCursor(vtCursor(opts.Cursor), !opts.NoBlink)
	if t.rs, err = vt.NewRenderState(); err != nil {
		t.term.Free()
		return nil, err
	}
	if opts.Conn != nil {
		t.src = opts.Conn
		t.run()
		return t, nil
	}
	path, args, err := command(opts.Command)
	if err != nil {
		t.rs.Free()
		t.term.Free()
		return nil, err
	}
	dir := opts.Dir
	if dir == "" {
		dir, _ = os.UserHomeDir()
	}
	t.launch = &pty.Options{Path: path, Args: args, Dir: dir, Env: environment(opts.Env)}
	if runtime.GOOS == "windows" {
		// ConPTY keeps a screen of its own, which a resize pulling rows
		// back from the scrollback would disagree with.
		t.term.SetResizePullBack(false)
	}
	// The program starts once a view knows the size of the screen, so
	// that it draws its first screen at that size; a terminal no view
	// shows starts after half a second, at 80×24.
	t.mu.Lock()
	t.timer = time.AfterFunc(500*time.Millisecond, func() {
		t.mu.Lock()
		o := t.launch
		t.launch = nil
		t.mu.Unlock()
		t.start(o)
	})
	t.mu.Unlock()
	return t, nil
}

// run reads the output and writes the input of the program, or Conn.
func (t *Terminal) run() {
	go t.read()
	go t.in.run(t.src)
}

// start starts the program of launch, which the caller took, in a
// pseudo-terminal of the screen's size.
func (t *Terminal) start(o *pty.Options) {
	if o == nil {
		return
	}
	t.mu.Lock()
	s := t.size
	t.mu.Unlock()
	o.Cols, o.Rows, o.Width, o.Height = s.cols, s.rows, s.cols*s.cellW, s.rows*s.cellH
	proc, err := pty.Start(*o)
	if err != nil {
		t.write([]byte("\x1b[31m" + err.Error() + "\x1b[0m"))
		t.code.Store(-1)
		t.finish()
		return
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		proc.Close()
		t.finish()
		return
	}
	t.proc, t.src = proc, proc
	if t.size != s {
		// Resized while it started.
		proc.Resize(t.size.cols, t.size.rows, t.size.cols*t.size.cellW, t.size.rows*t.size.cellH)
	}
	t.mu.Unlock()
	go func() {
		code, _ := proc.Wait()
		t.code.Store(int64(code))
		// What the program wrote before exiting is still to be read; then
		// hang up whatever else has the terminal, as terminal apps do.
		select {
		case <-t.done:
		case <-time.After(100 * time.Millisecond):
			proc.Close()
		}
	}()
	t.run()
}

// command returns the program to run and its arguments, with args[0] its
// name: the user's shell as a login shell ("-zsh") when cmd is empty.
func command(cmd []string) (path string, args []string, err error) {
	if len(cmd) > 0 {
		path, err = exec.LookPath(cmd[0])
		if err != nil {
			return "", nil, err
		}
		return path, cmd, nil
	}
	if runtime.GOOS == "windows" {
		for _, name := range []string{"pwsh.exe", "powershell.exe", os.Getenv("COMSPEC"), "cmd.exe"} {
			if p, err := exec.LookPath(name); name != "" && err == nil {
				return p, []string{name}, nil
			}
		}
		return "", nil, errors.New("terminal: no shell found")
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
		if runtime.GOOS == "darwin" {
			shell = "/bin/zsh"
		}
	}
	return shell, []string{"-" + filepath.Base(shell)}, nil
}

// environment returns the environment of the program: this process's with
// the terminal's variables and extra.
func environment(extra []string) []string {
	env := os.Environ()
	set := func(kv string) {
		k, _, _ := strings.Cut(kv, "=")
		for i, e := range env {
			if strings.HasPrefix(e, k+"=") {
				env[i] = kv
				return
			}
		}
		env = append(env, kv)
	}
	set("TERM=xterm-256color")
	set("COLORTERM=truecolor")
	if runtime.GOOS != "windows" && os.Getenv("LANG") == "" && os.Getenv("LC_ALL") == "" && os.Getenv("LC_CTYPE") == "" {
		set("LANG=en_US.UTF-8")
	}
	for _, kv := range extra {
		set(kv)
	}
	return env
}

// read processes the program's output until it ends.
func (t *Terminal) read() {
	buf := make([]byte, 64<<10)
	for {
		n, err := t.src.Read(buf)
		if n > 0 {
			t.write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	t.ended()
}

// write processes output, then runs the callbacks of what it did.
func (t *Terminal) write(p []byte) {
	t.mu.Lock()
	var ev events
	var title string
	if t.term != nil {
		t.term.Write(p)
		ev, t.events = t.events, events{}
		if ev.title {
			title = t.term.Title()
		}
	}
	t.mu.Unlock()
	t.fire(ev, title)
	t.redraw()
}

func (t *Terminal) fire(ev events, title string) {
	o := &t.opts
	if ev.title && o.OnTitle != nil {
		o.OnTitle(title)
	}
	for range ev.bells {
		if o.OnBell != nil {
			o.OnBell()
		}
	}
	for _, n := range ev.notify {
		if o.OnNotify != nil {
			o.OnNotify(n[0], n[1])
		}
	}
}

// ended marks the program ended, once its output did.
func (t *Terminal) ended() {
	t.closeSrc()
	if t.proc != nil {
		code, _ := t.proc.Wait()
		t.code.Store(int64(code))
	}
	t.mu.Lock()
	if t.term != nil && !t.closed {
		msg := "[Process exited]"
		if code := t.code.Load(); code != 0 {
			msg = fmt.Sprintf("[Process exited with code %d]", code)
		}
		if t.opts.Conn != nil {
			msg = "[Disconnected]"
		}
		if x, _ := t.term.Cursor(); x > 0 {
			msg = "\r\n" + msg
		}
		t.term.Write([]byte("\x1b[0;2m" + msg + "\x1b[0m"))
	}
	t.mu.Unlock()
	t.finish()
}

// finish closes Done and calls OnExit, once.
func (t *Terminal) finish() {
	t.doneOnce.Do(func() {
		close(t.done)
		t.in.close()
		if t.opts.OnExit != nil {
			t.opts.OnExit(int(t.code.Load()))
		}
		t.redraw()
	})
}

// Done is closed once the program exited (or Conn ended).
func (t *Terminal) Done() <-chan struct{} { return t.done }

// ExitCode returns the exit code of the program once it exited: 128 plus
// the signal's number for a program a signal killed, -1 for one that
// could not start.
func (t *Terminal) ExitCode() int { return int(t.code.Load()) }

// Title returns the title the program set (OSC 0, OSC 2).
func (t *Terminal) Title() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return ""
	}
	return t.term.Title()
}

// Dir returns the working directory the shell reported (OSC 7, which the
// shells of macOS report), or "".
func (t *Terminal) Dir() string {
	t.mu.Lock()
	pwd := ""
	if t.term != nil {
		pwd = t.term.Pwd()
	}
	t.mu.Unlock()
	return fileURLPath(pwd)
}

// SetFont changes the font, as Options.Font.
// set them, as for zooming.
func (t *Terminal) SetFont(f Font) {
	f.Features = append([]string(nil), f.Features...)
	t.mu.Lock()
	t.opts.Font = f
	t.mu.Unlock()
	t.redraw()
}

// Font is the terminal's font, as Options.Font or SetFont last gave it.
func (t *Terminal) Font() Font {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.opts.Font
}

// SetCursor changes the cursor, as Options.Cursor, NoBlink,
// BlinkInterval and ForceCursor: the cursor takes the new shape at once,
// the one a program chose too.
func (t *Terminal) SetCursor(style CursorStyle, noBlink bool, interval time.Duration, force bool) {
	t.mu.Lock()
	t.opts.Cursor, t.opts.NoBlink, t.opts.BlinkInterval, t.opts.ForceCursor = style, noBlink, interval, force
	if t.term != nil {
		t.term.SetDefaultCursor(vtCursor(style), !noBlink)
		t.term.Write([]byte("\x1b[0 q")) // DECSCUSR 0: the default
	}
	t.mu.Unlock()
	t.redraw()
}

// SetOptionAsAlt changes which Option keys are Alt, as
// Options.OptionAsAlt.
func (t *Terminal) SetOptionAsAlt(o OptionAsAlt) {
	t.mu.Lock()
	t.opts.OptionAsAlt = o
	t.mu.Unlock()
	t.redraw()
}

// SetAnchorBottom puts the grid at the bottom of the view, or the top,
// as Options.AnchorBottom.
func (t *Terminal) SetAnchorBottom(bottom bool) {
	t.mu.Lock()
	t.opts.AnchorBottom = bottom
	t.mu.Unlock()
	t.redraw()
}

// SetTextColors changes how text is colored, as Options.Contrast and
// ThemePalette.
func (t *Terminal) SetTextColors(contrast float32, themePalette bool) {
	t.mu.Lock()
	t.opts.Contrast, t.opts.ThemePalette = contrast, themePalette
	t.mu.Unlock()
	t.redraw()
}

// SetDisplayP3 changes whether colors are Display P3's, as
// Options.DisplayP3.
func (t *Terminal) SetDisplayP3(on bool) {
	t.mu.Lock()
	t.opts.DisplayP3 = on
	t.mu.Unlock()
	t.redraw()
}

// EdgeBackground returns the background color a program painted every
// cell of the screen's top and bottom rows with, as the view last drew
// them, for padding around the view that extends it, as Ghostty's
// window-padding-color = extend: ok is false when they differ or keep
// the theme's background.
func (t *Terminal) EdgeBackground() (c ui.Color, ok bool) {
	if e := t.edge.Load(); e != nil {
		return *e, true
	}
	return ui.Color{}, false
}

// SetTheme changes the colors, as Options.Theme and DarkTheme.
func (t *Terminal) SetTheme(theme, dark *Theme) {
	t.mu.Lock()
	t.opts.Theme, t.opts.DarkTheme = theme, dark
	t.mu.Unlock()
	t.redraw()
}

// Size returns the size of the screen in cells.
func (t *Terminal) Size() (cols, rows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.size.cols, t.size.rows
}

// Text returns the text of the screen and its scrollback, with the lines a
// program's long output wrapped joined.
func (t *Terminal) Text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return ""
	}
	return t.term.Text()
}

// Resize sets the size of the screen in cells, for a terminal no view
// shows, as one a server keeps for a session while no window does: a view
// sets the size of the terminal it shows.
func (t *Terminal) Resize(cols, rows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resize(gridSize{max(cols, 1), max(rows, 1), t.size.cellW, t.size.cellH})
}

// Snapshot returns what the terminal shows as escape sequences: its
// scrollback and screen with their styles, the cursor and the modes
// programs set. Fed to a new terminal of the same size, it shows the same,
// as a terminal attaching again to a session a server keeps.
func (t *Terminal) Snapshot() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return nil
	}
	return t.term.VT()
}

// Send sends data to the program as if typed.
func (t *Terminal) Send(data []byte) {
	if len(data) > 0 {
		t.input(Event{Type: "key", Key: KeyEvent{Action: vt.KeyPress, Text: string(data)}}, data)
	}
}

// Paste pastes text, bracketed when the program asks (mode 2004), so that
// it does not run as commands as it would typed.
func (t *Terminal) Paste(text string) {
	t.mu.Lock()
	if t.term == nil {
		t.mu.Unlock()
		return
	}
	if t.opts.UnsafePaste != nil && !pasteSafe(text, t.term.Mode(vt.ModeBracketedPaste)) {
		t.mu.Unlock()
		t.opts.UnsafePaste(text, func() { t.paste(text) })
		return
	}
	t.mu.Unlock()
	t.paste(text)
}

// pasteSafe reports whether pasting text cannot run a command before the
// user sees it, by Ghostty's rule: a bracketed paste unless it holds the
// bracket's end, otherwise one with no line break.
func pasteSafe(text string, bracketed bool) bool {
	if strings.Contains(text, "\x1b[201~") {
		return false
	}
	return bracketed || !strings.ContainsAny(text, "\r\n")
}

// paste pastes text, whatever it holds.
func (t *Terminal) paste(text string) {
	t.mu.Lock()
	if t.term == nil {
		t.mu.Unlock()
		return
	}
	data := vt.EncodePaste(text, t.term.Mode(vt.ModeBracketedPaste))
	t.term.ScrollToBottom()
	t.mu.Unlock()
	t.input(Event{Type: "paste", Text: text}, data)
	t.redraw()
}

// Feed shows data as if the program wrote it: text and escape sequences.
func (t *Terminal) Feed(data []byte) { t.write(data) }

// Close closes the terminal: the program is hung up (SIGHUP), or Conn
// closed, and the terminal frees its memory. A view of it then shows
// nothing.
func (t *Terminal) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	src, proc, waiting := t.src, t.proc, t.launch != nil
	t.launch = nil
	if t.timer != nil {
		t.timer.Stop()
	}
	t.mu.Unlock()
	var err error
	switch {
	case src != nil:
		err = t.closeSrc()
	case waiting:
		// The program never started; one starting finishes itself.
		t.code.Store(-1)
		t.finish()
	}
	if proc != nil {
		// A program that ignores the hangup is killed after a moment.
		go func() {
			select {
			case <-proc.Exited():
			case <-time.After(2 * time.Second):
				proc.Kill()
			}
		}()
	}
	t.in.close()
	// The reader may be writing to the emulator, and a frame drawing it:
	// free it under the locks.
	t.mu.Lock()
	t.rmu.Lock()
	t.term.Free()
	t.term = nil
	t.rs.Free()
	t.rs = nil
	t.rmu.Unlock()
	t.mu.Unlock()
	t.redraw()
	return err
}

// closeSrc closes the program's pseudo-terminal, or Conn, once.
func (t *Terminal) closeSrc() error {
	t.srcOnce.Do(func() { t.srcErr = t.src.Close() })
	return t.srcErr
}

// resizeConn tells Conn the size of the screen, from a goroutine, the
// latest size only once it told the one before.
func (t *Terminal) resizeConn(c interface{ Resize(cols, rows int) error }, s gridSize) {
	t.connMu.Lock()
	defer t.connMu.Unlock()
	t.connSize = s
	if t.connBusy {
		return
	}
	t.connBusy = true
	go func() {
		sent := gridSize{}
		for {
			t.connMu.Lock()
			s := t.connSize
			if s == sent {
				t.connBusy = false
				t.connMu.Unlock()
				return
			}
			t.connMu.Unlock()
			c.Resize(s.cols, s.rows)
			sent = s
		}
	}()
}

// resize sets the size of the screen, from the view; t.mu is held.
func (t *Terminal) resize(s gridSize) {
	if t.term == nil {
		return
	}
	if o := t.launch; o != nil {
		t.launch = nil
		t.timer.Stop()
		defer func() { go t.start(o) }() // at this size
	}
	if s == t.want {
		return
	}
	t.want = s
	t.sizeGrid()
	if src, ok := t.src.(interface{ Resize(cols, rows int) error }); ok {
		t.resizeConn(src, s)
	}
}

// sizeGrid sizes the emulator as the view wants, or in the columns and
// rows Conn's end has, once SetScreenSize gave them; t.mu is held.
func (t *Terminal) sizeGrid() {
	s := t.want
	if t.screen != [2]int{} {
		s.cols, s.rows = t.screen[0], t.screen[1]
	}
	if s == t.size {
		return
	}
	t.size = s
	t.term.Resize(s.cols, s.rows, s.cellW, s.cellH)
	if src, ok := t.src.(*pty.PTY); ok {
		src.Resize(s.cols, s.rows, s.cols*s.cellW, s.rows*s.cellH)
	}
}

// SetScreenSize gives the screen the columns and rows of the terminal at
// Conn's other end, which Conn's output is drawn for, whatever size the
// view has from then on: Conn's Resize is still told the view's, which
// that end may take or not, as a server whose terminal another client
// sizes. Conn's reader calls it where the size changes in its output.
func (t *Terminal) SetScreenSize(cols, rows int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return
	}
	t.screen = [2]int{max(cols, 1), max(rows, 1)}
	if t.want == (gridSize{}) {
		t.want = t.size
	}
	t.sizeGrid()
}

// renderHold starts or ends a program's synchronized update, during which
// frames show the screen as it was when it started; t.mu is held.
func (t *Terminal) renderHold(held bool) {
	t.rmu.Lock()
	if held && t.rs != nil {
		t.rs.Update(t.term)
		t.heldSince = time.Now()
	}
	t.held = held
	t.rmu.Unlock()
}

// redraw asks the view for a frame.
func (t *Terminal) redraw() {
	if f := t.draw.Load(); f != nil {
		(*f)()
	}
}

// fileURLPath returns the path of a file URL, as shells report their
// directory (file://host/path), or s when it is not one.
func fileURLPath(s string) string {
	rest, ok := strings.CutPrefix(s, "file://")
	if !ok {
		return s
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[i:]
	}
	return unescapePath(rest)
}

func unescapePath(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, ok := unhex(s[i+1]); ok {
				if w, ok := unhex(s[i+2]); ok {
					b.WriteByte(v<<4 | w)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// inputQueue writes what is typed to the program in order, from a
// goroutine of its own: a program that does not read its input must not
// block the reader, which answers its queries.
type inputQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	queue  [][]byte
	closed bool
}

func (q *inputQueue) init() {
	if q.cond == nil {
		q.cond = sync.NewCond(&q.mu)
	}
}

func (q *inputQueue) push(p []byte) {
	q.mu.Lock()
	q.init()
	if !q.closed {
		q.queue = append(q.queue, p)
		q.cond.Signal()
	}
	q.mu.Unlock()
}

func (q *inputQueue) close() {
	q.mu.Lock()
	q.init()
	q.closed = true
	q.queue = nil
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *inputQueue) run(w io.Writer) {
	for {
		q.mu.Lock()
		q.init()
		for len(q.queue) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.mu.Unlock()
			return
		}
		p := q.queue[0]
		q.queue = q.queue[1:]
		q.mu.Unlock()
		if _, err := w.Write(p); err != nil {
			q.close()
			return
		}
	}
}

func vtCursor(s CursorStyle) vt.CursorStyle {
	switch s {
	case CursorBar:
		return vt.CursorBar
	case CursorUnderline:
		return vt.CursorUnderline
	}
	return vt.CursorBlock
}
