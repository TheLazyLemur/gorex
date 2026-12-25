//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gorex/internal/blockplugin"

	"go.mitchellh.com/libghostty"
)

// uiRun is one run of a terminal UI: a program that draws on a block's
// terminal and is no process on a pseudo-terminal, such as a plugin's.
// Read, Input, Resize, Cancel and End may wait for the program, so they are
// called with no lock held.
type uiRun interface {
	io.Reader // what it draws, until it ends
	Input([]byte) error
	Resize(blockplugin.TerminalSize) error
	// Stop ends the run at once, from any goroutine, and Cancel then tells
	// the program so.
	Stop()
	Cancel() error
	// End is how a run whose Read failed came to its end.
	End() uiEnd
}

// uiEnd is how a run of a terminal UI ended: done, which closes the block,
// for the reason in err, which the terminal shows, or neither, when it
// only stopped.
type uiEnd struct {
	done bool
	err  error
}

// errUIAway is why a terminal UI can't run while its block can't take
// calls; it runs once ready says that it can.
var errUIAway = errors.New("the block is unavailable")

// maxUIQueue is the most that waits for a terminal UI that does not read,
// in bytes; what is typed after that is dropped.
const maxUIQueue = 16 << 20

// uiFrame waits for a terminal UI to read it: what was typed, or a size.
type uiFrame struct {
	input []byte
	size  *blockplugin.TerminalSize
}

// termUI runs a block's terminal UI on the block's terminal: it starts the
// program when something first needs it, gives it what is typed, and shows
// why it failed.
type termUI struct {
	b *block
	// start starts a run at a size; it may take as long as the program.
	start func(context.Context, blockplugin.TerminalSize) (uiRun, error)
	wake  chan struct{} // the host's, to look again
	gone  chan struct{} // closed once the host returned

	mu     sync.Mutex // taken last; never held while waiting
	asked  bool       // the program is needed
	ended  bool       // the last run ended on its own: only a person starts another
	away   bool       // the block can't take calls
	closed bool
	cancel context.CancelFunc // ends a start under way
	run    uiRun
	queue  []uiFrame // for run, or while there is none, the next
	queued int
	full   bool          // some was dropped since the queue was last taken
	more   chan struct{} // the run's writer's, to look at the queue
}

func newTermUI(b *block, start func(context.Context, blockplugin.TerminalSize) (uiRun, error)) *termUI {
	u := &termUI{b: b, start: start, cancel: func() {}, wake: make(chan struct{}, 1), gone: make(chan struct{}), more: make(chan struct{}, 1)}
	go u.host()
	return u
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// need starts the program unless it runs or a run of it ended.
func (u *termUI) need() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ended {
		u.asked = true
		poke(u.wake)
	}
}

// revive starts the program also when its last run ended, and reports
// whether it had.
func (u *termUI) revive() bool {
	u.mu.Lock()
	had := u.ended
	u.ended = false
	u.mu.Unlock()
	u.need()
	return had
}

// input types p, starting the program if need be, which reads it then.
func (u *termUI) input(p []byte) {
	u.revive()
	u.push(uiFrame{input: p}, true)
}

// reply gives the program that asked the terminal something its answer.
func (u *termUI) reply(p []byte) { u.push(uiFrame{input: p}, false) }

// resize tells the program the block's size, which starts it the first time.
func (u *termUI) resize(sz blockplugin.TerminalSize) {
	u.need()
	u.push(uiFrame{size: &sz}, false)
}

// push queues a frame for the run, and with hold for the next while there
// is none.
func (u *termUI) push(f uiFrame, hold bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := len(f.input) + 64 // about what a frame itself takes, so that none is free
	if u.closed || u.run == nil && !hold || f.size == nil && len(f.input) == 0 {
		return
	}
	if u.queued+n > maxUIQueue {
		if !u.full {
			slog.Warn("dropping what a terminal UI does not read", "block", u.b.id)
		}
		u.full = true
		return
	}
	u.queue, u.queued = append(u.queue, f), u.queued+n
	poke(u.more)
}

// unavailable stops the program while its block can't take calls, and
// starts it again once it can.
func (u *termUI) unavailable(away bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.away = away
	if away {
		u.stop()
	}
	poke(u.wake)
}

// stop ends what runs or starts; under mu.
func (u *termUI) stop() {
	u.cancel()
	if u.run != nil {
		u.run.Stop()
	}
}

// close ends the terminal UI for good, and returns once its program was
// told.
func (u *termUI) close() {
	u.mu.Lock()
	u.closed = true
	u.stop()
	u.mu.Unlock()
	poke(u.wake)
	<-u.gone
}

// host runs the program each time it is needed, until close.
func (u *termUI) host() {
	defer close(u.gone)
	for range u.wake {
		for u.once() {
		}
		u.mu.Lock()
		closed := u.closed
		u.mu.Unlock()
		if closed {
			return
		}
	}
}

// once runs the program to its end if it is needed and can, and reports
// whether it did.
func (u *termUI) once() bool {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u.mu.Lock()
	due := u.asked && !u.away && !u.closed
	u.cancel = cancel
	u.mu.Unlock()
	if !due {
		return false
	}
	at := u.b.uiSize()
	run, err := u.start(ctx, at)
	if errors.Is(err, errUIAway) || err != nil && ctx.Err() != nil {
		return false // unavailable says when to try again
	}
	if err != nil {
		u.over(uiEnd{err: err})
		return true
	}
	u.mu.Lock()
	u.run = run
	if ctx.Err() != nil {
		run.Stop()
	}
	u.mu.Unlock()
	if now := u.b.uiSize(); now != at { // before what was typed meanwhile, as in Rex
		u.mu.Lock()
		u.queue = slices.Insert(u.queue, 0, uiFrame{size: &now})
		u.mu.Unlock()
	}
	poke(u.more)
	read, written := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(written)
		u.write(run, read)
	}()
	buf := make([]byte, 64<<10)
	for err == nil {
		var n int
		if n, err = run.Read(buf); n > 0 {
			u.b.draw(buf[:n])
		}
	}
	close(read)
	var end uiEnd
	if ctx.Err() == nil {
		end = run.End()
	}
	if ctx.Err() != nil { // or stopped while its end was waited for
		end = uiEnd{err: errUIAway}
		if err := run.Cancel(); err != nil {
			slog.Debug("could not tell a terminal UI that it was stopped", "block", u.b.id, "error", err)
		}
	}
	<-written // the run let go of what it wrote to
	u.mu.Lock()
	u.run, u.queue, u.queued = nil, nil, 0
	u.mu.Unlock()
	u.over(end)
	return true
}

// over leaves the terminal as it is without the program, whose run ended
// or did not start.
func (u *termUI) over(end uiEnd) {
	why := ""
	if !errors.Is(end.err, errUIAway) { // one that was only stopped is still needed
		u.mu.Lock()
		u.ended, u.asked = true, false
		u.queue, u.queued = nil, 0 // typed for the run that ended
		u.mu.Unlock()
		if end.err != nil {
			why = uiError(end.err.Error())
			slog.Warn("a terminal UI failed", "block", u.b.id, "error", why)
		}
	}
	u.b.leaveUI(why)
	if end.done {
		u.b.finish() // the block's watch closes it
	}
}

// write gives a run what is queued for it, until the run ends.
func (u *termUI) write(run uiRun, read <-chan struct{}) {
	for {
		select {
		case <-u.more:
		case <-read:
			return
		}
		u.mu.Lock()
		if u.run != run {
			u.mu.Unlock()
			return
		}
		queue := u.queue
		u.queue, u.queued, u.full = nil, 0, false
		u.mu.Unlock()
		for _, f := range queue {
			var err error
			if f.size != nil {
				err = run.Resize(*f.size)
			}
			for p := range slices.Chunk(f.input, 64<<10) { // the most Rex puts in a frame
				if err == nil {
					err = run.Input(p)
				}
			}
			if err != nil {
				return // the reader sees the end of the run too
			}
		}
	}
}

// uiError is a program's words for people on one line of a terminal, cut
// where Rex cuts them: after the character that reaches 1 KiB.
func uiError(s string) string {
	s = strings.NewReplacer("\t", " ", "\n", " ").Replace(pluginText(s))
	cut := 1 << 10
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	if cut < len(s) {
		s = s[:cut] + "…"
	}
	return s
}

// uiOmits are the terminal methods and events that are about a program on a
// pseudo-terminal, which a terminal UI lacks, as in Rex.
var uiOmits = map[string]bool{"input_mode": true, "ports": true, "list_dir": true, "download_begin": true, "upload_begin": true,
	"program_resume_records": true, "child_exited": true, "process_changed": true, "ports_changed": true,
	"program_status_changed": true, "program_status_removed": true, "program_resume_changed": true}

// uiDescriptions are the methods' whose results differ without processes.
var uiDescriptions = map[string]string{
	"process":        "Name no process: what draws on the terminal is no process of the block's.",
	"program_status": "List nothing: what draws on the terminal reports no status.",
	"pwd":            "Give the directory that what draws on the terminal reported last.",
	"title":          "Give the terminal's title.",
}

// uiReserved returns the names of a creator's own methods and events that
// are the terminal's, which its blocks with a terminal UI may not have, as
// Rex says it, empty when there are none. A name the terminal UI omits is
// reserved too.
func uiReserved(api blockAPI) string {
	var out []string
	for kind, names := range map[string][]string{"method": slices.Collect(maps.Keys(api.Methods)), "event": slices.Collect(maps.Keys(api.Events))} {
		names = slices.DeleteFunc(names, func(n string) bool { return !uiReserves(kind, n) })
		if len(names) == 0 {
			continue
		}
		slices.Sort(names)
		if len(names) > 1 {
			kind += "s"
		}
		out = append(out, kind+" "+strings.Join(names, ", "))
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(b, a) }) // methods first
	return strings.Join(out, " and ")
}

func uiReserves(kind, name string) bool {
	if kind == "event" {
		return terminalEvents()[name] != nil
	}
	// Two that Rex leaves out of those it reserves.
	return terminalMethods()[name] != nil && name != "download_begin" && name != "upload_begin"
}

// method is the block's method of a short name, nil when it lacks it, and
// whether it is its terminal UI's, not its creator's own.
func (b *block) method(cr *blockCreator, name string) (m *blockMethod, ui bool) {
	if b.tui != nil && !uiOmits[name] {
		if m := terminalMethods()[name]; m != nil {
			return m, true
		}
	}
	return cr.methodSet()[name], false
}

// api is the methods and events a block has: its creator's own, and its
// terminal UI's.
func (b *block) api() blockAPI {
	if b.far != nil {
		return *b.far.api
	}
	if b.plug == nil {
		return b.creator.api()
	}
	api := b.plug.creator.api()
	if b.tui == nil {
		return api
	}
	return withTerminalUI(api)
}

// farAPI is the api of a block of a flavor of c's on a host, whose creators'
// APIs leave out what a terminal UI adds.
func (c *blockCreator) farAPI(name string) *blockAPI {
	i := slices.IndexFunc(c.flavors, func(f flavor) bool { return f.Flavor == name })
	if c.name == terminal.name || !slices.Contains(c.flavors[i].UI, "terminal") {
		return c.declared
	}
	api := withTerminalUI(*c.declared)
	return &api
}

// withTerminalUI is the api of a creator's blocks that have a terminal UI.
func withTerminalUI(api blockAPI) blockAPI {
	ui, out := terminal.api(), blockAPI{Methods: map[string]apiMethod{}, Events: map[string]any{}}
	maps.Copy(out.Methods, api.Methods) // which a plugin may leave out
	maps.Copy(out.Events, api.Events)
	for name, m := range ui.Methods {
		if !uiOmits[name] {
			m.Description = firstOf(uiDescriptions[name], m.Description)
			out.Methods[name] = m
		}
	}
	for name, e := range ui.Events {
		if !uiOmits[name] {
			out.Events[name] = e
		}
	}
	return out
}

// hostUI gives a block without a program of its own a terminal, on which
// start starts the program that draws; before anything uses the block, or
// under the server's mu.
func (b *block) hostUI(start func(context.Context, blockplugin.TerminalSize) (uiRun, error)) error {
	vt, err := newVT(80, 24)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cols, b.rows, b.cellW, b.cellH = 80, 24, 8, 16
	if err := vt.Resize(uint16(b.cols), uint16(b.rows), uint32(b.cellW), uint32(b.cellH)); err != nil {
		vt.Close()
		return err
	}
	b.results, b.copies = newBlobs(5*time.Minute), newBlobs(time.Minute)
	b.vt, b.theme = vt, Theme{Foreground: "ffffff", Background: "282c34", Cursor: "ffffff"}
	b.applyTheme()
	b.tui = newTermUI(b, start)
	b.setEffects()
	return nil
}

func (b *block) uiSize() blockplugin.TerminalSize {
	b.mu.Lock()
	defer b.mu.Unlock()
	return blockplugin.TerminalSize{Columns: b.cols, Rows: b.rows, CellWidth: b.cellW, CellHeight: b.cellH}
}

// uiKept are the modes a terminal UI that ends leaves as they are, as in
// Rex.
var uiKept = map[uint16]bool{3: true, 6: true, 40: true, 1048: true}

// leaveUI brings the terminal back from a terminal UI that ended, and shows
// why when there is a reason, all in Rex's own sequences.
func (b *block) leaveUI(why string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	put := func(p []byte) {
		b.vt.VTWrite(p)
		for st := range b.streams {
			st.push(p)
		}
	}
	// What the program left unfinished ends at the next ESC, as in Rex.
	put(b.kitty.held)
	b.kitty = kittyRewriter{}
	var seq, rest []byte
	screen, _ := b.vt.ActiveScreen()
	defaults := modeDefaults()
	for _, m := range modes {
		mode := libghostty.NewMode(m.number, m.ansi)
		set, err := b.vt.Mode(mode)
		if err != nil || set == defaults[mode] || !m.ansi && uiKept[m.number] {
			continue
		}
		q, to := "?", "h"
		if m.ansi {
			q = ""
		}
		if set {
			to = "l"
		}
		if n := m.number; n == 47 || n == 1047 || n == 1049 {
			if screen == libghostty.ScreenAlternate && seq == nil { // its images first, then the screen
				seq = fmt.Appendf(nil, "\x1b_Ga=d,d=R,x=1,y=4294967295,q=2\x1b\\\x1b[?%dl", n)
			}
			continue
		}
		rest = fmt.Appendf(rest, "\x1b[%s%d%s", q, m.number, to)
	}
	// The style, the character set, the cursor and the keyboard's protocols.
	put(append(append(seq, rest...), "\x1b[0m\x1b(B\x0f\x1b[0 q\x1b[<99u\x1b[=0;1u\x1b[>4m"...))
	if why != "" {
		msg := "Error: " + why + "\r\nPress a key to start again.\r\n"
		if x, _ := b.vt.CursorX(); x > 0 {
			msg = "\r\n" + msg
		}
		put([]byte(msg))
	}
	b.release()
}
