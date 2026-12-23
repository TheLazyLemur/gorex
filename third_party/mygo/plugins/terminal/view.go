package terminal

import (
	"cmp"
	"math"
	"runtime"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/plugins/terminal/internal/vt"
	"github.com/egoist/mygo/ui"
)

// View shows the terminal in a window of native UI, and takes its keyboard
// input once it has the focus, which a click gives it. Size it like any
// element, as with Fill or Grow; its size sets the terminal's, in cells of
// the font. A terminal shows in one view at a time.
//
// Copy and paste are Command+C and Command+V on macOS, which the Edit
// menu's roles also send, and Control+Shift+C and Control+Shift+V
// elsewhere; Shift+Page Up and Shift+Page Down scroll a page of the
// scrollback, as does the wheel, unless the program takes the mouse. Hold
// Shift to select while a program takes the mouse, and Command (Control
// elsewhere) to open a hyperlink (OSC 8) or a printed URL on click, which
// Options.OnClick may take, with printed paths, in its place.
func View(c *ui.Context, t *Terminal) ui.Element {
	v := t.viewOf(c)
	e := ui.Box(c).Focusable().FocusRing(false).Cursor(ui.CursorText).Clip().Label("Terminal")
	v.build(c, e)
	e.HandleInput(v.input)
	e.TextCaret(v.caret())
	t.mu.Lock()
	e.AltKeys(t.opts.OptionAsAlt.alt(false), t.opts.OptionAsAlt.alt(true))
	t.mu.Unlock()
	e.Draw(v.paint)
	e.ContextMenu(v.menu)
	return e
}

// viewOf returns the terminal's view state, made on the first frame
// showing it.
func (t *Terminal) viewOf(c *ui.Context) *view {
	if t.v == nil {
		t.v = &view{t: t, blinkStart: time.Now()}
		t.v.shaped.init(4096)
	}
	v := t.v
	if v.services != c.Services() {
		v.services = c.Services()
		draw := v.services.Invalidate
		t.draw.Store(&draw)
	}
	return v
}

// view is what a frame of the terminal needs from frame to frame. Main
// thread only.
type view struct {
	t        *Terminal
	services ui.Services
	// textColors are Options.Contrast, ThemePalette and DisplayP3, as the
	// rows drawn have them.
	textColors textColors

	theme   *Theme
	applied *Theme // the theme the emulator has

	// The grid, in device pixels: the cells, the baseline in a cell, and
	// the origin of the grid relative to the element; scale is device
	// pixels per DIP.
	font                   fontKey
	fonts                  [4]ui.Font
	scale                  float32
	cellW, cellH, baseline int
	natW                   int // a cell's width without spacing
	ox, oy                 int
	cols, rows             int

	colors    vt.Colors
	cursor    vt.Cursor
	scrollbar vt.Scrollbar
	marks     []Mark
	lines     []rowCache
	shaped    lru
	scratch   rowScratch

	keys    *vt.KeyEncoder
	mouse   *vt.MouseEncoder
	gesture *vt.Gesture

	// pending is a key that types text, until the text comes; preedit
	// is an input method's composition and its caret.
	pending      *pendingKey
	preedit      string
	preeditCaret int
	// composed is a composition the text to come may end: its text is no
	// key's.
	composed bool
	// source is the keyboard input source the user last typed in this
	// terminal with, "" until another terminal took the focus from it.
	source string

	focused    bool
	blinkStart time.Time
	blink      time.Duration   // how long the cursor shows, and hides
	forced     *vt.CursorStyle // the shape ForceCursor keeps
	sel        Selection
	shineAt    time.Time // when a copy last shone
	rightAlt   bool      // the key last pressed came with the right Option
	caretCell  [2]int    // the cursor's cell, for input methods
	// selecting tells that the primary button selects; reporting that a
	// press went to the program, which gets the release too.
	selecting, reporting bool
	linked               bool // a Command+click went to a link
	menuLink             Click
	menuLinked           bool
	pointer              [2]float32
	scrolled             float32 // scrolling not yet a whole row
	ticking              bool    // an autoscroll tick is due
	// anchor is the screen cell (column, row) where the pointer's last
	// selection started, which a Shift-click extends from; extending tells
	// that the primary button extends it.
	anchor    [2]int
	anchored  bool
	extending bool
}

type pendingKey struct {
	key       vt.Key
	unshifted rune
	mods      ui.Modifiers
	repeat    bool
	// sent is a key sent already, as Option as Alt on macOS, whose text
	// the input method still types: dropped.
	sent bool
}

// types reports whether the key itself types text, and not an input method
// for it: a character of ASCII, Space only a space, as the keys MyGo names
// have those on every layout, or with Option or AltGr any.
func (p *pendingKey) types(text string) bool {
	if p.mods&ui.Alt != 0 {
		return true
	}
	return len(text) == 1 && (p.key != vt.KeySpace || text == " ")
}

// build updates the view as a frame builds.
func (v *view) build(c *ui.Context, e ui.Element) {
	t := v.t
	dark := c.Theme().Dark
	focused := e.Focused()
	t.mu.Lock()
	theme := t.opts.Theme
	if dark && t.opts.DarkTheme != nil {
		theme = t.opts.DarkTheme
	} else if theme == nil {
		theme = defaultTheme(dark)
	}
	v.theme = theme
	if t.term == nil {
		v.release()
	} else {
		if v.applied != theme {
			theme.apply(t.term)
			v.applied = theme
		}
		t.curTheme = theme
		v.blink, v.forced, v.sel = cmp.Or(t.opts.BlinkInterval, blinkPeriod), nil, t.opts.Selection
		if t.opts.ForceCursor {
			s := vtCursor(t.opts.Cursor)
			v.forced = &s
		}
		if focused != v.focused && (t.opts.Input != nil || t.term.Mode(vt.ModeFocusEvent)) {
			t.input(Event{Type: "focus", Focused: focused}, vt.EncodeFocus(focused))
		}
		// Input methods compose where the cursor is now, which the last
		// frame may not show yet.
		v.caretCell = [2]int{v.cursor.X, v.cursor.Y}
		if t.term.AtBottom() {
			x, y := t.term.Cursor()
			v.caretCell = [2]int{x, y}
		}
	}
	copied := t.clipOut
	t.clipOut = nil
	t.mu.Unlock()
	for _, s := range copied {
		c.WriteClipboard(s)
	}
	if focused != v.focused {
		v.focused = focused
		v.blinkStart = c.Now()
		if focused {
			v.takeInputSource()
		}
		if !focused {
			// Input methods drop their composition with the focus.
			v.preedit, v.pending, v.composed = "", nil, false
		}
	}
	// The cursor blinks, every 600 ms unless set, while the terminal has
	// the focus.
	if v.focused && v.cursor.Blinking && v.cursor.Visible && v.blink > 0 {
		since := c.Now().Sub(v.blinkStart)
		c.After(v.blink - since%v.blink)
	}
	if v.ticking {
		c.After(40 * time.Millisecond)
	}
	if !v.shineAt.IsZero() && c.Now().Sub(v.shineAt) < shineTime {
		c.After(16 * time.Millisecond)
	}
}

const blinkPeriod = 600 * time.Millisecond

// focusedView is the terminal view that last had the keyboard, whose
// input source the next to take it keeps for it. UI thread only.
var focusedView *view

// takeInputSource gives the view that just took the keyboard the input
// source it had, keeping the one in use for the terminal it came from, as
// each of Rex's terminals keeps its own. Coming back to the same terminal,
// as from another app, changes nothing.
func (v *view) takeInputSource() {
	prev := focusedView
	focusedView = v
	cur := v.services.InputSource()
	if prev == v || cur == "" {
		return
	}
	if prev != nil {
		prev.source = cur
	}
	if v.source != "" && v.source != cur {
		v.services.SetInputSource(v.source)
	}
}

// release frees what the view made of the library, once the terminal is
// closed.
func (v *view) release() {
	if focusedView == v {
		focusedView = nil
	}
	if v.keys != nil {
		v.keys.Free()
		v.keys = nil
	}
	if v.mouse != nil {
		v.mouse.Free()
		v.mouse = nil
	}
	if v.gesture != nil {
		v.gesture.Free(nil)
		v.gesture = nil
	}
}

// caret returns where input methods compose: the cursor's cell.
func (v *view) caret() ui.Rect {
	if v.scale == 0 {
		return ui.Rect{}
	}
	cw, ch := float32(v.cellW)/v.scale, float32(v.cellH)/v.scale
	x := float32(v.ox)/v.scale + float32(v.caretCell[0])*cw
	y := float32(v.oy)/v.scale + float32(v.caretCell[1])*ch
	return ui.Rect{X: x, Y: y, W: cw, H: ch}
}

// menu is the terminal's context menu.
func (v *view) menu(m *ui.Menu) {
	t := v.t
	cmd := ui.Cmd
	if runtime.GOOS != "darwin" {
		cmd |= ui.Shift
	}
	t.mu.Lock()
	text, selected := "", false
	if t.term != nil {
		text, selected = t.term.SelectionText()
	}
	t.mu.Unlock()
	if f := t.opts.LinkMenu; f != nil && v.menuLinked {
		f(m, v.menuLink)
	}
	if m.Item("Copy").Shortcut(cmd, ui.KeyC).Disabled(!selected || text == "").Chosen() {
		v.services.WriteClipboard(text)
	}
	if m.Item("Paste").Shortcut(cmd, ui.KeyV).Chosen() {
		v.paste()
	}
	if m.Item("Select All").Chosen() {
		v.selectAll()
	}
	m.Separator()
	if m.Item("Clear Scrollback").Chosen() {
		t.Feed([]byte("\x1b[3J"))
	}
}

// input handles the input of the view as it comes.
func (v *view) input(ev ui.InputEvent) bool {
	switch ev.Kind {
	case ui.InputKeyDown:
		return v.keyDown(ev)
	case ui.InputKeyUp:
		return v.keyUp(ev)
	case ui.InputText:
		v.typed(ev.Text, ev.Alone)
		return true
	case ui.InputCompose:
		if p := v.pending; p != nil && ev.Text != "" {
			// The key began a composition, as a dead key does: it
			// types nothing yet.
			action := vt.KeyPress
			if p.repeat {
				action = vt.KeyRepeat
			}
			v.sendKey(vt.KeyEvent{Action: action, Key: p.key, Mods: vtMods(p.mods), Unshifted: p.unshifted, Composing: true})
		}
		v.preedit, v.preeditCaret, v.pending = ev.Text, ev.Caret, nil
		v.composed = v.composed || ev.Text != ""
		return true
	case ui.InputCommand:
		switch ev.Text {
		case "copy":
			v.copy()
		case "paste":
			v.paste()
		case "selectAll":
			v.selectAll()
		default:
			return false
		}
		return true
	case ui.InputPointerDown, ui.InputPointerUp, ui.InputPointerMove:
		return v.pointerEvent(ev)
	case ui.InputScroll:
		return v.scroll(ev)
	}
	return false
}

func (v *view) keyDown(ev ui.InputEvent) bool {
	t := v.t
	mac := runtime.GOOS == "darwin"
	mods, key := ev.Mods, ev.Key
	v.rightAlt = ev.RightAlt
	v.composed = v.preedit != ""
	copyMods := ui.Ctrl | ui.Shift
	if mac {
		copyMods = ui.Super
	}
	switch {
	case mods == copyMods && key == ui.KeyC:
		v.copy()
		return true
	case mods == copyMods && key == ui.KeyV:
		v.paste()
		return true
	case mods == ui.Shift && (key == ui.KeyPageUp || key == ui.KeyPageDown) && v.scrollPage(key == ui.KeyPageUp):
		return true
	case mods&ui.Super != 0:
		return false // the app's shortcuts
	}
	k, unshifted := vtKey(key)
	if k == vt.KeyUnidentified {
		return false
	}
	altMeta := mods&ui.Alt != 0 && (!mac || t.opts.OptionAsAlt.alt(v.rightAlt))
	// AltGr types text on Windows, where it is Control and Alt.
	altGr := runtime.GOOS == "windows" && mods&(ui.Ctrl|ui.Alt) == ui.Ctrl|ui.Alt
	if typesText(key) && (mods&(ui.Ctrl|ui.Alt) == 0 || mods&ui.Alt != 0 && !altMeta && mods&ui.Ctrl == 0 || altGr) {
		// The text it types comes next.
		v.pending = &pendingKey{key: k, unshifted: unshifted, mods: mods, repeat: ev.Repeat}
		return true
	}
	v.pending = nil
	text := ""
	if altMeta && typesText(key) && mods&ui.Ctrl == 0 {
		// Alt as Meta: the character, which the encoder prefixes with Esc.
		text = string(unshifted)
		if mods&ui.Shift != 0 {
			text = shiftedText(key, unshifted)
		}
	}
	action := vt.KeyPress
	if ev.Repeat {
		action = vt.KeyRepeat
	}
	v.sendKey(vt.KeyEvent{Action: action, Key: k, Mods: vtMods(mods), Text: text, Unshifted: unshifted})
	if mac && altMeta {
		v.pending = &pendingKey{key: k, sent: true}
	}
	return true
}

// scrollPage scrolls the scrollback a page, but for full-screen programs,
// which get the key, and reports whether it did.
func (v *view) scrollPage(up bool) bool {
	t := v.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil || t.term.AltScreen() {
		return false
	}
	_, rows := t.term.Size()
	page := max(rows-1, 1)
	if up {
		page = -page
	}
	t.term.ScrollBy(page)
	return true
}

func (v *view) keyUp(ev ui.InputEvent) bool {
	v.rightAlt = ev.RightAlt
	if v.preedit == "" {
		v.composed = false // given up without text
	}
	k, unshifted := vtKey(ev.Key)
	if k == vt.KeyUnidentified || ev.Mods&ui.Super != 0 {
		return false
	}
	if p := v.pending; p != nil && p.key == k && p.sent {
		v.pending = nil
	} else if p != nil && p.key == k {
		// No text came, as for Control, Alt and a letter on Windows,
		// where they may type one: the key alone.
		v.pending = nil
		action := vt.KeyPress
		if p.repeat {
			action = vt.KeyRepeat
		}
		text := ""
		if p.mods&ui.Ctrl == 0 {
			text = string(p.unshifted) // what the key types on a US keyboard
			if p.mods&ui.Shift != 0 {
				text = shiftedText(ev.Key, p.unshifted)
			}
		}
		v.sendKey(vt.KeyEvent{Action: action, Key: p.key, Mods: vtMods(p.mods), Text: text, Unshifted: p.unshifted})
	}
	return v.encodeKey(vt.KeyEvent{Action: vt.KeyRelease, Key: k, Mods: vtMods(ev.Mods), Unshifted: unshifted}, false)
}

// typed sends text typed or committed by an input method. Text a key does
// not type goes without one, a "pure text event" of the Kitty protocol: a
// program that has every key as an escape code would read the key, a full
// stop for the 。 an input method makes of it.
func (v *view) typed(text string, alone bool) {
	v.preedit = ""
	p, composed := v.pending, v.composed
	v.pending, v.composed = nil, false
	if text == "" || p != nil && p.sent && !composed {
		return
	}
	if alone || composed || p != nil && !p.types(text) {
		v.sendText(text)
		return
	}
	if p == nil {
		// Text without a key: of an input method, or every key typing
		// text on Linux.
		r, size := utf8.DecodeRuneInString(text)
		if size != len(text) || r == utf8.RuneError {
			v.sendText(text)
			return
		}
		k, unshifted, shift := keyOfRune(r)
		mods := ui.Modifiers(0)
		if shift {
			mods = ui.Shift
		}
		p = &pendingKey{key: k, unshifted: unshifted, mods: mods}
	}
	if utf8.RuneCountInString(text) > 1 {
		v.sendText(text) // Option's or AltGr's
		return
	}
	var consumed vt.Mods
	r, _ := utf8.DecodeRuneInString(text)
	if r != p.unshifted {
		// Shift or Option made the character.
		consumed = vtMods(p.mods & (ui.Shift | ui.Alt))
	}
	action := vt.KeyPress
	if p.repeat {
		action = vt.KeyRepeat
	}
	v.sendKey(vt.KeyEvent{Action: action, Key: p.key, Mods: vtMods(p.mods), Consumed: consumed, Text: text, Unshifted: p.unshifted})
}

// sendKey sends a key, scrolling to the bottom and clearing the selection
// as Ghostty does when it sends something.
func (v *view) sendKey(k vt.KeyEvent) {
	if v.encodeKey(k, true) {
		v.blinkStart = time.Now()
		v.services.HidePointerUntilMoved()
	}
}

func (v *view) encodeKey(k vt.KeyEvent, press bool) bool {
	t := v.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return false
	}
	if v.keys == nil {
		var err error
		if v.keys, err = vt.NewKeyEncoder(); err != nil {
			return false
		}
	}
	v.keys.Sync(t.term, t.opts.OptionAsAlt.alt(v.rightAlt))
	b := v.keys.Encode(k)
	if len(b) == 0 && !(k.Composing && t.opts.Input != nil) {
		// Nothing to write; a composing key still goes on where the
		// program runs (Options.Input), as Rex's app sends it.
		return false
	}
	t.input(Event{Type: "key", Key: k}, b)
	if press {
		t.term.ScrollToBottom()
		t.term.SetSelection(nil)
	}
	return true
}

// sendText sends text that is no key, as of an input method.
func (v *view) sendText(text string) {
	t := v.t
	t.mu.Lock()
	if t.term != nil {
		t.term.ScrollToBottom()
		t.term.SetSelection(nil)
	}
	t.mu.Unlock()
	t.Send([]byte(text))
	v.blinkStart = time.Now()
	v.services.HidePointerUntilMoved()
}

func (v *view) copy() {
	t := v.t
	t.mu.Lock()
	text, ok := "", false
	if t.term != nil {
		text, ok = t.term.SelectionText()
	}
	t.mu.Unlock()
	if ok && text != "" {
		v.copied(text)
	}
}

func (v *view) paste() {
	if v.t.opts.OnPaste != nil && v.t.opts.OnPaste() {
		return
	}
	if text := v.services.ReadClipboard(); text != "" {
		v.t.Paste(text)
	}
}

func (v *view) selectAll() {
	t := v.t
	t.mu.Lock()
	if t.term != nil {
		if s, ok := t.term.SelectAll(); ok {
			t.term.SetSelection(&s)
		}
	}
	t.mu.Unlock()
	v.services.Invalidate()
}

// cellAt returns the cell under a point of the element, in DIPs, within
// the grid.
func (v *view) cellAt(x, y float32) (col, row int) {
	if v.cellW == 0 {
		return 0, 0
	}
	col = int(math.Floor(float64((x*v.scale - float32(v.ox)) / float32(v.cellW))))
	row = int(math.Floor(float64((y*v.scale - float32(v.oy)) / float32(v.cellH))))
	return max(0, min(col, v.cols-1)), max(0, min(row, v.rows-1))
}

// pointerEvent reports the pointer to the program that takes the mouse, or
// selects.
func (v *view) pointerEvent(ev ui.InputEvent) bool {
	t := v.t
	v.pointer = [2]float32{ev.X, ev.Y}
	if ev.Kind == ui.InputPointerDown && ev.Button == 2 && !v.reporting {
		// A middle click pastes, as Paste does, unless the program takes
		// the mouse.
		t.mu.Lock()
		paste := t.term != nil && !(t.term.MouseTracking() && ev.Mods&ui.Shift == 0)
		t.mu.Unlock()
		if paste {
			v.paste()
			return true
		}
	}
	// A Command+click on a link goes to it before any program that takes
	// the mouse, as in Ghostty, and its release with it.
	switch {
	case ev.Kind == ui.InputPointerDown && ev.Button == 0 && ev.Mods&ui.Cmd != 0 && v.clickLink(ev):
		v.linked = true
		return true
	case ev.Kind == ui.InputPointerUp && v.linked:
		v.linked = false
		return true
	case ev.Kind == ui.InputPointerDown && t.opts.LinkMenu != nil:
		// What the context menu, which a secondary click opens, is on,
		// kept for the frame after an item is chosen.
		v.menuLink, v.menuLinked = Click{}, false
		if ev.Button != 0 {
			v.menuLink, v.menuLinked = v.linkAt(ev.X, ev.Y)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil || v.cellW == 0 {
		return false
	}
	tracking := t.term.MouseTracking() && ev.Mods&ui.Shift == 0
	if tracking && !v.selecting || v.reporting {
		return v.report(ev)
	}
	if v.gesture == nil {
		g, err := vt.NewGesture(uint64(500*time.Millisecond), 5*float64(v.scale))
		if err != nil {
			return false
		}
		v.gesture = g
	}
	col, row := v.cellAt(ev.X, ev.Y)
	px, py := float64(ev.X*v.scale), float64(ev.Y*v.scale)
	switch ev.Kind {
	case ui.InputPointerDown:
		if ev.Button != 0 {
			return false // the context menu
		}
		ref, ok := t.term.CellAt(col, row)
		if !ok {
			return false
		}
		v.selecting = true
		if _, shown := t.term.SelectionText(); shown && v.anchored && ev.Mods&ui.Shift != 0 {
			// Shift-click extends the selection to the cell.
			v.extending = true
			v.extend(ref)
			return true
		}
		if s, ok := v.gesture.Press(t.term, ref, px, py, uint64(time.Now().UnixNano())); ok {
			v.setSelection(&s)
		} else {
			t.term.SetSelection(nil)
		}
		return true
	case ui.InputPointerMove:
		if !v.selecting {
			return false
		}
		ref, ok := t.term.CellAt(col, row)
		if !ok {
			return true
		}
		if v.extending {
			v.extend(ref)
			return true
		}
		if s, ok := v.gesture.Drag(t.term, ref, px, py, v.geometry(), ev.Mods&ui.Alt != 0); ok {
			v.setSelection(&s)
		}
		v.ticking = v.gesture.Autoscroll(t.term) != 0
		return true
	case ui.InputPointerUp:
		if !v.selecting || ev.Button != 0 {
			return false
		}
		v.selecting, v.ticking = false, false
		if v.extending {
			v.extending = false
			return true
		}
		ref, ok := t.term.CellAt(col, row)
		if ok {
			v.gesture.Release(t.term, &ref)
		} else {
			v.gesture.Release(t.term, nil)
		}
		if text, ok := t.term.SelectionText(); v.sel.Copy && ok && text != "" {
			v.copied(text)
		}
		return true
	}
	return false
}

// setSelection shows a selection the pointer made, and keeps where it
// started for Shift-click; t.mu is held.
func (v *view) setSelection(s *vt.Selection) {
	t := v.t
	t.term.SetSelection(s)
	start, _ := s.Ends()
	x, y, ok := t.term.ScreenPoint(start)
	v.anchor, v.anchored = [2]int{x, y}, ok
}

// extend selects from the last selection's start to ref; t.mu is held.
func (v *view) extend(ref vt.GridRef) {
	t := v.t
	if a, ok := t.term.ScreenRef(v.anchor[0], v.anchor[1]); ok {
		s := vt.NewSelection(a, ref, false)
		t.term.SetSelection(&s)
	}
}

// clickLink gives a Command+click on a link, or on text that may name a
// file, to OnClick, else opens a link with the system's handler, and
// reports whether it was taken.
func (v *view) clickLink(ev ui.InputEvent) bool {
	c, ok := v.linkAt(ev.X, ev.Y)
	if !ok {
		return false
	}
	c.Shift = ev.Mods&ui.Shift != 0
	if f := v.t.opts.OnClick; f != nil {
		return f(c)
	}
	if c.URL == "" {
		return false
	}
	v.services.OpenURL(c.URL)
	return true
}

// linkAt is what a point of the element is on: its cell's hyperlink
// (OSC 8), else a URL printed there, else the paths its text may name.
func (v *view) linkAt(x, y float32) (Click, bool) {
	t := v.t
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil || v.cellW == 0 {
		return Click{}, false
	}
	col, row := v.cellAt(x, y)
	c := Click{Row: row, Col: col}
	if ref, ok := t.term.CellAt(col, row); ok {
		c.URL = t.term.Hyperlink(ref)
	}
	text, cols := t.term.RowText(row)
	if c.URL == "" {
		c.URL = urlAt(text, cols, col)
	}
	if c.URL == "" {
		// The rune at the column: the last that starts at or before it.
		i := len(cols) - 1
		for i >= 0 && cols[i] > col {
			i--
		}
		c.Paths = PathsAt(text, i)
	}
	return c, c.URL != "" || len(c.Paths) > 0
}

// geometry is the grid in pixels, for selection gestures.
func (v *view) geometry() vt.Geometry {
	return vt.Geometry{Columns: v.cols, CellWidth: v.cellW, PadLeft: v.ox, Height: v.oy + v.rows*v.cellH}
}

// autoscroll scrolls a selection dragged past the top or the bottom; t.mu
// is held.
func (v *view) autoscroll() {
	t := v.t
	dir := v.gesture.Autoscroll(t.term)
	if dir == 0 || !v.selecting {
		v.ticking = false
		return
	}
	t.term.ScrollBy(dir)
	col, row := v.cellAt(v.pointer[0], v.pointer[1])
	if s, ok := v.gesture.Tick(t.term, col, row, float64(v.pointer[0]*v.scale), float64(v.pointer[1]*v.scale), v.geometry(), false); ok {
		v.setSelection(&s)
	}
}

// report reports the pointer to the program; t.mu is held.
func (v *view) report(ev ui.InputEvent) bool {
	t := v.t
	if v.mouse == nil {
		m, err := vt.NewMouseEncoder()
		if err != nil {
			return false
		}
		v.mouse = m
	}
	button := []int{vt.ButtonLeft, vt.ButtonRight, vt.ButtonMiddle}
	var action vt.MouseAction
	b := vt.ButtonNone
	switch ev.Kind {
	case ui.InputPointerDown:
		action = vt.MousePress
		v.reporting = true
		// The program takes the click: a selection left from before goes.
		t.term.SetSelection(nil)
	case ui.InputPointerUp:
		action = vt.MouseRelease
		v.reporting = false
	default:
		action = vt.MouseMotion
	}
	if ev.Button >= 0 && ev.Button < len(button) {
		b = button[ev.Button]
	}
	pressed := v.reporting
	v.mouse.Sync(t.term, v.ox*2+v.cols*v.cellW, v.oy*2+v.rows*v.cellH, v.cellW, v.cellH, v.ox, v.oy, pressed)
	out := v.mouse.Encode(action, b, vtMods(ev.Mods), ev.X*v.scale, ev.Y*v.scale)
	if len(out) > 0 {
		col, row := v.cellAt(ev.X, ev.Y)
		t.input(Event{Type: "mouse", Mouse: action, Button: b, Mods: vtMods(ev.Mods), X: col, Y: row}, out)
	}
	return ev.Kind != ui.InputPointerMove || len(out) > 0
}

// scroll scrolls the scrollback, or reports the wheel to the program.
func (v *view) scroll(ev ui.InputEvent) bool {
	t := v.t
	if v.cellH == 0 {
		return false
	}
	ch := float32(v.cellH) / v.scale
	dy := ev.DY
	if !ev.Precise {
		dy = dy / 40 * 3 * ch // a notch scrolls three rows
	}
	v.scrolled += dy
	rows := int(v.scrolled / ch)
	v.scrolled -= float32(rows) * ch
	if rows == 0 {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.term == nil {
		return false
	}
	switch {
	case t.term.MouseTracking() && ev.Mods&ui.Shift == 0:
		if v.mouse == nil {
			m, err := vt.NewMouseEncoder()
			if err != nil {
				return false
			}
			v.mouse = m
		}
		v.mouse.Sync(t.term, v.ox*2+v.cols*v.cellW, v.oy*2+v.rows*v.cellH, v.cellW, v.cellH, v.ox, v.oy, false)
		button, step := vt.WheelDown, 1
		if rows < 0 {
			button, step = vt.WheelUp, -1
		}
		col, row := v.cellAt(ev.X, ev.Y)
		for range abs(rows) {
			if out := v.mouse.Encode(vt.MousePress, button, vtMods(ev.Mods), ev.X*v.scale, ev.Y*v.scale); len(out) > 0 {
				t.input(Event{Type: "wheel", Rows: step, Mods: vtMods(ev.Mods), X: col, Y: row}, out)
			}
		}
	case t.term.AltScreen() && t.term.Mode(vt.ModeAltScroll):
		// Full-screen programs scroll with the arrows (mode 1007).
		if v.keys == nil {
			var err error
			if v.keys, err = vt.NewKeyEncoder(); err != nil {
				return false
			}
		}
		v.keys.Sync(t.term, false)
		key := vt.KeyArrowDown
		if rows < 0 {
			key = vt.KeyArrowUp
		}
		for range abs(rows) {
			k := vt.KeyEvent{Action: vt.KeyPress, Key: key}
			t.input(Event{Type: "key", Key: k}, v.keys.Encode(k))
		}
	default:
		t.term.ScrollBy(rows)
	}
	return true
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// shiftedText returns what a key types with Shift on a US keyboard.
func shiftedText(k ui.Key, unshifted rune) string {
	for r, key := range shifted {
		if key == k {
			return string(r)
		}
	}
	if 'a' <= unshifted && unshifted <= 'z' {
		return string(unshifted - 'a' + 'A')
	}
	return string(unshifted)
}
