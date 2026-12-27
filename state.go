package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// Tab is a tab of the window: a window of the server's session, whose
// layout the server owns and the app shows.
type Tab struct {
	// ID is the app's stable key of the server's window ID, WID.
	ID  int
	WID string
	// Name is the label the user gave the tab, "" to follow its panes.
	Name string
	// Root is the tiled layout, nil once its last tiled pane floated;
	// Floats are the floating layers above it, back to front.
	Root   *Node
	Floats []*Float
	// Focus is the focused pane; Zoom the tiled pane that fills the tab
	// behind the floating layers, and FloatZoom the floating one that fills
	// it in front of everything, each nil when none does.
	Focus     *Pane
	Zoom      *Pane
	FloatZoom *Pane
}

// Float is a floating layer of a tab: panes in a tree of splits of their
// own, at Bounds, x, y, width and height as fractions of the tab.
type Float struct {
	ID        string
	Bounds    [4]float64
	Minimized bool
	Root      *Node
}

// Node is a leaf of a layout, with Pane set, or a split of A and B: A
// above B when Vertical, else A left of B, A taking Ratio (0..1) of the
// room. Parent is nil at the root.
type Node struct {
	ID       int
	Pane     *Pane
	Parent   *Node
	Vertical bool
	Ratio    float32
	A, B     *Node
}

// Pane is a terminal attached to a server block, whichever creator made
// it; a block without one shows as a placeholder naming its creator. It
// holds atomics, so it must not be copied once in use.
type Pane struct {
	ID      int
	Block   string
	Creator string
	Tab     *Tab
	Node    *Node
	// Float is the floating layer the pane is in, nil in the tiled one.
	Float  *Float
	term   *terminal.Terminal
	stream *rex.Stream
	// away is why the block can't take calls now, nil while it can; asked
	// counts the times the pane asked whether its block has a terminal, and
	// bare is whether the last answer was no (open).
	away  *rex.Availability
	asked int
	bare  bool

	// info is what the server last said runs in the block, title the last
	// title its program set.
	info  rex.BlockInfo
	title string
	// folder is the one a block of another creator's than the terminal's
	// last said it is in: Rex's file browser runs no process to ask.
	folder string
	// lastData and lastInput are when the block last printed and the user
	// last typed into it, in Unix nanoseconds; the stream's goroutine
	// writes lastData.
	lastData, lastInput atomic.Int64
	// attention is set when the pane rang or its program finished out of
	// sight, until it is seen.
	attention bool
	// hoverFocus is whether the pointer was over it last frame, for Focus
	// Follows Mouse.
	hoverFocus bool
	// bounds is where its card was last frame.
	bounds ui.Rect
	// closed is set once its block went or the window let go of it.
	closed   bool
	startDir string
	// name is a label someone gave the block, "" for none; owner the
	// client whose size and colours the block takes, per the last view.
	name  string
	owner string
	// walk is an onboarding block's walkthrough (onboarding.go).
	walk *walk
}

// shared is what the app's windows share: one connection to each host's
// server, as Rex's app is one client of each however many windows it
// has, what it knows of their sessions, and the keymap.
type shared struct {
	// conns are the app's connections to hosts' servers: this machine's
	// first, then each remote host's it connects to (remote.go).
	conns []*hostConn
	// closedAt are when the undoable closes were, the latest last.
	closedAt []time.Time
	// host is the machine the app runs on; hosts are those the palette's
	// host pages list.
	host  rex.HostInfo
	hosts []hostEntry
	// tailnet is built-in Tailscale on this machine's server (tailnet.go).
	tailnet tailnetState
	// windows are the app's windows, in the order they opened, focused
	// the one that drew with the focus last; listening is whether the app
	// takes this machine's server's events.
	winMu     sync.Mutex
	windows   []*App
	focused   *App
	listening bool
	// makeWindow gives a new window its window on the screen; tests give
	// none.
	makeWindow func(a *App)
	// menuKeys are the keys the menu bar runs, which shortcuts leaves;
	// menuFind whether the menus were made with the find bar open.
	menuKeys map[string]bool
	menuFind bool
	// bound and keyModes are the keymap the server resolved for the app,
	// nil until it has.
	bound    []keyBinding
	keyModes map[string]keyMode
	// keymapAsked counts the requests for the keymap, and keymapShown is
	// the number of the one it answers; main thread only.
	keymapAsked, keymapShown int
	// serverActions are the server's actions the keymap lists: the
	// configuration file's and the blocks'.
	serverActions []serverAction
	// world is what the app knows of every session, for the sidebar.
	world *world
	// diag is Rex Diagnostics' window, nil when closed; restart stops the
	// server and connects to a new one, Client.Restart but in tests.
	diag    *diagnostics
	restart func(c *rex.Client, pid int) (*rex.Client, error)
	// settings is the Settings window, nil when closed.
	settings *settingsWindow
	// quick is the quick terminal's window, nil until it opens.
	quickWin *App
	// tray is the app's icon in the menu bar, nil when Show App Icon
	// leaves it out.
	tray *mygo.Tray
	// watching is set once watchSettings runs.
	watching atomic.Bool
	// appQuitting is set once the app quits, whose windows then close to
	// come back at the next launch (keepWorkspace).
	appQuitting bool
}

// App is one window of the app, showing one session of a host's server.
type App struct {
	*shared
	// hostConn is the connection to the host of the shown session.
	*hostConn
	sidebarState
	// gesture follows a trackpad pinch (gestures.go).
	gesture gesture
	// taken are the keys shortcuts took this frame, kept between frames
	// to make no map on each.
	taken map[combo]bool
	// win is the window, nil without one; the main thread sets it under
	// postMu (setWindow), as other goroutines read it (window).
	win *mygo.Window
	// places is Navigate Back and Forward's history.
	places places
	// quick is set on the quick terminal's window (visibility.go).
	quick bool
	// stateKey is what mygo keeps the window's frame under (workspace.go).
	stateKey string
	// closeWindow closes the window, nil without one; tests set their own.
	closeWindow func()
	// err is the error banner's text.
	err string
	// asking is the question before closing work, pasting the one before
	// a paste that could run commands.
	asking  *question
	pasting *pasteQuestion

	// session is the shown session, revision the view revision the tabs
	// show.
	session  string
	revision uint64
	tabs     []*Tab
	active   int
	// only is the one tab (WID) a torn-off tab's window shows, "" in
	// another; torn are this window's tabs torn off, by WID, to their
	// windows; picked the tabs shift-click picked to drag together.
	only   string
	torn   map[string]*App
	picked map[string]bool
	// spring is the tab a dragged pane hovers over, and since when.
	spring struct {
		wid   string
		since time.Time
	}
	// panes are by block ID; claimed are the blocks the app asked to own,
	// which take its panes' sizes while it does.
	panes   map[string]*Pane
	claimed map[string]bool
	// keys are the stable int keys of server IDs, nextID the last one
	// handed out.
	keys   map[string]int
	nextID int
	// infos are the blocks' last infos, by ID.
	infos map[string]rex.BlockInfo

	// focusReq asks the view to give a pane's terminal the keyboard focus.
	focusReq *Pane
	// dark is whether the window was dark last frame; themed whether its
	// terminals' blocks have its colours.
	dark, themed bool
	// toolbarRevealed and headerRevealed are until when Reveal Toolbar and
	// Reveal Pane Header override the hiding behaviours; toolbarHot is
	// whether the pointer was where a hidden toolbar shows, last frame.
	toolbarRevealed, headerRevealed time.Time
	toolbarHot                      bool
	// area is where the selected tab's panes were last frame: floating
	// bounds are fractions of it.
	area ui.Rect

	// The palette, the host popover, the tab hover card and a tab's
	// rename.
	paletteOpen  bool
	paletteQuery string
	paletteSel   int
	hostOpen     bool
	card         tabCard
	renaming     *Tab
	renameText   string
	renameFocus  bool
	quitting     bool
	focusedWin   bool
	title        string
	// notice is the window's banner; badged the last Dock badge count;
	// seenNow the panes the user looked at last frame.
	notice  *notice
	badged  int
	seenNow map[string]bool
	// paletteFor is what the palette lists; paletteSessions Change
	// Session…'s list; paletteWhy why Go to Directory or Insert Path lists
	// nothing; switcherView the New Quick Switcher's view; valueSetting the
	// setting whose values it lists; prompt a script's question it asks;
	// recording Change Shortcut…'s action being recorded.
	paletteFor      paletteKind
	paletteSessions []sessionInfo
	paletteWhy      string
	switcherView    int
	valueSetting    *setting
	prompt          *shownPrompt
	recording       *recording
	// pending are the keys of a sequence so far, hinting whether key hints
	// showed, entered the modes entered, latest last.
	pending []string
	hinting bool
	entered []activeMode
	// caught is whether catchKeys keeps the keyboard, held whether a key
	// it caught is still down.
	caught, held bool
	// find and copy are the find bar and copy mode, nil when closed.
	find *findBar
	copy *copyMode

	// posted are changes queued for the next frame (post), under postMu.
	postMu sync.Mutex
	posted []func()
	// services lets menu callbacks ask for a frame.
	services ui.Services
}

// post queues fn for the next frame; any goroutine may call it.
func (a *App) post(fn func()) {
	a.postMu.Lock()
	a.posted = append(a.posted, fn)
	a.postMu.Unlock()
}

// setWindow sets the window, nil for none, and what closes it.
func (a *App) setWindow(win *mygo.Window) {
	a.postMu.Lock()
	defer a.postMu.Unlock()
	a.win, a.closeWindow = win, nil
	if win != nil {
		a.closeWindow = win.Close
	}
}

// window is the window, nil without one, for any goroutine.
func (a *App) window() *mygo.Window {
	a.postMu.Lock()
	defer a.postMu.Unlock()
	return a.win
}

// update runs fn on the main thread, in the window, or in the next frame
// of a view without one.
func (a *App) update(fn func()) {
	if win := a.window(); win != nil {
		win.Update(fn)
	} else {
		a.post(fn)
	}
}

// later changes the tab and pane tree once the frame being built is done,
// as changing it mid-build would pull elements from under the build.
func (a *App) later(c *ui.Context, fn func()) {
	a.post(fn)
	c.Invalidate()
}

// runPosted runs what was posted, in order. It runs them outside the lock,
// so one may post again, for the next call.
func (a *App) runPosted() {
	a.postMu.Lock()
	fns := a.posted
	a.posted = nil
	a.postMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// id hands out the next key, from 1; main thread only.
func (a *App) id() int {
	a.nextID++
	return a.nextID
}

// key returns the key of a server's ID, the same as long as the app runs.
func (a *App) key(id string) int {
	if a.keys == nil {
		a.keys = map[string]int{}
	}
	k, ok := a.keys[id]
	if !ok {
		k = a.id()
		a.keys[id] = k
	}
	return k
}

// tab is the active tab, nil when there is none.
func (a *App) tab() *Tab {
	if a.active < 0 || a.active >= len(a.tabs) {
		return nil
	}
	return a.tabs[a.active]
}

// panes are the panes under n in reading order, A's before B's; nil for a
// nil node.
func (n *Node) panes() []*Pane {
	if n == nil {
		return nil
	}
	if n.Pane != nil {
		return []*Pane{n.Pane}
	}
	return append(n.A.panes(), n.B.panes()...)
}

// panes returns a tab's panes: the tiled ones, then each floating
// layer's, back to front.
func (t *Tab) panes() []*Pane {
	out := t.Root.panes()
	for _, f := range t.Floats {
		out = append(out, f.Root.panes()...)
	}
	return out
}

// zoomed returns the zoomed pane of p's layer: the tiled layout's zoom,
// or the floating layers'.
func (t *Tab) zoomed(p *Pane) *Pane {
	if p.Float != nil {
		return t.FloatZoom
	}
	return t.Zoom
}

// setFocus shows p as the tab's focused pane, here only (focus asks the
// server), and as seen. A nil pane changes nothing.
func (t *Tab) setFocus(p *Pane) {
	if p == nil {
		return
	}
	t.Focus = p
	p.attention = false
	markRead(p.Block)
}

// call calls a server method on the window's session, adding session_id
// to params, which must not be nil; an error shows in the banner.
func (a *App) call(method string, params map[string]any, out any) error {
	params["session_id"] = a.session
	err := a.client.Call(method, params, out)
	if err != nil {
		log.Printf("%s: %v", method, err)
		a.err = err.Error()
	}
	return err
}

// newWindow opens a window of the app's on a session, or with none, on
// the server's first session no window shows, or a new one. A session
// shows in one window at a time: the client has one stream of a block.
func (s *shared) newWindow(session string) *App { return s.openWindow(&App{shared: s}, session) }

// openWindow opens a window of the app's, a, as newWindow does.
func (s *shared) openWindow(a *App, session string) *App {
	s.winMu.Lock()
	if a.stateKey == "" && !a.quick {
		a.stateKey = s.freeKey()
	}
	s.windows = append(s.windows, a)
	s.winMu.Unlock()
	if a.hostConn == nil {
		a.hostConn = s.local()
	}
	// The world exists before the window does: on Windows creating it
	// paints the first frame at once, and that frame reads the world.
	if s.world == nil {
		s.world = newWorld()
	}
	if s.makeWindow != nil {
		s.makeWindow(a)
	}
	s.placeAppIcon()
	if !s.listening {
		s.listening = true
		h := s.local()
		h.client.OnEvent(func(e rex.Event) { s.onEvent(h, e) })
		a.loadKeymap(a.keymapArgs())
		go s.watch(h)
	}
	if session == "" {
		session = a.freeSession(nil)
	}
	if session != "" {
		a.showSession(session)
	}
	return a
}

// shownIn is the other window that shows a session, nil when none does.
func (a *App) shownIn(id string) *App {
	a.winMu.Lock()
	defer a.winMu.Unlock()
	for _, w := range a.windows {
		if w != a && w.session == id && w.only == "" {
			return w
		}
	}
	return nil
}

// goToSession shows a session in the window, or, when another window
// shows it, brings that window to the front.
func (a *App) goToSession(id string) {
	if w := a.shownIn(id); w != nil {
		if w.win != nil {
			w.win.Focus()
		}
		return
	}
	a.showSession(id)
}

// closed forgets a window that closed; the last one to close takes the
// connection with it, the blocks going on in the server.
func (a *App) closed() {
	a.quitting = true
	a.keepWorkspace() // as it is now, before forget empties it
	if from := a.tornFrom(); from != nil {
		wid := a.only
		defer from.update(func() { from.putBack(wid) })
	}
	a.forget()
	s := a.shared
	s.winMu.Lock()
	s.windows = slices.DeleteFunc(s.windows, func(o *App) bool { return o == a })
	last := len(s.windows) == 0
	s.winMu.Unlock()
	if s.quickWin == a {
		s.quickWin = nil
	}
	a.setWindow(nil)
	if last {
		// A copy: dropHost takes each out of s.conns.
		for _, h := range slices.Clone(s.conns[1:]) {
			s.dropHost(h)
		}
		s.local().client.Close()
		// The next window connects anew: a session kept with this connection
		// would be shown through it.
		s.world.dropHost(s.local())
		s.listening, s.local().attached = false, nil
	}
	s.keepWorkspace()
	s.placeAppIcon()
}

// front is the window actions without one of their own run in: the one
// that had the focus last, else the one opened last, the quick terminal
// only when no other is open; nil when none is open. It asks no window,
// as the client's goroutine calls it while the main thread may wait on
// the client.
func (s *shared) front() *App {
	s.winMu.Lock()
	defer s.winMu.Unlock()
	if slices.Contains(s.windows, s.focused) {
		return s.focused
	}
	for i := len(s.windows) - 1; i >= 0; i-- {
		if !s.windows[i].quick {
			return s.windows[i]
		}
	}
	if len(s.windows) == 0 {
		return nil
	}
	return s.windows[0]
}

// eachWindow runs fn for each window, on its main thread.
func (s *shared) eachWindow(fn func(a *App)) {
	s.winMu.Lock()
	ws := slices.Clone(s.windows)
	s.winMu.Unlock()
	for _, w := range ws {
		w.update(func() { fn(w) })
	}
}

// sessionInfo is a session as session.list gives it.
type sessionInfo struct {
	ID    string `json:"session_id"`
	Label string `json:"label"`
	// host is the host the session runs on.
	host *hostConn
}

// hostName names the host a session runs on.
func (ss sessionInfo) hostName() string {
	if ss.host != nil {
		return ss.host.hostName()
	}
	return thisMachine()
}

// hostOf is the host of a session, the window's when the app knows of
// none, as for a session just made.
func (a *App) hostOf(session string) *hostConn {
	if h := a.sessionHost(session); h != nil {
		return h
	}
	return a.hostConn
}

// sameHost reports whether two sessions run on one host.
func (a *App) sameHost(x, y string) bool { return a.hostOf(x) == a.hostOf(y) }

// sessions lists the server's sessions, in its order.
func (a *App) sessions() []sessionInfo {
	var list struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	if err := a.client.Call("session.list", map[string]any{}, &list); err != nil {
		a.err = err.Error()
		return nil
	}
	return list.Sessions
}

// freeSession is the first of the server's sessions in prefer, then in
// its order, that no other window shows, or a new one when there is none.
func (a *App) freeSession(prefer []string) string {
	list := a.sessions()
	for _, s := range list {
		prefer = append(prefer, s.ID)
	}
	for _, id := range prefer {
		if id != a.session && slices.ContainsFunc(list, func(s sessionInfo) bool { return s.ID == id }) && a.shownIn(id) == nil {
			return id
		}
	}
	return a.createSession()
}

// createSession makes a session, with a label the server picks.
func (a *App) createSession() string {
	var s struct {
		ID string `json:"session_id"`
	}
	if err := a.client.Call("session.create", map[string]any{}, &s); err != nil {
		a.err = err.Error()
		return ""
	}
	return s.ID
}

// showSession makes the window show a session, of whichever host has it,
// attaching to it first, with a tab in home when it has none.
func (a *App) showSession(id string) {
	if id == a.session {
		return
	}
	a.forget()
	if h := a.sessionHost(id); h != nil {
		a.hostConn = h
	}
	a.session = id
	if !a.attached[id] {
		if a.call("session.attach", map[string]any{}, nil) != nil {
			return
		}
		if a.attached == nil {
			a.attached = map[string]bool{}
		}
		a.attached[id] = true
	}
	a.refreshInfos()
	a.sync()
	if len(a.tabs) == 0 && a.only == "" {
		home, _ := os.UserHomeDir()
		a.newTab(home)
	}
	if t := a.tab(); t != nil {
		a.focusReq = t.Focus
	}
}

// sessionHost is the host of a session the app knows of, nil for one it
// does not, as one just made.
func (s *shared) sessionHost(id string) *hostConn {
	s.world.mu.Lock()
	defer s.world.mu.Unlock()
	if i := slices.IndexFunc(s.world.sessions, func(ss sessionInfo) bool { return ss.ID == id }); i >= 0 {
		return s.world.sessions[i].host
	}
	return nil
}

// forget lets go of the session the window shows: its panes' terminals
// detach, their blocks going on.
func (a *App) forget() {
	// Its tabs' torn-off windows show the session now, each all its tabs.
	for _, w := range a.torn {
		w.update(func() { w.only = ""; w.sync() })
	}
	a.torn, a.picked = nil, nil
	for _, p := range a.panes {
		p.closed = true
		if p.term != nil {
			p.term.Close()
		}
	}
	a.tabs, a.active, a.panes, a.claimed, a.revision = nil, 0, nil, nil, 0
	a.focusReq, a.renaming, a.session = nil, nil, ""
}

// onEvent takes an event of a host's client, on its goroutine: a request
// to perform an action goes to the front window, a notification shows
// once, and a session's events go to each window, which takes those of
// its own session and blocks.
func (s *shared) onEvent(h *hostConn, e rex.Event) {
	s.worldEvent(h, e)
	switch e.Type {
	case "client_perform_requested":
		if w := s.front(); w != nil {
			w.performFor(h, e.Payload)
		}
		return
	case "client_prompt_requested", "client_prompt_ended":
		s.prompted(h, e)
		return
	case "client_call_requested":
		// Only the home server's actions call other hosts.
		if h.remote == nil {
			s.relayCall(h, e.Payload)
		}
		return
	case "keymap_changed":
		// The keymap is this machine's server's (keymap.go).
		if w := s.front(); w != nil && h.remote == nil {
			w.update(func() { go w.loadKeymap(w.keymapArgs()) })
		}
		return
	case "session_destroyed":
		var p struct {
			ID string `json:"session_id"`
		}
		json.Unmarshal(e.Payload, &p)
		s.eachWindow(func(w *App) { w.sessionGone(p.ID) })
		return
	case "event_dropped":
		s.dropped(h, e.Payload)
		return
	}
	var se rex.SessionEvent
	var block struct {
		BlockID string `json:"block_id"`
	}
	if e.Type == "session_event" && json.Unmarshal(e.Payload, &se) == nil && json.Unmarshal(se.Event.Payload, &block) == nil {
		switch se.Event.Type {
		case "block_closed":
			if w := s.front(); w != nil {
				w.update(func() { h.forwardClosed(block.BlockID) })
			}
		case "block_event":
			var be struct {
				Name    string `json:"name"`
				Payload struct {
					Title string `json:"title"`
					Body  string `json:"body"`
				} `json:"payload"`
			}
			if json.Unmarshal(se.Event.Payload, &be) == nil && be.Name == "desktop_notification" {
				s.desktopNotification(block.BlockID, be.Payload.Title, be.Payload.Body)
				return
			}
		}
	}
	s.winMu.Lock()
	ws := slices.Clone(s.windows)
	s.winMu.Unlock()
	for _, w := range ws {
		w.onEvent(h, e)
	}
}

// dropped takes an event_dropped: the server could not send an event as
// big as it was, so what it would have changed is read again. Events of
// the server's own, which the app takes whole, are taken as if they had
// come; a session's events read the session's view, its label or the
// block they name.
func (s *shared) dropped(h *hostConn, raw json.RawMessage) {
	var d struct {
		EventType string `json:"event_type"`
		SessionID string `json:"session_id"`
		BlockID   string `json:"block_id"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || d.EventType == "" {
		log.Printf("event_dropped: %v: %s", err, raw)
		return
	}
	switch d.EventType {
	case "session_created", "session_moved", "keymap_changed":
		s.onEvent(h, rex.Event{Type: d.EventType})
	case "session_destroyed":
		p, _ := json.Marshal(map[string]string{"session_id": d.SessionID})
		s.onEvent(h, rex.Event{Type: d.EventType, Payload: p})
	case "session_label_changed":
		go s.refreshSessions(h)
	default:
		// The other events of the server's, as a client's, change nothing
		// the app shows.
		if d.SessionID == "" {
			return
		}
		go s.refreshView(h, d.SessionID)
		s.eachWindow(func(w *App) {
			if w.session == d.SessionID {
				w.sync()
			}
		})
		if d.BlockID != "" {
			go s.refreshBlock(h, d.SessionID, d.BlockID)
		}
	}
}

// sessionGone takes a destroyed session: the client is no longer attached
// to it, and a window that showed it shows the first session left that no
// window shows, or a new one.
func (a *App) sessionGone(id string) {
	delete(a.attached, id)
	if a.session == id && a.only != "" {
		a.closeSelf()
		return
	}
	if a.session == id {
		a.forget()
		a.showSession(a.freeSession(nil))
	}
}

// onEvent takes an event of a session on host h, on its client's
// goroutine: a view of the window's session newer than the tabs show is
// fetched on the main thread, and a block's events reach its pane there.
func (a *App) onEvent(h *hostConn, e rex.Event) {
	var se rex.SessionEvent
	if e.Type != "session_event" || json.Unmarshal(e.Payload, &se) != nil {
		return
	}
	switch se.Event.Type {
	case "session_view_changed":
		var p struct {
			Revision uint64 `json:"revision"`
		}
		if json.Unmarshal(se.Event.Payload, &p) != nil {
			return
		}
		a.update(func() {
			if se.SessionID == a.session && p.Revision > a.revision {
				a.sync()
			}
		})
	case "block_event":
		var be struct {
			BlockID string          `json:"block_id"`
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(se.Event.Payload, &be) == nil {
			a.blockEvent(h, be.BlockID, be.Name, be.Payload)
		}
	case "block_availability_changed":
		// The view says it too, but a sync may miss a block that went and
		// came back in between, whose terminal is a new one.
		var b rex.ViewBlock
		if json.Unmarshal(se.Event.Payload, &b) == nil {
			a.update(func() {
				if p := a.panes[string(b.BlockID)]; p != nil {
					a.setAway(p, b.Availability)
				}
			})
		}
	}
}

// blockEvent takes an event of a block's on host h: its title, its bell,
// and what runs in it.
func (a *App) blockEvent(h *hostConn, id, name string, payload json.RawMessage) {
	var ev struct {
		Title string `json:"title"`
		Pwd   string `json:"pwd"`
	}
	json.Unmarshal(payload, &ev)
	switch name {
	case "pwd_changed":
		a.update(func() {
			if p := a.panes[id]; p != nil && p.Creator != rex.TerminalCreator {
				p.folder = folderOf(ev.Pwd)
			}
		})
	case "title_changed":
		a.update(func() {
			if p := a.panes[id]; p != nil {
				p.title = ev.Title
			}
		})
	case "bell":
		a.update(func() {
			if p := a.panes[id]; p != nil {
				a.ring(p)
			}
		})
	case "step_changed":
		a.update(func() {
			if p := a.panes[id]; p != nil {
				a.takeStep(p, payload)
			}
		})
	case "process_changed":
		in, err := h.client.ProcessChanged(id, payload)
		if err == nil {
			a.update(func() { a.applyOne(in) })
		}
	}
}

// sync fetches the session's view and shows it. A terminal takes the
// size its owner asks for, so the app gets in line for each block it
// shows that it did not start, and owns those no other client does.
func (a *App) sync() {
	var v rex.SessionView
	if a.call("session.view", map[string]any{}, &v) != nil {
		return
	}
	a.show(v)
	if a.claimed == nil {
		a.claimed = map[string]bool{}
	}
	var claim []string
	for id := range a.panes {
		if !a.claimed[id] {
			a.claimed[id] = true
			claim = append(claim, id)
		}
	}
	if len(claim) > 0 {
		a.call("session.own_block", map[string]any{"block_ids": claim, "mode": "request"}, nil)
	}
}

// show makes the tabs those of a view of the session: tabs and panes it
// still has stay, their terminals attached; those it lost close.
func (a *App) show(v rex.SessionView) {
	if a.panes == nil {
		a.panes = map[string]*Pane{}
	}
	var focusBefore, zoomBefore, floatZoomBefore *Pane
	if t := a.tab(); t != nil {
		focusBefore, zoomBefore, floatZoomBefore = t.Focus, t.Zoom, t.FloatZoom
	}
	hadTabs := len(a.tabs) > 0
	byWID := map[string]*Tab{}
	for _, t := range a.tabs {
		byWID[t.WID] = t
	}
	live := map[string]bool{}
	blocks := map[string]rex.ViewBlock{}
	for _, w := range v.Windows {
		for _, l := range w.Layers {
			for _, b := range l.Blocks {
				blocks[string(b.BlockID)] = b
			}
		}
	}
	var tabs []*Tab
	active, wasActive := -1, ""
	if t := a.tab(); t != nil {
		wasActive = t.WID
	}
	for _, w := range v.Windows {
		wid := string(w.WindowID)
		if a.only != "" && wid != a.only {
			continue
		}
		t := byWID[wid]
		if t == nil {
			t = &Tab{ID: a.key(wid), WID: wid}
		}
		t.Name = w.Label
		if t.Name == rex.DefaultWindowLabel(wid) {
			t.Name = ""
		}
		// A torn-off tab's panes are its window's.
		if a.torn[wid] != nil {
			t.Root, t.Floats, t.Focus, t.Zoom, t.FloatZoom = nil, nil, nil, nil, nil
			tabs = append(tabs, t)
			continue
		}
		// The first layer is the tiled one; any others float above it.
		t.Root = a.layoutNode(w.Layers[0].Layout, t, nil, live, blocks)
		for _, p := range t.Root.panes() {
			p.Float = nil
		}
		t.Floats = nil
		for _, l := range w.Layers[1:] {
			f := &Float{ID: string(l.LayerID), Bounds: l.Bounds, Minimized: l.State == "minimized"}
			f.Root = a.layoutNode(l.Layout, t, nil, live, blocks)
			for _, p := range f.Root.panes() {
				p.Float = f
			}
			t.Floats = append(t.Floats, f)
		}
		focus := a.panes[string(w.FocusedBlockID)]
		if focus != t.Focus {
			t.setFocus(focus)
		}
		t.Zoom = a.panes[string(w.TiledZoomedBlockID)]
		t.FloatZoom = nil
		if z := w.ZoomedBlockID; z != "" && z != w.TiledZoomedBlockID {
			t.FloatZoom = a.panes[string(z)]
		}
		if w.WindowID == v.ActiveWindowID {
			active = len(tabs)
		}
		tabs = append(tabs, t)
	}
	// The session's active tab torn off, the window keeps its own, or the
	// one nearest it not torn off.
	if active < 0 {
		active = slices.IndexFunc(tabs, func(t *Tab) bool { return t.WID == wasActive && a.torn[t.WID] == nil })
	}
	if active < 0 {
		active = slices.IndexFunc(tabs, func(t *Tab) bool { return a.torn[t.WID] == nil })
	}
	active = max(active, 0)
	for id, p := range a.panes {
		if !live[id] {
			p.closed = true
			if p.term != nil {
				p.term.Close()
			}
			delete(a.panes, id)
		}
	}
	a.tabs, a.active, a.revision = tabs, active, v.Revision
	if a.renaming != nil && !slices.Contains(tabs, a.renaming) {
		a.renaming = nil
	}
	// A zoom draws the focused pane anew, which loses the keyboard focus.
	if t := a.tab(); t != nil && (t.Focus != focusBefore || t.Zoom != zoomBefore || t.FloatZoom != floatZoomBefore) {
		a.focusReq = t.Focus
	}
	// The last tab closing does as Closing Last Tab says; a session that
	// had none, as on a launch, gets a tab from start instead.
	switch {
	case a.only != "" && len(tabs) == 0:
		a.update(a.closeSelf)
	case hadTabs && len(tabs) == 0:
		a.update(a.lastTabClosed)
	}
}

// layoutNode makes the node of a layout, its panes those of the blocks the app
// has, or new ones attached to theirs.
func (a *App) layoutNode(l *rex.ViewNode, t *Tab, parent *Node, live map[string]bool, blocks map[string]rex.ViewBlock) *Node {
	if l == nil {
		return nil
	}
	if l.Split == nil {
		id := string(l.BlockID)
		p := a.panes[id]
		if p == nil {
			in := a.infos[id]
			p = &Pane{ID: a.key(id), Block: id, Creator: blocks[id].CreatorName, info: in, startDir: in.Dir, away: blocks[id].Availability}
			if p.away == nil {
				a.open(p)
			}
			a.panes[id] = p
		} else {
			a.setAway(p, blocks[id].Availability)
		}
		live[id] = true
		p.name = userLabel(blocks[id])
		p.owner = string(blocks[id].Owner)
		n := &Node{ID: p.ID, Pane: p, Parent: parent}
		p.Tab, p.Node = t, n
		return n
	}
	sp := l.Split
	n := &Node{ID: a.key(string(sp.SplitID)), Parent: parent, Vertical: sp.Direction == "vertical", Ratio: float32(sp.Ratio)}
	n.A, n.B = a.layoutNode(sp.Before, t, n, live, blocks), a.layoutNode(sp.After, t, n, live, blocks)
	return n
}

// blockCall calls a method of a block's by its short name, as any
// creator's block may have a terminal.
func blockCall(c *rex.Client, session, block, method string, out any) error {
	return c.Call("block.method", map[string]any{"session_id": session, "block_id": block, "method": method, "args": map[string]any{}}, out)
}

// readTitle reads the title of a block's terminal.
func readTitle(c *rex.Client, session, block string) (string, error) {
	var t struct {
		Title string `json:"title"`
	}
	err := blockCall(c, session, block, "title", &t)
	return t.Title, err
}

// hasTerminal asks the server whether a block has a terminal: whether its
// ui lists one, or, from a server that says no ui to the app's API
// revision, whether it has a terminal's methods. Two blocks of one creator
// can differ, as Rex's file browser and its file system do.
func hasTerminal(c *rex.Client, session, block string) bool {
	var d struct {
		Block rex.ViewBlock `json:"block"`
		API   struct {
			Methods map[string]json.RawMessage `json:"methods"`
		} `json:"api"`
	}
	if err := c.Call("session.describe_block", map[string]any{"session_id": session, "block_id": block}, &d); err != nil {
		log.Printf("session.describe_block: %v", err)
		return false
	}
	if d.Block.UI != nil {
		return slices.Contains(d.Block.UI, "terminal")
	}
	for _, m := range []string{"resize", "set_theme", "title", "write"} {
		if _, ok := d.API.Methods[m]; !ok {
			return false
		}
	}
	return true
}

// open shows a pane's block, which can take calls: its terminal, sized by
// the view as it draws it, or its walkthrough. A block of another creator's
// is asked about first, on another goroutine, as a plugin's may keep a call
// waiting.
func (a *App) open(p *Pane) {
	c, session := a.client, a.session
	switch p.Creator {
	case rex.TerminalCreator:
		p.title, _ = readTitle(c, session, p.Block)
		a.attach(p, 80, 24)
		return
	case rex.OnboardingCreator:
		a.loadWalk(p)
		return
	}
	p.asked++
	asked := p.asked
	// then runs fn unless the pane closed, or its block went, meanwhile.
	then := func(fn func()) {
		a.update(func() {
			if !p.closed && p.asked == asked {
				fn()
			}
		})
	}
	go func() {
		has := hasTerminal(c, session, p.Block)
		then(func() {
			p.title, p.folder, p.bare = "", "", !has
			if !has {
				return
			}
			a.attach(p, 80, 24)
		})
		if !has {
			return
		}
		if title, err := readTitle(c, session, p.Block); err == nil {
			then(func() {
				if p.title == "" { // else an event brought a later one
					p.title = title
				}
			})
		}
		var in struct {
			Pwd string `json:"pwd"`
		}
		if blockCall(c, session, p.Block, "pwd", &in) == nil {
			then(func() {
				if p.folder == "" {
					p.folder = folderOf(in.Pwd)
				}
			})
		}
	}()
}

// folderOf is the folder a program's report names, a file:// URL or a
// path, "" for neither.
func folderOf(pwd string) string {
	if u, err := url.Parse(pwd); err == nil && u.Scheme == "file" {
		return pathOf(u)
	}
	if filepath.IsAbs(pwd) {
		return pwd
	}
	return ""
}

// setAway takes why a pane's block can't take calls, nil once it can. The
// pane lets go of the terminal of a block that went, and once it is back
// asks what it has now, which may be something else.
func (a *App) setAway(p *Pane, away *rex.Availability) {
	was := p.away
	p.away = away
	if away == nil {
		if was != nil {
			a.open(p)
		}
		return
	}
	p.asked++
	if p.term == nil {
		return
	}
	if a.find != nil && a.find.pane == p {
		// Its field may have the keyboard, which a window in the
		// background does not say.
		if a.find.typing || !a.focusedWin {
			a.refocus()
		}
		a.closeFind()
	}
	if a.copy != nil && a.copy.pane == p {
		a.exitCopyMode()
	}
	go p.term.Close() // which may wait for the server
	p.term, p.stream = nil, nil
}

// setTheme gives a pane's block the colours its terminal shows, light or
// dark, as Rex's app does, so that the server answers the programs that
// ask for them.
func (a *App) setTheme(p *Pane, dark bool) {
	th, scheme := lightTerm, "light"
	if dark {
		th, scheme = darkTerm, "dark"
	}
	hex := func(c ui.Color) string { return fmt.Sprintf("#%02x%02x%02x", c.R, c.G, c.B) }
	var palette []string
	for i, c := range append(th.Palette[:], th.Extended...) {
		palette = append(palette, fmt.Sprintf("%d=%s", i, hex(c)))
	}
	args := map[string]any{"foreground": hex(th.Foreground), "background": hex(th.Background), "cursor": hex(th.Cursor), "palette": palette, "scheme": scheme}
	in := map[string]any{"session_id": a.session, "block_id": p.Block, "method": "set_theme", "args": args}
	said := func(err error) {
		if err != nil {
			log.Printf("set_theme: %v", err)
		}
	}
	if p.Creator == rex.TerminalCreator {
		said(a.client.Call("block.method", in, nil))
		return
	}
	// A plugin's block may keep a call waiting.
	call := a.client.InOrder()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		said(call(ctx, "block.method", in, nil))
	}()
}

// attach makes p's terminal, attached to its block's stream at cols by
// rows.
func (a *App) attach(p *Pane, cols, rows int) {
	p.stream = a.client.Stream(a.session, p.Block, cols, rows)
	if a.themed {
		a.setTheme(p, a.dark)
	}
	p.stream.OnData = func(int) { p.lastData.Store(time.Now().UnixNano()) }
	// The stream may resize before the terminal exists: wait until attach
	// is done, made one or not.
	made := make(chan struct{})
	defer close(made)
	var term *terminal.Terminal
	p.stream.OnResize = func(cols, rows int) {
		<-made
		// The block takes its owner's size, maybe another client's, and its
		// output is drawn for that.
		if term != nil {
			term.SetScreenSize(cols, rows)
		}
	}
	cursor, noBlink, interval, force := cursorOptions()
	term, err := terminal.New(terminal.Options{
		Conn: p.stream,
		// The server answers programs' queries, as Rex's does, not the
		// terminal.
		NoAnswers:     true,
		Font:          termFont,
		Cursor:        cursor,
		NoBlink:       noBlink,
		BlinkInterval: interval,
		ForceCursor:   force,
		OptionAsAlt:   optionAsAlt(),
		Selection:     selectionOptions(),
		AnchorBottom:  prefs.TerminalAnchor == "bottom",
		Contrast:      textContrast(),
		ThemePalette:  prefs.ThemePalette,
		DisplayP3:     prefs.DisplayP3,
		Theme:         lightTerm,
		DarkTheme:     darkTerm,
		Transparent:   true,
		Input:         func(e terminal.Event) { a.input(p, e) },
		UnsafePaste:   a.confirmPaste,
		OnPaste:       func() bool { return a.pasteFiles(p) },
		OnClick:       func(c terminal.Click) bool { return a.clickLink(p, c) },
		LinkMenu:      func(m *ui.Menu, c terminal.Click) { a.linkMenu(p, m, c) },
	})
	if err != nil {
		term = nil
		log.Printf("terminal: %v", err)
		a.err = err.Error()
		return
	}
	// Attaching changes nothing in the block until a view lays it out.
	term.Resize(cols, rows)
	p.term = term
}

// ring takes a pane's bell: it asks for attention unless the user is
// looking at the pane.
func (a *App) ring(p *Pane) {
	t := a.tab()
	if t == nil || t.Focus != p || p.Tab != t || !a.focusedWin {
		p.attention = true
	}
}

// shell is the layout of a block of the user's shell in dir, or of the
// program Startup Command names.
func shell(dir string, cols, rows int) *rex.LayoutNode {
	o := blockDefaults
	o.Dir = dir
	if c := startupCommand(); c != nil {
		o.Command = c
	}
	if cols > 0 && rows > 0 {
		o.Size = &rex.TerminalSize{Columns: uint32(cols), Rows: uint32(rows)}
	}
	return &rex.LayoutNode{Block: &rex.LayoutBlock{Flavor: rex.ShellFlavor, Options: &o}}
}

// blockDefaults are the options every shell block the app makes starts
// from: none but in tests on a Rex server, where a block naming no shell
// starts the account's own login shell, which reads the user's files.
var blockDefaults rex.BlockOptions

// newTab opens a tab with a shell in dir after the active tab, nil when
// it could not.
func (a *App) newTab(dir string) *Tab {
	var w struct {
		ID string `json:"window_id"`
	}
	if a.call("session.new_window", map[string]any{"layout": shell(dir, 0, 0)}, &w) != nil {
		return nil
	}
	if a.active+1 < len(a.tabs) {
		a.call("session.move_window", map[string]any{"window_id": w.ID, "before_window_id": a.tabs[a.active+1].WID}, nil)
	}
	a.sync()
	for _, t := range a.tabs {
		if t.WID == w.ID {
			return t
		}
	}
	return nil
}

// currentDir is where new panes open: the focused pane's directory, else
// home.
func (a *App) currentDir() string {
	if t := a.tab(); t != nil && t.Focus != nil {
		if dir := cmpOr(t.Focus.info.Dir, t.Focus.folder); dir != "" {
			return dir
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

// split splits the focused pane, the new pane right of it, or below it
// when vertical.
func (a *App) split(vertical bool) { a.splitAt(vertical, false) }

// splitPane splits the focused pane as pane.split does: towards its
// direction, or with none or auto, along the pane's longer side, as Rex's
// app describes Best Fit: a pane wider than it is tall splits right,
// another down. The sides are the pane's on the screen, not in cells.
func (a *App) splitPane(args map[string]any) {
	dir, _ := args["direction"].(string)
	if t := a.tab(); (dir == "" || dir == "auto") && t != nil && t.Focus != nil {
		dir = map[bool]string{true: "right", false: "down"}[t.Focus.bounds.W >= t.Focus.bounds.H]
	}
	a.splitAt(dir == "up" || dir == "down", dir == "left" || dir == "up")
}

// splitAt splits the focused pane, the new pane before it (left or above)
// or after it, about half its size.
func (a *App) splitAt(vertical, before bool) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	p := t.Focus
	cols, rows := 80, 24
	if p.term != nil {
		cols, rows = p.term.Size()
		if vertical {
			rows = max(rows/2, 2)
		} else {
			cols = max(cols/2, 10)
		}
	}
	side := "after"
	if before {
		side = "before"
	}
	a.call("session.new_split", map[string]any{
		"anchor_id": p.Block, "direction": direction(vertical), "side": side,
		"layout": shell(a.currentDir(), cols, rows), "focus": true,
	}, nil)
	a.sync()
	a.autobalance()
}

// autobalance makes the tab's panes the same size after one opened or
// closed, as Autobalance Splits does.
// shortcut: Rex keeps the dividers a person dragged, and balances after a
// program's exit closes a pane too; GoRex balances them all, on its own
// splits and closes only. Upgrade when it matters.
func (a *App) autobalance() {
	if prefs.Autobalance {
		a.equalize()
	}
}

func direction(vertical bool) string {
	if vertical {
		return "vertical"
	}
	return "horizontal"
}

// closePane ends a pane's block, asking first when its program may still
// be wanted.
func (a *App) closePane(p *Pane) {
	if p.closed {
		return
	}
	a.confirmClose("this pane", []*Pane{p}, func() { a.endPane(p) })
}

func (a *App) endPane(p *Pane) {
	if p.closed {
		return
	}
	a.call("block.close", a.closing([]*Pane{p}, map[string]any{"block_id": p.Block}), nil)
	a.sync()
	a.autobalance()
}

// closeTab closes a tab and ends the blocks of its panes, asking first
// as closePane does.
func (a *App) closeTab(t *Tab) {
	a.confirmClose("this tab", t.panes(), func() { a.endTab(t) })
}

func (a *App) endTab(t *Tab) {
	if !slices.Contains(a.tabs, t) {
		return // closed by itself while the window asked
	}
	a.call("session.close_window", a.closing(t.panes(), map[string]any{"window_id": t.WID}), nil)
	a.sync()
}

// selectTab shows the ith tab, or brings its window forward when it is
// torn off.
func (a *App) selectTab(i int) {
	if i < 0 || i >= len(a.tabs) {
		return
	}
	wid := a.tabs[i].WID
	if a.torn[wid] != nil {
		a.goToTorn(wid)
		return
	}
	a.call("session.focus_window", map[string]any{"window_id": wid}, nil)
	a.sync()
	if t := a.tab(); t != nil && t.Focus != nil {
		t.Focus.attention = false
		markRead(t.Focus.Block)
		a.focusReq = t.Focus
	}
}

// moveTab moves a tab to the place of the nth.
func (a *App) moveTab(t *Tab, to int) {
	order := slices.DeleteFunc(slices.Clone(a.tabs), func(o *Tab) bool { return o == t })
	before := ""
	if to < len(order) {
		before = order[to].WID
	}
	if slices.Index(a.tabs, t) == to {
		return
	}
	a.call("session.move_window", map[string]any{"window_id": t.WID, "before_window_id": before}, nil)
	a.sync()
}

// setTabName names a tab; an empty name follows its panes again.
func (a *App) setTabName(t *Tab, name string) {
	a.call("session.set_window_label", map[string]any{"window_id": t.WID, "label": name}, nil)
	a.sync()
}

// focus gives a pane the focus of its tab.
func (a *App) focus(p *Pane) {
	if p == nil || p.Tab == nil {
		return
	}
	p.Tab.setFocus(p)
	a.call("session.focus_block", map[string]any{"block_id": p.Block}, nil)
	// A floating pane comes in front of the others, as a window clicked does.
	if fs := p.Tab.Floats; p.Float != nil && fs[len(fs)-1] != p.Float {
		a.call("session.raise_layer", map[string]any{"layer_id": p.Float.ID}, nil)
	}
}

// focusPane focuses the pane in the direction pane.focus names, from the
// tab's other edge when none is that way, unless its wrap is false.
func (a *App) focusPane(args map[string]any) {
	dir, _ := args["direction"].(string)
	if _, ok := steps[dir]; !ok {
		log.Printf("pane.focus: no direction %q", dir)
		return
	}
	wrap, ok := args["wrap"].(bool)
	a.focusNext("session.focus_direction", map[string]any{"direction": dir, "wrap": wrap || !ok})
}

func abs(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

// setRatio moves the divider of a split, giving its first side ratio of
// the room.
func (a *App) setRatio(n *Node, ratio float32) {
	n.Ratio = ratio
	a.call("session.resize_pane", map[string]any{
		"direction": direction(n.Vertical), "ratio": float64(ratio),
		"before_block_id": n.A.panes()[0].Block, "after_block_id": n.B.panes()[0].Block,
	}, nil)
}

// resizeFocused moves the focused pane's nearest divider on the axis of
// the move by step of its split.
func (a *App) resizeFocused(dx, dy int, step float32) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	vertical := dy != 0
	n := t.Focus.Node.Parent
	for n != nil && n.Vertical != vertical {
		n = n.Parent
	}
	if n == nil {
		return
	}
	if dx < 0 || dy < 0 {
		step = -step
	}
	a.setRatio(n, min(max(n.Ratio+step, 0.1), 0.9))
	a.sync()
}

// equalize gives each split of the focused pane's layer shares in
// proportion to the panes on either side.
func (a *App) equalize() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	root := t.Root
	if f := t.Focus.Float; f != nil {
		root = f.Root
	}
	// grid measures n as columns and rows of panes, setting its splits'
	// ratios on the way.
	var grid func(n *Node) (cols, rows int)
	grid = func(n *Node) (int, int) {
		if n.Pane != nil {
			return 1, 1
		}
		ca, ra := grid(n.A)
		cb, rb := grid(n.B)
		if n.Vertical {
			a.setRatio(n, float32(ra)/float32(ra+rb))
			return max(ca, cb), ra + rb
		}
		a.setRatio(n, float32(ca)/float32(ca+cb))
		return ca + cb, max(ra, rb)
	}
	if root != nil {
		grid(root)
	}
	a.sync()
}

// toggleZoom zooms the focused pane, or unzooms its layer's zoomed one.
func (a *App) toggleZoom() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	focus := t.Focus
	zoom := t.zoomed(focus) == nil
	if zoom && len(t.panes()) < 2 {
		return
	}
	a.call("session.zoom_block", map[string]any{"block_id": focus.Block, "zoom": zoom}, nil)
	a.sync()
	a.focusReq = focus
}

// label is how a pane names itself, and the directory it works in.
func (p *Pane) label() (name, detail string) {
	in := p.info
	switch {
	case p.name != "":
		return p.name, shortDir(in.Dir)
	case p.Creator == rex.OnboardingCreator:
		// GoRex's own title: Rex's is not published.
		return "Get Started", ""
	case p.Creator != rex.TerminalCreator:
		return cmpOr(strings.TrimSpace(p.title), p.Creator), ""
	case in.Program == "":
		return in.Shell, shortDir(p.startDir)
	case in.Idle || programOf(in.Program).Shell:
		return in.Program, shortDir(in.Dir)
	}
	if title := strings.TrimSpace(p.title); title != "" && !prefs.GeneratedTitles && !titleOfShell(title, in) {
		return title, ""
	}
	prog := programOf(in.Program).Name
	if prog == "ssh" || in.Program == "ssh" {
		if host := sshHost(in.Args); host != "" {
			return "SSH", host
		}
	}
	return prog, shortDir(in.Dir)
}

// titleOfShell tells a title a shell set, naming the program or the
// directory, from one the program set itself.
func titleOfShell(title string, in rex.BlockInfo) bool {
	lower := strings.ToLower(title)
	for _, name := range []string{in.Program, in.Shell} {
		name = strings.ToLower(name)
		// Windows consoles title themselves with the shell's file, as
		// C:\WINDOWS\system32\cmd.exe - ping.
		if name != "" && (strings.HasPrefix(lower, name) || strings.Contains(lower, `\`+name+".exe")) {
			return true
		}
	}
	if strings.Contains(title, "~") {
		return true
	}
	if home, _ := os.UserHomeDir(); home != "" && strings.Contains(title, home) {
		return true
	}
	// A user@host:dir prompt.
	return strings.Contains(title, "@") && strings.Contains(title, ":")
}

// sshHost is the destination of an ssh command line, args[0] being ssh.
func sshHost(args []string) string {
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			return arg
		}
		// These options take the next argument as their value.
		if len(arg) == 2 && strings.ContainsRune("bcDEeFIiJLlmOopQRSWw", rune(arg[1])) {
			i++
		}
	}
	return ""
}

// shortDir shows a directory as shells do: home as ~, and a deep or long
// path by its last two parts.
func shortDir(d string) string {
	if d == "" {
		return ""
	}
	if home, _ := os.UserHomeDir(); home != "" {
		switch {
		case samePath(d, home):
			d = "~"
		case len(d) > len(home) && samePath(d[:len(home)], home) && d[len(home)] == filepath.Separator:
			d = "~" + d[len(home):]
		}
	}
	sep := string(filepath.Separator)
	parts := strings.Split(d, sep)
	if len(parts) > 5 || (len(d) > 48 && len(parts) > 3) {
		return "…" + sep + strings.Join(parts[len(parts)-2:], sep)
	}
	return d
}

// samePath compares paths as the system does: ignoring case on Windows.
func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// label is the tab's name, else its focused pane's label.
func (t *Tab) label() (name, detail string) {
	switch {
	case t.Name != "":
		return t.Name, ""
	case t.Focus == nil:
		return "Shell", ""
	}
	return t.Focus.label()
}

// refreshInfos asks the server what runs in each block.
func (a *App) refreshInfos() {
	infos, err := a.client.Blocks(a.session)
	if err != nil {
		return
	}
	byID := make(map[string]rex.BlockInfo, len(infos))
	for _, in := range infos {
		byID[in.ID] = in
	}
	a.apply(byID)
}

// apply takes what the server said of the blocks.
func (a *App) apply(byID map[string]rex.BlockInfo) {
	for _, in := range byID {
		a.applyOne(in)
	}
}

// applyOne takes what the server says runs in one block, telling the user
// when a program there finished out of their sight.
func (a *App) applyOne(in rex.BlockInfo) {
	if a.infos == nil {
		a.infos = map[string]rex.BlockInfo{}
	}
	a.infos[in.ID] = in
	for i, t := range a.tabs {
		for _, p := range t.panes() {
			if p.Block != in.ID {
				continue
			}
			was := p.info
			p.info = in
			finished := !was.Idle && was.Program != "" && in.Idle && was.Program != in.Program
			// A program that reports its work has its records tell the user.
			if !finished || a.world.reportedWork(in.ID) {
				continue
			}
			if i != a.active || t.Focus != p || !a.focusedWin {
				p.attention = true
			}
			if !a.focusedWin && time.Since(time.Unix(0, p.lastInput.Load())) > 8*time.Second {
				mygo.NewNotification(mygo.NotificationOptions{
					Title: programOf(was.Program).Name + " finished",
					Body:  "in " + shortDir(in.Dir),
				}).Show()
			}
		}
	}
}

// laterService queues a change from a menu callback, which has no build
// context, and asks for a frame to run it.
func (a *App) laterService(fn func()) {
	a.post(fn)
	a.services.Invalidate()
}
