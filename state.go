package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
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

// Tab is a tab of the window: a window of the server's session, its
// panes in a tree of splits. The server owns them: the app shows its view
// and asks it for every change.
type Tab struct {
	ID   int
	WID  string // the server's window
	Name string // the name the user gave it, "" to follow its panes
	// Root is the tiled layout, nil once floating its last pane emptied
	// it; Floats are the floating layers above it, back to front.
	Root   *Node
	Floats []*Float
	// Focus is the pane with the focus, and Zoom the tiled pane that fills
	// the tab, behind the floating layers, when one does; FloatZoom is the
	// floating pane that fills it in front of them all.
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

// Node is a pane, or a split of two nodes.
type Node struct {
	ID     int
	Pane   *Pane
	Parent *Node
	// Vertical stacks A above B; otherwise A is left of B. Ratio is A's
	// share of the room.
	Vertical bool
	Ratio    float32
	A, B     *Node
}

// Pane is a terminal attached to a block of the server; a block another
// creator made shows as a placeholder naming it.
type Pane struct {
	ID      int
	Block   string
	Creator string
	Tab     *Tab
	Node    *Node
	// Float is the floating layer the pane is in, nil for the tiled one.
	Float  *Float
	term   *terminal.Terminal
	stream *rex.Stream

	// info is what the server last said of the block.
	info rex.BlockInfo
	// title is the last title the program set.
	title string
	// lastData is when the block last printed, and lastInput when the
	// person last typed into it, in Unix nanoseconds.
	lastData, lastInput atomic.Int64
	// attention marks a pane that rang the bell or whose program finished
	// while it was out of sight; seen clears it.
	attention bool
	// hoverFocus is whether the pointer was over the pane in the last frame,
	// for Focus Follows Mouse.
	hoverFocus bool
	// bounds is where the pane's card was in the last frame.
	bounds ui.Rect
	// fontSize is the block's text size the server holds, 0 for the
	// Terminal Font Size setting.
	fontSize float64
	closed   bool
	startDir string
	// name is the label someone gave the block, "" when none did.
	name string
	// walk is an onboarding block's walkthrough (onboarding.go).
	walk *walk
}

// shared is what the app's windows share: one connection to the server,
// as Rex's app is one client however many windows it has, the sessions it
// attached to, and the keymap.
type shared struct {
	client *rex.Client
	// closedAt are when the undoable closes were, the latest last.
	closedAt []time.Time
	// server is what server.status said of the server, and host the
	// machine it runs on.
	server struct {
		PID       int       `json:"pid"`
		StartedAt time.Time `json:"started_at"`
	}
	host rex.HostInfo
	// remote is the host the app shows, nil for this machine's server;
	// hosts are those the palette's host pages list, and forwards the
	// ports forwarded from the host (remote.go); tunnel is the ssh
	// tunnel the app's connection to an ssh:// host goes through
	// (remote_ssh.go).
	remote   *hostEntry
	hosts    []hostEntry
	forwards []*portForward
	tunnel   *sshTunnel
	// windows are the app's windows, in the order they opened, focused
	// the one that drew with the focus last; attached are the sessions the
	// client attached to, and listening whether it takes the server's
	// events.
	winMu     sync.Mutex
	windows   []*App
	focused   *App
	attached  map[string]bool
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
	// appQuitting is set once the app quits, whose windows then close to
	// come back at the next launch (keepWorkspace).
	appQuitting bool
}

// App is the state of one of GoRex's windows, which shows a session of
// the server's.
type App struct {
	*shared
	sidebarState
	win *mygo.Window
	// places is the history Navigate Back and Forward go through.
	places places
	// quick tells the quick terminal's window (visibility.go).
	quick bool
	// stateKey is the key mygo keeps the window's place, size and full
	// screen under (workspace.go).
	stateKey string
	// closeWindow closes the window, nil without one; tests set their own.
	closeWindow func()
	err         string
	// asking is the question shown before closing work, nil when none is.
	asking *question
	// pasting is the question shown before a paste that could run
	// commands, nil when none is.
	pasting *pasteQuestion

	// session is the server's session the window shows, and revision the
	// revision of its view the tabs show.
	session  string
	revision uint64
	tabs     []*Tab
	active   int
	// only is the tab a torn-off tab's window shows alone, "" in another
	// window; torn are the window's tabs torn off, to their windows
	// (torn.go). picked are the tabs shift-click picked to drag together,
	// and spring the tab a pane dragged is held over, since when (drag.go).
	only   string
	torn   map[string]*App
	picked map[string]bool
	spring struct {
		wid   string
		since time.Time
	}
	// panes are the panes by their blocks, and keys the keys of the
	// server's IDs, which name tabs, splits and panes in the view.
	panes map[string]*Pane
	// claimed are the blocks the app is in line to own, which take the
	// size of its panes while it owns them.
	claimed map[string]bool
	keys    map[string]int
	nextID  int
	// infos are what the server last said of the blocks.
	infos map[string]rex.BlockInfo

	// focusReq asks the view to give the keyboard focus to a pane's
	// terminal.
	focusReq *Pane
	// dark is whether the window was dark in the last frame, themed
	// whether its terminals' blocks have its colours.
	dark, themed bool
	// toolbarRevealed and headerRevealed are until when Reveal Toolbar and
	// Reveal Pane Header show what Toolbar Behavior and Pane Header
	// Behavior hide.
	toolbarRevealed, headerRevealed time.Time
	// toolbarHot is whether the pointer was where a hidden toolbar shows
	// in the last frame.
	toolbarHot bool
	// area is where the selected tab's panes were in the last frame,
	// which a floating layer's bounds are fractions of.
	area ui.Rect

	// The command palette, the host's popover and the tab being renamed.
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
	// notice is the banner the window shows, badged the count the Dock
	// badge was last given, and seenNow the pane the user looked at in
	// the last frame.
	notice  *notice
	badged  int
	seenNow map[string]bool
	// paletteFor is what the palette lists and its choice does; in Change
	// Shortcut…'s, recording is the action chosen to record a key for.
	// paletteSessions are Change Session…'s sessions.
	paletteFor      paletteKind
	paletteSessions []sessionInfo
	// paletteWhy says why Go to Directory or Insert Path lists nothing.
	paletteWhy string
	// switcherView is the New Quick Switcher's view, of switcherViews,
	// and valueSetting the setting whose values the palette lists.
	switcherView int
	valueSetting *setting
	// prompt is the question of a script's the palette asks.
	prompt    *shownPrompt
	recording *recording
	// pending are the keys of a sequence pressed so far, hinting whether
	// Show Key Hints showed its hints, and entered the modes entered, the
	// latest last.
	pending []string
	hinting bool
	entered []activeMode
	// caught is whether catchKeys keeps the keyboard, and held whether a
	// key it took is still down.
	caught, held bool
	// find is the find bar, copy copy mode, nil when neither is open.
	find *findBar
	copy *copyMode

	// posted are changes to make in the next frame, from terminals of a
	// view without a window, as in tests.
	postMu sync.Mutex
	posted []func()
	// services keeps redraw requests available to menu callbacks.
	services ui.Services
}

func (a *App) post(fn func()) {
	a.postMu.Lock()
	a.posted = append(a.posted, fn)
	a.postMu.Unlock()
}

// update runs fn on the main thread, in the window, or in the next frame
// of a view without one.
func (a *App) update(fn func()) {
	if win := a.win; win != nil {
		win.Update(fn)
	} else {
		a.post(fn)
	}
}

// later changes the tree of tabs and panes once the frame building now
// is built, as closing what it is building would pull it from under it.
func (a *App) later(c *ui.Context, fn func()) {
	a.post(fn)
	c.Invalidate()
}

// runPosted makes the changes posted since the last frame.
func (a *App) runPosted() {
	a.postMu.Lock()
	fns := a.posted
	a.posted = nil
	a.postMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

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

func (a *App) tab() *Tab {
	if a.active >= 0 && a.active < len(a.tabs) {
		return a.tabs[a.active]
	}
	return nil
}

// panes returns the panes of a node in order, left to right and top to
// bottom.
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

// setFocus shows a pane as its tab's focused one; focus asks the server.
func (t *Tab) setFocus(p *Pane) {
	if p == nil {
		return
	}
	t.Focus = p
	p.attention = false
	markRead(p.Block)
}

// call calls one of the server's methods on the window's session.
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
	if s.makeWindow != nil {
		s.makeWindow(a)
	}
	s.placeAppIcon()
	if !s.listening {
		s.listening = true
		s.world = newWorld()
		s.client.OnEvent(s.onEvent)
		a.loadKeymap()
		go s.watch()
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
	a.win, a.closeWindow = nil, nil
	if last {
		s.client.Close()
		s.listening, s.attached = false, nil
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
}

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

// showSession makes the window show a session, attaching to it first,
// with a tab in home when it has none.
func (a *App) showSession(id string) {
	if id == a.session {
		return
	}
	a.forget()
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

// onEvent takes an event of the client's, on its goroutine: a request to
// perform an action goes to the front window, a notification shows once,
// and a session's events go to each window.
func (s *shared) onEvent(e rex.Event) {
	s.worldEvent(e)
	switch e.Type {
	case "client_perform_requested":
		if w := s.front(); w != nil {
			w.perform(e.Payload)
		}
		return
	case "client_prompt_requested", "client_prompt_ended":
		s.prompted(e)
		return
	case "keymap_changed":
		if w := s.front(); w != nil {
			go w.loadKeymap()
		}
		return
	case "session_destroyed":
		var p struct {
			ID string `json:"session_id"`
		}
		json.Unmarshal(e.Payload, &p)
		s.eachWindow(func(w *App) { w.sessionGone(p.ID) })
		return
	}
	var se rex.SessionEvent
	if e.Type == "session_event" && json.Unmarshal(e.Payload, &se) == nil && se.Event.Type == "block_event" {
		var be struct {
			Name    string `json:"name"`
			Payload struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			} `json:"payload"`
		}
		var block struct {
			BlockID string `json:"block_id"`
		}
		if json.Unmarshal(se.Event.Payload, &be) == nil && be.Name == "desktop_notification" && json.Unmarshal(se.Event.Payload, &block) == nil {
			s.desktopNotification(block.BlockID, be.Payload.Title, be.Payload.Body)
			return
		}
	}
	s.winMu.Lock()
	ws := slices.Clone(s.windows)
	s.winMu.Unlock()
	for _, w := range ws {
		w.onEvent(e)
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

// onEvent takes an event of a session, on the client's goroutine: a view
// of the window's session newer than the tabs show is fetched on the main
// thread, and a block's events reach its pane there.
func (a *App) onEvent(e rex.Event) {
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
			a.blockEvent(be.BlockID, be.Name, be.Payload)
		}
	}
}

// blockEvent takes an event of a block's: its title, its bell, and what
// runs in it.
func (a *App) blockEvent(id, name string, payload json.RawMessage) {
	var ev struct {
		Title string `json:"title"`
	}
	json.Unmarshal(payload, &ev)
	switch name {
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
		in, err := rex.ProcessChanged(id, payload)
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
// has, or new ones attached to theirs, at the text size of their block.
func (a *App) layoutNode(l *rex.ViewNode, t *Tab, parent *Node, live map[string]bool, blocks map[string]rex.ViewBlock) *Node {
	if l == nil {
		return nil
	}
	if l.Split == nil {
		id := string(l.BlockID)
		p := a.panes[id]
		if p != nil && p.fontSize != blocks[id].FontSize {
			p.fontSize = blocks[id].FontSize
			if p.term != nil {
				p.term.SetFont(p.font())
			}
		}
		if p == nil {
			in := a.infos[id]
			p = &Pane{ID: a.key(id), Block: id, Creator: blocks[id].CreatorName, info: in, startDir: in.Dir, fontSize: blocks[id].FontSize}
			// The view sizes the terminal, and the block, as it draws it.
			switch p.Creator {
			case rex.TerminalCreator:
				a.attach(p, 80, 24)
			case rex.OnboardingCreator:
				a.loadWalk(p)
			}
			a.panes[id] = p
		}
		live[id] = true
		p.name = userLabel(blocks[id])
		n := &Node{ID: p.ID, Pane: p, Parent: parent}
		p.Tab, p.Node = t, n
		return n
	}
	sp := l.Split
	n := &Node{ID: a.key(string(sp.SplitID)), Parent: parent, Vertical: sp.Direction == "vertical", Ratio: float32(sp.Ratio)}
	n.A, n.B = a.layoutNode(sp.Before, t, n, live, blocks), a.layoutNode(sp.After, t, n, live, blocks)
	return n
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
	if err := a.client.Call(rex.TerminalCreator+".set_theme", map[string]any{"session_id": a.session, "block_id": p.Block, "args": args}, nil); err != nil {
		log.Printf("set_theme: %v", err)
	}
}

// answerless is a pane's stream as its terminal's connection, but for
// what the terminal answers programs' queries with: the server answers
// them, as Rex's does. The terminal writes each answer in a write of its
// own; what is typed goes to input instead.
type answerless struct{ *rex.Stream }

// answer matches the answers of a terminal: device attributes and status,
// cursor position, mode, kitty keyboard and window reports, and the
// strings of OSC, DCS and APC.
// shortcut: Ctrl, Alt or Shift and F3 in the legacy encoding, CSI 1;m R,
// reads as a cursor position report and is dropped too; upgrade when
// mygo's terminal can be told not to answer.
var answer = regexp.MustCompile(`(?s)^\x1b(?:\[[?>=]?[0-9;]*c|\[\??[0-9;]*n|\[\??[0-9;]+R|\[\??[0-9;]+\$y|\[[0-9;]+t|\[\?[0-9]*u|[]P_].+(?:\x07|\x1b\\))$`)

func (s answerless) Write(p []byte) (int, error) {
	if answer.Match(p) {
		return len(p), nil
	}
	return s.Stream.Write(p)
}

// attach makes the pane's terminal, attached to its block, and takes
// the title the block has; title_changed tells the next.
func (a *App) attach(p *Pane, cols, rows int) {
	var title struct {
		Title string `json:"title"`
	}
	if a.client.Call(rex.TerminalCreator+".title", map[string]any{"session_id": a.session, "block_id": p.Block}, &title) == nil {
		p.title = title.Title
	}
	p.stream = a.client.Stream(a.session, p.Block, cols, rows)
	if a.themed {
		a.setTheme(p, a.dark)
	}
	p.stream.OnData = func(int) { p.lastData.Store(time.Now().UnixNano()) }
	cursor, noBlink, interval, force := cursorOptions()
	term, err := terminal.New(terminal.Options{
		Conn:          answerless{p.stream},
		Font:          p.font(),
		Cursor:        cursor,
		NoBlink:       noBlink,
		BlinkInterval: interval,
		ForceCursor:   force,
		OptionAsAlt:   optionAsAlt(),
		Selection:     selectionOptions(),
		AnchorBottom:  prefs.TerminalAnchor == "bottom",
		Theme:         lightTerm,
		DarkTheme:     darkTerm,
		Transparent:   true,
		Input:         func(e terminal.Event) { a.input(p, e) },
		UnsafePaste:   a.confirmPaste,
		OnPaste:       func() bool { return a.pasteFiles(p) },
		OnClick:       func(c terminal.Click) bool { return a.clickLink(p, c) },
		LinkMenu:      func(m *ui.Menu, c terminal.Click) { a.linkMenu(p, m, c) },
		// The title, the bell and notifications come as the block's
		// events; a program that exits closes its block on the server,
		// whose view takes the pane away.
	})
	if err != nil {
		log.Printf("terminal: %v", err)
		a.err = err.Error()
		return
	}
	// Until a view shows it, the terminal has the block's size, so that
	// attaching changes nothing in the block.
	term.Resize(cols, rows)
	p.term = term
}

// font is the pane's terminal font: the Terminal Font Size setting's, or
// the size its block was given.
func (p *Pane) font() terminal.Font {
	f := termFont
	if p.fontSize != 0 {
		f.Size = float32(p.fontSize)
	}
	return f
}

func (a *App) ring(p *Pane) {
	if t := a.tab(); t == nil || t.Focus != p || p.Tab != t || !a.focusedWin {
		p.attention = true
	}
}

// shell is the layout of a block of the user's shell in dir, or of the
// program Startup Command names.
func shell(dir string, cols, rows int) *rex.LayoutNode {
	o := &rex.BlockOptions{Dir: dir}
	o.Command = startupCommand()
	if cols > 0 && rows > 0 {
		o.Size = &rex.TerminalSize{Columns: uint32(cols), Rows: uint32(rows)}
	}
	return &rex.LayoutNode{Block: &rex.LayoutBlock{Flavor: rex.ShellFlavor, Options: o}}
}

// newTab opens a tab with a shell in dir, after the active tab.
func (a *App) newTab(dir string) *Tab {
	var w struct {
		WindowID string `json:"window_id"`
	}
	if a.call("session.new_window", map[string]any{"layout": shell(dir, 0, 0)}, &w) != nil {
		return nil
	}
	if at := a.active + 1; at < len(a.tabs) {
		a.call("session.move_window", map[string]any{"window_id": w.WindowID, "before_window_id": a.tabs[at].WID}, nil)
	}
	a.sync()
	for _, t := range a.tabs {
		if t.WID == w.WindowID {
			return t
		}
	}
	return nil
}

// currentDir returns the directory new panes open in: the focused pane's.
func (a *App) currentDir() string {
	if t := a.tab(); t != nil && t.Focus != nil {
		if d := t.Focus.info.Dir; d != "" {
			return d
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

// split splits the focused pane, the new pane right of it or below it.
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

// splitAt splits the focused pane, vertically or not, the new pane before
// it or after.
func (a *App) splitAt(vertical, before bool) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	cols, rows := 80, 24
	if term := t.Focus.term; term != nil {
		cols, rows = term.Size()
		if vertical {
			rows = max(rows/2, 2)
		} else {
			cols = max(cols/2, 10)
		}
	}
	a.call("session.new_split", map[string]any{
		"anchor_id": t.Focus.Block, "direction": direction(vertical), "side": map[bool]string{true: "before", false: "after"}[before],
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

// closePane closes a pane and ends its block, asking first when its
// program may still be wanted (confirmClose).
func (a *App) closePane(p *Pane) {
	if !p.closed {
		a.confirmClose("this pane", []*Pane{p}, func() { a.endPane(p) })
	}
}

func (a *App) endPane(p *Pane) {
	if p.closed {
		return
	}
	a.call("block.close", map[string]any{"block_id": p.Block, "undoable": a.undoable()}, nil)
	a.sync()
	a.autobalance()
}

// closeTab closes a tab and ends the blocks of its panes, asking first
// as closePane does.
func (a *App) closeTab(t *Tab) {
	a.confirmClose("this tab", t.panes(), func() { a.endTab(t) })
}

func (a *App) endTab(t *Tab) {
	a.call("session.close_window", map[string]any{"window_id": t.WID, "undoable": a.undoable()}, nil)
	a.sync()
}

func (a *App) selectTab(i int) {
	if i < 0 || i >= len(a.tabs) {
		return
	}
	if wid := a.tabs[i].WID; a.torn[wid] != nil {
		a.goToTorn(wid)
		return
	}
	a.call("session.focus_window", map[string]any{"window_id": a.tabs[i].WID}, nil)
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

// resizeFocused moves the nearest divider of the focused pane on the
// axis of dx, dy by step of the split it divides.
func (a *App) resizeFocused(dx, dy int, step float32) {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	vertical := dy != 0
	for n := t.Focus.Node; n.Parent != nil; n = n.Parent {
		p := n.Parent
		if p.Vertical != vertical {
			continue
		}
		if dx < 0 || dy < 0 {
			step = -step
		}
		a.setRatio(p, min(max(p.Ratio+step, 0.1), 0.9))
		a.sync()
		return
	}
}

// equalize gives every split of the focused pane's layer equal shares,
// by the panes on either side.
func (a *App) equalize() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	root := t.Root
	if f := t.Focus.Float; f != nil {
		root = f.Root
	}
	var walk func(n *Node) (cols, rows int)
	walk = func(n *Node) (int, int) {
		if n.Pane != nil {
			return 1, 1
		}
		ac, ar := walk(n.A)
		bc, br := walk(n.B)
		if n.Vertical {
			a.setRatio(n, float32(ar)/float32(ar+br))
			return max(ac, bc), ar + br
		}
		a.setRatio(n, float32(ac)/float32(ac+bc))
		return ac + bc, max(ar, br)
	}
	walk(root)
	a.sync()
}

func (a *App) toggleZoom() {
	t := a.tab()
	if t == nil || t.Focus == nil {
		return
	}
	zoom := t.zoomed(t.Focus) == nil
	if zoom && len(t.panes()) < 2 {
		return
	}
	a.call("session.zoom_block", map[string]any{"block_id": t.Focus.Block, "zoom": zoom}, nil)
	a.sync()
	a.focusReq = t.Focus
}

// label returns how a pane names itself: the name someone gave it, its
// program, or the title the program set, and the directory it works in.
func (p *Pane) label() (name, detail string) {
	switch {
	case p.name != "":
		return p.name, shortDir(p.info.Dir)
	case p.Creator == rex.OnboardingCreator:
		return "Get Started", "" // GoRex's title: Rex's is unpublished
	case p.Creator != rex.TerminalCreator:
		return p.Creator, ""
	}
	in := p.info
	prog := programOf(in.Program)
	dir := shortDir(in.Dir)
	if in.Program == "" {
		return in.Shell, shortDir(p.startDir)
	}
	if in.Idle || prog.Shell {
		name := in.Program
		if name == "" {
			name = in.Shell
		}
		return name, dir
	}
	if t := strings.TrimSpace(p.title); t != "" && !prefs.GeneratedTitles && !titleOfShell(t, in) {
		return t, ""
	}
	name = prog.Name
	if name == "ssh" || in.Program == "ssh" {
		if host := sshHost(in.Args); host != "" {
			return "SSH", host
		}
	}
	return name, dir
}

// titleOfShell tells a title a shell set, naming the program or the
// directory, from one a program set of its own.
func titleOfShell(title string, in rex.BlockInfo) bool {
	l := strings.ToLower(title)
	for _, w := range []string{strings.ToLower(in.Program), strings.ToLower(in.Shell)} {
		// Windows's consoles title themselves with the shell's file:
		// "C:\WINDOWS\system32\cmd.exe - ping".
		if w != "" && (strings.HasPrefix(l, w) || strings.Contains(l, `\`+w+".exe")) {
			return true
		}
	}
	if home, _ := os.UserHomeDir(); strings.Contains(title, "~") || (home != "" && strings.Contains(title, home)) {
		return true
	}
	return strings.Contains(title, "@") && strings.Contains(title, ":")
}

func sshHost(args []string) string {
	for i := 1; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if len(a) == 2 && strings.Contains("bcDEeFIiJLlmOopQRSWw", a[1:]) {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

// shortDir shows a directory as shells do, from ~, and only its last
// parts when it is deep.
func shortDir(d string) string {
	if d == "" {
		return ""
	}
	sep := string(filepath.Separator)
	if home, _ := os.UserHomeDir(); home != "" {
		if samePath(d, home) {
			return "~"
		}
		if len(d) > len(home) && samePath(d[:len(home)], home) && d[len(home)] == filepath.Separator {
			d = "~" + d[len(home):]
		}
	}
	parts := strings.Split(d, sep)
	if len(parts) > 5 || len(d) > 48 && len(parts) > 3 {
		return "…" + sep + strings.Join(parts[len(parts)-2:], sep)
	}
	return d
}

// samePath reports whether two paths are the same, without case on
// Windows.
func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// tabLabel names a tab: its name, or its focused pane's.
func (t *Tab) label() (name, detail string) {
	if t.Name != "" {
		return t.Name, ""
	}
	if t.Focus == nil {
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

// applyOne takes what the server said of a block.
func (a *App) applyOne(in rex.BlockInfo) {
	if a.infos == nil {
		a.infos = map[string]rex.BlockInfo{}
	}
	a.infos[in.ID] = in
	for ti, t := range a.tabs {
		for _, p := range t.panes() {
			if p.Block != in.ID {
				continue
			}
			was := p.info
			p.info = in
			// A program that ran a while and finished out of sight
			// asks for attention, unless it reported its work, whose
			// records tell the user instead (Rex's rules: none for a
			// cancelled agent, nor for one that exits while its
			// sub-agents run).
			if !was.Idle && was.Program != "" && in.Idle && was.Program != in.Program && !a.world.reportedWork(in.ID) {
				seen := ti == a.active && t.Focus == p && a.focusedWin
				if !seen {
					p.attention = true
				}
				if !a.focusedWin && time.Since(time.Unix(0, p.lastInput.Load())) > 8*time.Second {
					prog := programOf(was.Program)
					n := mygo.NewNotification(mygo.NotificationOptions{
						Title: prog.Name + " finished",
						Body:  "in " + shortDir(in.Dir),
					})
					n.Show()
				}
			}
		}
	}
}

// laterService queues a menu action without keeping a build context.
func (a *App) laterService(fn func()) { a.post(fn); a.services.Invalidate() }
