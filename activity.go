package main

import (
	"encoding/json"
	"log"
	"maps"
	"slices"
	"sync"
	"time"

	"gorex/internal/rex"
)

// world is what the app knows of every session of every host it is
// connected to, not only those its windows show, for the sidebar and
// Activity: the app hears each whole server's events
// (session.attach_all), as Rex's app lists every session. The clients'
// goroutines write it as events come, the windows read it as they draw.
// Sessions and blocks are told apart by their IDs alone, UUIDs no two
// servers share.
type world struct {
	mu sync.Mutex
	// listMu holds a session.list from its call until it is kept, so that
	// of two refreshes, as session_created's and session_label_changed's,
	// the older reply never lands after the newer one.
	listMu   sync.Mutex
	sessions []sessionInfo
	// hostOf is the host of each session the world has a view of, and
	// dropped the hosts the app let go, whose answers come too late.
	hostOf  map[string]*hostConn
	dropped map[*hostConn]bool
	views   map[string]rex.SessionView
	infos   map[string]rex.BlockInfo
	titles  map[string]string
	// status are the program status records (OSC 7501) of each block, by
	// their ids, as program_status_changed and program_status_removed
	// keep them; applyStatus, where every change passes, tells the user
	// what they ask (notify.go).
	status map[string]map[string]statusRecord
	// seen is, for each block, when the latest of its done and error
	// records the user saw was reported; announced the record of each
	// block a notification is out for; workEnded when a working or
	// blocked record of each last went.
	seen      map[string]time.Time
	announced map[string]string
	workEnded map[string]time.Time
	// shortcut: the infos, titles and records of blocks that closed stay
	// until the app restarts; drop them as views lose their blocks if a
	// long-running app's memory shows it.
}

// statusRecord is a program status record, as the terminal's
// program_status lists it and program_status_changed carries it.
type statusRecord struct {
	ID        string    `json:"id"`
	State     string    `json:"state"`
	Kind      string    `json:"kind"`
	Progress  *int      `json:"progress"`
	App       string    `json:"effective_app"`
	Title     string    `json:"title"`
	Msg       string    `json:"msg"`
	UpdatedAt time.Time `json:"updated_at"`
}

// states are the program states, in the order Activity by priority
// shows them: those that need the user first. A state the app does not
// know is idle, as the protocol says.
var states = []struct{ state, title string }{
	{"blocked", "Blocked"}, {"error", "Failed"}, {"done", "Done"}, {"working", "Working"}, {"idle", "Idle"},
}

// rank is a state's place in states.
func rank(state string) int {
	if i := slices.IndexFunc(states, func(s struct{ state, title string }) bool { return s.state == state }); i >= 0 {
		return i
	}
	return len(states) - 1
}

// urgent reports whether r needs the user more than o, or as much and
// is newer.
func (r statusRecord) urgent(o statusRecord) bool {
	if a, b := rank(r.State), rank(o.State); a != b {
		return a < b
	}
	return r.UpdatedAt.After(o.UpdatedAt)
}

// say is what a record tells, in a line: its message, else its title,
// else what a blocked program waits for.
func (r statusRecord) say() string {
	switch {
	case r.Msg != "":
		return r.Msg
	case r.Title != "":
		return r.Title
	case r.State == "blocked":
		// Rex's app's words for the kinds.
		return map[string]string{"permission": "Waiting for permission", "question": "Waiting for an answer", "auth": "Waiting for a password"}[r.Kind]
	}
	return ""
}

func newWorld() *world {
	return &world{hostOf: map[string]*hostConn{}, dropped: map[*hostConn]bool{}, views: map[string]rex.SessionView{}, infos: map[string]rex.BlockInfo{}, titles: map[string]string{}, status: map[string]map[string]statusRecord{},
		seen: maps.Collect(maps.All(prefs.Seen)), announced: map[string]string{}, workEnded: map[string]time.Time{}}
}

// blockStatus is the record of a block that needs the user most. A done
// or error record the user saw counts as idle.
func (w *world) blockStatus(id string) (statusRecord, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var best statusRecord
	found := false
	for _, r := range w.status[id] {
		if (r.State == "done" || r.State == "error") && !r.UpdatedAt.After(w.seen[id]) {
			r.State = "idle"
		}
		if !found || r.urgent(best) {
			best, found = r, true
		}
	}
	return best, found
}

// tabStatus is the record of a tab's panes that needs the user most.
func (w *world) tabStatus(t *Tab) (statusRecord, bool) {
	var best statusRecord
	found := false
	for _, p := range t.panes() {
		if r, ok := w.blockStatus(p.Block); ok && (!found || r.urgent(best)) {
			best, found = r, true
		}
	}
	return best, found
}

// watch starts hearing a host's whole server and reads every session.
func (s *shared) watch(h *hostConn) {
	var out struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	s.world.listMu.Lock()
	defer s.world.listMu.Unlock()
	if err := h.client.Call("session.attach_all", map[string]any{"event_scope": "all"}, &out); err != nil {
		log.Printf("session.attach_all: %v", err)
		return
	}
	s.setSessions(h, out.Sessions)
}

// refreshSessions reads a host's sessions again.
func (s *shared) refreshSessions(h *hostConn) {
	var out struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	s.world.listMu.Lock()
	defer s.world.listMu.Unlock()
	if err := h.client.Call("session.list", map[string]any{}, &out); err == nil {
		s.setSessions(h, out.Sessions)
	}
}

// setSessions keeps a host's sessions, after the other hosts', reads the
// views of those new to the world, and forgets those gone.
func (s *shared) setSessions(h *hostConn, list []sessionInfo) {
	w := s.world
	w.mu.Lock()
	if w.dropped[h] {
		// Disconnect Host… let it go while its list was read.
		w.mu.Unlock()
		return
	}
	for i := range list {
		list[i].host = h
	}
	w.sessions = append(slices.DeleteFunc(w.sessions, func(ss sessionInfo) bool { return ss.host == h }), list...)
	var fresh []string
	for _, ss := range list {
		if _, ok := w.views[ss.ID]; !ok {
			fresh = append(fresh, ss.ID)
		}
	}
	for id := range w.views {
		if w.hostOf[id] == h && !slices.ContainsFunc(list, func(ss sessionInfo) bool { return ss.ID == id }) {
			delete(w.views, id)
			delete(w.hostOf, id)
		}
	}
	w.mu.Unlock()
	for _, id := range fresh {
		s.refreshView(h, id)
	}
	s.redraw()
}

// dropHost forgets a host's sessions and what runs in them, as the app
// lets the host's connection go.
func (w *world) dropHost(h *hostConn) {
	w.mu.Lock()
	w.dropped[h] = true
	w.mu.Unlock()
	w.forgetHost(h)
}

// forgetHost forgets a host's sessions and what runs in them, to read
// them again.
func (w *world) forgetHost(h *hostConn) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sessions = slices.DeleteFunc(w.sessions, func(ss sessionInfo) bool { return ss.host == h })
	for id, v := range w.views {
		if w.hostOf[id] != h {
			continue
		}
		for _, win := range v.Windows {
			for _, l := range win.Layers {
				for _, b := range l.Blocks {
					delete(w.titles, string(b.BlockID))
					delete(w.infos, string(b.BlockID))
					delete(w.status, string(b.BlockID))
				}
			}
		}
		delete(w.views, id)
		delete(w.hostOf, id)
	}
}

// refreshView reads a session's view, and what runs in the blocks new to
// the world: their programs, titles and program status. Events keep them
// from then on, so what an event set first stays.
func (s *shared) refreshView(h *hostConn, id string) {
	var v rex.SessionView
	if err := h.client.Call("session.view", map[string]any{"session_id": id}, &v); err != nil {
		return
	}
	w := s.world
	w.mu.Lock()
	if old, ok := w.views[id]; ok && old.Revision > v.Revision || w.dropped[h] {
		w.mu.Unlock()
		return
	}
	w.views[id], w.hostOf[id] = v, h
	var fresh, others []string
	for _, win := range v.Windows {
		for _, l := range win.Layers {
			for _, b := range l.Blocks {
				if _, seen := w.titles[string(b.BlockID)]; seen || b.Availability != nil || b.CreatorName == rex.OnboardingCreator {
					continue
				}
				w.titles[string(b.BlockID)] = ""
				if b.CreatorName == rex.TerminalCreator {
					fresh = append(fresh, string(b.BlockID))
				} else {
					others = append(others, string(b.BlockID))
				}
			}
		}
	}
	w.mu.Unlock()
	read := func(b string) {
		title, records, _ := readBlock(h, id, b)
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.dropped[h] {
			return // or the block would count as read when the host is back
		}
		if w.titles[b] == "" {
			w.titles[b] = title
		}
		if _, ok := w.status[b]; !ok && len(records) > 0 {
			w.status[b] = map[string]statusRecord{}
			for _, r := range records {
				w.status[b][r.ID] = r
			}
		}
	}
	// A plugin's block may keep a call waiting, which holds up no other.
	for _, b := range others {
		go func() {
			if hasTerminal(h.client, id, b) {
				read(b)
				s.redraw()
			}
		}()
	}
	if len(fresh) == 0 {
		s.redraw()
		return
	}
	infos, _ := h.client.Blocks(id)
	for _, b := range fresh {
		read(b)
	}
	w.mu.Lock()
	for _, in := range infos {
		if _, ok := w.infos[in.ID]; !ok && !w.dropped[h] {
			w.infos[in.ID] = in
		}
	}
	w.mu.Unlock()
	s.redraw()
}

// readBlock reads a terminal block's title and program status records.
func readBlock(h *hostConn, session, block string) (title string, records []statusRecord, err error) {
	var st struct {
		Records []statusRecord `json:"records"`
	}
	title, err = readTitle(h.client, session, block)
	// Each is read whatever the other said, as refreshView always did.
	blockCall(h.client, session, block, "program_status", &st)
	return title, st.Records, err
}

// refreshBlock reads a block's title, program and status again, as the
// events of the block would have kept them, and gives them to the
// world and to the windows' panes.
func (s *shared) refreshBlock(h *hostConn, session, block string) {
	title, records, err := readBlock(h, session, block)
	if err != nil {
		return // the block has no terminal, or is gone, and its closing says so
	}
	infos, _ := h.client.Blocks(session)
	w := s.world
	w.mu.Lock()
	w.titles[block] = title
	var gone []string
	for id := range w.status[block] {
		if !slices.ContainsFunc(records, func(r statusRecord) bool { return r.ID == id }) {
			gone = append(gone, id)
		}
	}
	w.mu.Unlock()
	s.applyStatus(block, records, gone)
	i := slices.IndexFunc(infos, func(in rex.BlockInfo) bool { return in.ID == block })
	if i >= 0 {
		w.mu.Lock()
		w.infos[block] = infos[i]
		w.mu.Unlock()
	}
	s.eachWindow(func(a *App) {
		if p := a.panes[block]; p != nil {
			p.title = title
			if i >= 0 {
				a.applyOne(infos[i])
			}
		}
	})
	s.redraw()
}

// worldEvent takes an event of a host's server into the world, on the
// client's goroutine; what needs the server's answer is read on another.
func (s *shared) worldEvent(h *hostConn, e rex.Event) {
	switch e.Type {
	case "session_created", "session_destroyed", "session_moved":
		go s.refreshSessions(h)
		return
	case "session_event":
	default:
		return
	}
	var se rex.SessionEvent
	if json.Unmarshal(e.Payload, &se) != nil {
		return
	}
	switch se.Event.Type {
	case "session_label_changed": // a session event, as Rex sends it
		go s.refreshSessions(h)
	case "session_view_changed":
		go s.refreshView(h, se.SessionID)
	case "block_event":
		var be struct {
			BlockID string          `json:"block_id"`
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(se.Event.Payload, &be) == nil && s.applyBlockEvent(h, be.BlockID, be.Name, be.Payload) {
			s.redraw()
		}
	}
}

// applyBlockEvent takes the event of a block on host h into the world,
// reporting whether it changed what the sidebar shows.
func (s *shared) applyBlockEvent(h *hostConn, id, name string, payload json.RawMessage) bool {
	w := s.world
	switch name {
	case "title_changed":
		var ev struct {
			Title string `json:"title"`
		}
		json.Unmarshal(payload, &ev)
		w.mu.Lock()
		w.titles[id] = ev.Title
		w.mu.Unlock()
	case "process_changed":
		in, err := h.client.ProcessChanged(id, payload)
		if err != nil {
			return false
		}
		w.mu.Lock()
		w.infos[id] = in
		w.mu.Unlock()
	case "program_status_changed":
		var ev struct {
			Record statusRecord `json:"record"`
		}
		if json.Unmarshal(payload, &ev) != nil {
			return false
		}
		s.applyStatus(id, []statusRecord{ev.Record}, nil)
	case "program_status_removed":
		var ev struct {
			IDs []string `json:"ids"`
		}
		if json.Unmarshal(payload, &ev) != nil {
			return false
		}
		s.applyStatus(id, nil, ev.IDs)
	default:
		return false
	}
	return true
}

// applyStatus sets and removes a block's records: every change of a
// program's state passes here, and on to what the user hears of it.
func (s *shared) applyStatus(block string, set []statusRecord, removed []string) {
	w := s.world
	w.mu.Lock()
	recs := w.status[block]
	if recs == nil {
		recs = map[string]statusRecord{}
		w.status[block] = recs
	}
	before := maps.Clone(recs)
	for _, r := range set {
		recs[r.ID] = r
	}
	for _, id := range removed {
		delete(recs, id)
	}
	if len(recs) == 0 {
		delete(w.status, block)
	}
	news, withdraw := w.statusNews(block, recs, before, set, removed)
	w.mu.Unlock()
	if news != nil || withdraw {
		s.tellStatus(block, news, withdraw)
	}
}

// redraw draws every window again.
func (s *shared) redraw() { s.eachWindow(func(*App) {}) }

// sessionTabs are the tabs of a session as the sidebar lists them: the
// window's own, live, for its session, and for another the world's,
// panes without terminals, enough to name them and show their state.
func (a *App) sessionTabs(id string) (tabs []*Tab, active int) {
	if id == a.session {
		return a.tabs, a.active
	}
	w := a.world
	w.mu.Lock()
	defer w.mu.Unlock()
	v := w.views[id]
	pane := func(b rex.ViewBlock) *Pane {
		id := string(b.BlockID)
		in := w.infos[id]
		return &Pane{Block: id, Creator: b.CreatorName, info: in, title: w.titles[id], startDir: in.Dir, name: userLabel(b)}
	}
	for i, win := range v.Windows {
		blocks := map[string]rex.ViewBlock{}
		for _, l := range win.Layers {
			for _, b := range l.Blocks {
				blocks[string(b.BlockID)] = b
			}
		}
		var node func(l *rex.ViewNode) *Node
		node = func(l *rex.ViewNode) *Node {
			switch {
			case l == nil:
				return nil
			case l.Split == nil:
				return &Node{Pane: pane(blocks[string(l.BlockID)])}
			}
			return &Node{A: node(l.Split.Before), B: node(l.Split.After)}
		}
		t := &Tab{WID: string(win.WindowID), Name: win.Label}
		if t.Name == rex.DefaultWindowLabel(t.WID) {
			t.Name = ""
		}
		t.Root = node(win.Layers[0].Layout)
		for _, l := range win.Layers[1:] {
			t.Floats = append(t.Floats, &Float{ID: string(l.LayerID), Root: node(l.Layout)})
		}
		for _, p := range t.panes() {
			p.Tab = t
			if p.Block == string(win.FocusedBlockID) {
				t.Focus = p
			}
		}
		tabs = append(tabs, t)
		if win.WindowID == v.ActiveWindowID {
			active = i
		}
	}
	return tabs, active
}

// worldSessions are the sessions of every host, by host as the sidebar
// lists them, each in its server's order.
func (a *App) worldSessions() []sessionInfo {
	a.world.mu.Lock()
	list := slices.Clone(a.world.sessions)
	a.world.mu.Unlock()
	slices.SortStableFunc(list, func(x, y sessionInfo) int { return slices.Index(a.conns, x.host) - slices.Index(a.conns, y.host) })
	return list
}

// unread reports whether someone marked a pane unread; muted whether a
// tab is muted. Both are the app's, kept in its settings, as Rex keeps
// them in its app.
func unread(block string) bool { return prefs.Unread[block] }
func muted(wid string) bool    { return prefs.Muted[wid] }

// tabUnread reports whether a pane of the tab is marked unread.
func (t *Tab) unread() bool {
	return slices.ContainsFunc(t.panes(), func(p *Pane) bool { return unread(p.Block) })
}

// markRead takes the unread mark off a pane, as going to it does.
func markRead(block string) {
	if prefs.Unread[block] {
		delete(prefs.Unread, block)
		saveSettings()
	}
}

// muteTab mutes or unmutes a tab, as client.tab.mute does: window_id
// names it, else the selected tab; muted left out toggles.
func (a *App) muteTab(args map[string]any) {
	wid, _ := args["window_id"].(string)
	if t := a.tab(); wid == "" && t != nil {
		wid = t.WID
	}
	if wid == "" {
		return
	}
	on, ok := args["muted"].(bool)
	if !ok {
		on = !muted(wid)
	}
	if prefs.Muted == nil {
		prefs.Muted = map[string]bool{}
	}
	if on {
		prefs.Muted[wid] = true
	} else {
		delete(prefs.Muted, wid)
	}
	saveSettings()
}

// markUnread marks a pane unread or read, as client.tab.unread does:
// block_id names it, else the focused pane of the tab window_id names,
// else the selected tab's; unread left out toggles. Going to the pane
// marks it read again.
func (a *App) markUnread(args map[string]any) {
	block, _ := args["block_id"].(string)
	wid, _ := args["window_id"].(string)
	if block == "" {
		var tabs []*Tab
		for _, ss := range a.worldSessions() {
			ts, _ := a.sessionTabs(ss.ID)
			tabs = append(tabs, ts...)
		}
		if i := slices.IndexFunc(tabs, func(t *Tab) bool { return t.WID == wid }); wid != "" && i >= 0 {
			if f := tabs[i].Focus; f != nil {
				block = f.Block
			}
		} else if t := a.tab(); wid == "" && t != nil && t.Focus != nil {
			block = t.Focus.Block
		}
	}
	if block == "" {
		log.Printf("client.tab.unread: no pane for window %q", wid)
		return
	}
	on, ok := args["unread"].(bool)
	if !ok {
		on = !unread(block)
	}
	if prefs.Unread == nil {
		prefs.Unread = map[string]bool{}
	}
	if on {
		prefs.Unread[block] = true
	} else {
		delete(prefs.Unread, block)
	}
	saveSettings()
}
