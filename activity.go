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

// world is what the app knows of every session of the server, not only
// those its windows show, for the sidebar and Activity: the app hears
// the whole server's events (session.attach_all), as Rex's app lists
// every session. The client's goroutine writes it as events come, the
// windows read it as they draw.
type world struct {
	mu       sync.Mutex
	sessions []sessionInfo
	views    map[string]rex.SessionView
	infos    map[string]rex.BlockInfo
	titles   map[string]string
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
	return &world{views: map[string]rex.SessionView{}, infos: map[string]rex.BlockInfo{}, titles: map[string]string{}, status: map[string]map[string]statusRecord{},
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

// watch starts hearing the whole server and reads every session.
func (s *shared) watch() {
	var out struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	if err := s.client.Call("session.attach_all", map[string]any{"event_scope": "all"}, &out); err != nil {
		log.Printf("session.attach_all: %v", err)
		return
	}
	s.setSessions(out.Sessions)
}

// refreshSessions reads the server's sessions again.
func (s *shared) refreshSessions() {
	var out struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	if err := s.client.Call("session.list", map[string]any{}, &out); err == nil {
		s.setSessions(out.Sessions)
	}
}

// setSessions keeps the server's sessions, reads the views of those new
// to the world, and forgets those gone.
func (s *shared) setSessions(list []sessionInfo) {
	w := s.world
	w.mu.Lock()
	w.sessions = list
	var fresh []string
	for _, ss := range list {
		if _, ok := w.views[ss.ID]; !ok {
			fresh = append(fresh, ss.ID)
		}
	}
	for id := range w.views {
		if !slices.ContainsFunc(list, func(ss sessionInfo) bool { return ss.ID == id }) {
			delete(w.views, id)
		}
	}
	w.mu.Unlock()
	for _, id := range fresh {
		s.refreshView(id)
	}
	s.redraw()
}

// refreshView reads a session's view, and what runs in the blocks new to
// the world: their programs, titles and program status. Events keep them
// from then on, so what an event set first stays.
func (s *shared) refreshView(id string) {
	var v rex.SessionView
	if err := s.client.Call("session.view", map[string]any{"session_id": id}, &v); err != nil {
		return
	}
	w := s.world
	w.mu.Lock()
	if old, ok := w.views[id]; ok && old.Revision > v.Revision {
		w.mu.Unlock()
		return
	}
	w.views[id] = v
	var fresh []string
	for _, win := range v.Windows {
		for _, l := range win.Layers {
			for _, b := range l.Blocks {
				if _, seen := w.titles[string(b.BlockID)]; !seen && b.CreatorName == rex.TerminalCreator {
					w.titles[string(b.BlockID)] = ""
					fresh = append(fresh, string(b.BlockID))
				}
			}
		}
	}
	w.mu.Unlock()
	if len(fresh) == 0 {
		s.redraw()
		return
	}
	infos, _ := s.client.Blocks(id)
	for _, b := range fresh {
		var title struct {
			Title string `json:"title"`
		}
		var st struct {
			Records []statusRecord `json:"records"`
		}
		args := map[string]any{"session_id": id, "block_id": b}
		s.client.Call(rex.TerminalCreator+".title", args, &title)
		s.client.Call(rex.TerminalCreator+".program_status", args, &st)
		w.mu.Lock()
		if w.titles[b] == "" {
			w.titles[b] = title.Title
		}
		if _, ok := w.status[b]; !ok && len(st.Records) > 0 {
			w.status[b] = map[string]statusRecord{}
			for _, r := range st.Records {
				w.status[b][r.ID] = r
			}
		}
		w.mu.Unlock()
	}
	w.mu.Lock()
	for _, in := range infos {
		if _, ok := w.infos[in.ID]; !ok {
			w.infos[in.ID] = in
		}
	}
	w.mu.Unlock()
	s.redraw()
}

// worldEvent takes an event of the server's into the world, on the
// client's goroutine; what needs the server's answer is read on another.
func (s *shared) worldEvent(e rex.Event) {
	switch e.Type {
	case "session_created", "session_destroyed", "session_moved":
		go s.refreshSessions()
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
		go s.refreshSessions()
	case "session_view_changed":
		go s.refreshView(se.SessionID)
	case "block_event":
		var be struct {
			BlockID string          `json:"block_id"`
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(se.Event.Payload, &be) == nil && s.applyBlockEvent(be.BlockID, be.Name, be.Payload) {
			s.redraw()
		}
	}
}

// applyBlockEvent takes a block's event into the world, reporting whether
// it changed what the sidebar shows.
func (s *shared) applyBlockEvent(id, name string, payload json.RawMessage) bool {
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
		in, err := rex.ProcessChanged(id, payload)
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

// worldSessions are the server's sessions, in its order.
func (a *App) worldSessions() []sessionInfo {
	a.world.mu.Lock()
	defer a.world.mu.Unlock()
	return slices.Clone(a.world.sessions)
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
