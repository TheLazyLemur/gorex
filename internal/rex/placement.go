//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"github.com/google/jsonschema-go/jsonschema"
	"slices"
	"strings"
)

type newBlockIn struct {
	inSession
	Flavor         string          `json:"flavor" jsonschema:"The block's flavor, as block_creator.list lists it."`
	Host           hostRef         `json:"host,omitempty" jsonschema:"The host of the host list to run the block on, by its ID as hosts.list gives it. This server when left out."`
	Options        json.RawMessage `json:"options,omitempty" jsonschema:"The flavor's options, as its options_schema says."`
	Label          string          `json:"label,omitempty" jsonschema:"The block's label, at most 128 characters; the flavor's short name when left out." rex:"apitypes.Label"`
	IdempotencyKey string          `json:"idempotency_key,omitempty" jsonschema:"A key of the caller's choosing that makes a repeated call create the block once."`
}

type newBlockOut struct {
	BlockID  ID     `json:"block_id" jsonschema:"The new block, detached until session.move_block places it."`
	Revision uint64 `json:"revision" jsonschema:"The session's revision, which a detached block leaves as it was."`
}

type blockIn struct {
	inSession
	BlockID ID `json:"block_id" jsonschema:"The block."`
}

type moveBlockIn struct {
	inSession
	BlockID       ID         `json:"block_id" jsonschema:"The block to move, placed in any window or detached."`
	AnchorBlockID ID         `json:"anchor_block_id" jsonschema:"The block to put it beside, which must be in a window."`
	Direction     *direction `json:"direction,omitempty" jsonschema:"horizontal to put them side by side, vertical one above the other; horizontal when left out."`
	Side          *side      `json:"side,omitempty" jsonschema:"The side of the new split the block goes on; after when left out."`
	Ratio         float64    `json:"ratio,omitempty" jsonschema:"The before side's share of the space, above 0 and below 1; 0.5 when left out."`
}

type moveBlockOut struct {
	CreatedSplitID ID     `json:"created_split_id" jsonschema:"The split made beside the anchor."`
	RemovedSplitID ID     `json:"removed_split_id,omitempty" jsonschema:"The split the block left, which the move took away; left out when none was."`
	Revision       uint64 `json:"revision" jsonschema:"The session's revision after the call."`
}

type swapIn struct {
	inSession
	BlockID      ID `json:"block_id" jsonschema:"One block."`
	OtherBlockID ID `json:"other_block_id" jsonschema:"The other block."`
}

type describeOut struct {
	Block listedBlock `json:"block" jsonschema:"The block, as session.list_blocks lists it."`
	API   blockAPI    `json:"api,omitzero" jsonschema:"The block's methods and events."`
}

type destroyIn struct {
	inSession
	UndoableForSecs int `json:"undoable_for_secs,omitempty" jsonschema:"How many seconds to keep the session, hidden, so that the calling client can bring it back with client.undo_close, 600 at most. Zero, or leaving it out, destroys it at once."`
}

type moveSessionIn struct {
	inSession
	BeforeSessionID *string `json:"before_session_id,omitempty" jsonschema:"The session to put it before. Left out, it goes to the end."`
}

type creatorsOut struct {
	Creators   []creator `json:"creators" jsonschema:"The creators, with their flavors and their blocks' methods and events."`
	Generation uint64    `json:"generation,omitempty" jsonschema:"Identifies this version of the list. It starts at zero when the server starts and goes up each time the list changes. If a block_creators_changed event carries a higher number, call block_creator.list again. Left out when it is zero."`
}

type creator struct {
	Name         string        `json:"name" jsonschema:"The creator's name."`
	Title        string        `json:"title" jsonschema:"Its name for people to read."`
	Description  string        `json:"description" jsonschema:"What its blocks do."`
	HostID       string        `json:"host_id,omitempty" jsonschema:"Who and where its blocks run."`
	Plugin       string        `json:"plugin,omitempty" jsonschema:"The block plugin that offers the creator, as rex.plugin names it in the configuration file. Left out for a creator built into the server."`
	Availability *Availability `json:"availability,omitempty" jsonschema:"Why this creator can't make blocks right now, in the same words as a block's availability, such as plugin_crashed with the time of the next retry. Creating a block from it fails with block_unavailable until then. Left out when it can make blocks."`
	Flavors      []flavor      `json:"flavors" jsonschema:"Its flavors."`
	API          blockAPI      `json:"api" jsonschema:"Its blocks' methods and events."`
	Features     []string      `json:"features,omitempty" jsonschema:"The optional features it has; none are named yet."`
}

type flavor struct {
	Name          string   `json:"name" jsonschema:"The flavor's short name."`
	Flavor        string   `json:"flavor" jsonschema:"The flavor's full name, for a layout or session.new_block."`
	Title         string   `json:"title" jsonschema:"Its name for people to read."`
	Description   string   `json:"description" jsonschema:"What it makes."`
	OptionsSchema any      `json:"options_schema,omitempty" jsonschema:"The schema of its options."`
	UI            []string `json:"ui,omitempty" jsonschema:"The kinds of user interface this flavor's blocks present, as in session.view, in the order they prefer them. 'terminal' means a block serves the terminal data stream and the methods and events a terminal renderer uses. More kinds may come later: skip a kind you don't know. Left out when the blocks present none."`
}

type blockAPI struct {
	Events  map[string]any       `json:"events,omitempty" jsonschema:"The block events by name, each with the schema of its fields."`
	Methods map[string]apiMethod `json:"methods,omitempty" jsonschema:"The block methods by short name."`
}

type apiMethod struct {
	Description  string   `json:"description,omitempty" jsonschema:"What the method does."`
	InputSchema  any      `json:"input_schema,omitempty" jsonschema:"The schema of its arguments."`
	OutputSchema any      `json:"output_schema,omitempty" jsonschema:"The schema of its result."`
	Actions      []action `json:"actions,omitempty" jsonschema:"The actions that call it."`
}

type action struct {
	Name        string `json:"name" jsonschema:"The action's short name."`
	Title       string `json:"title" jsonschema:"Its name for people to read."`
	Description string `json:"description,omitempty" jsonschema:"What it does."`
	Category    string `json:"category,omitempty" jsonschema:"Its group."`
	Keywords    string `json:"keywords,omitempty" jsonschema:"More words to find it by."`
	Args        any    `json:"args,omitempty" jsonschema:"The arguments it calls the method with."`
	Repeats     bool   `json:"repeats,omitempty" jsonschema:"Whether holding its key runs it again."`
}

// sessionHelp is session.help's answer: help.all's, of the methods a
// session answers, and where the server serves its help.
type sessionHelp struct {
	HTTP       helpPaths    `json:"http"`
	Methods    []MethodHelp `json:"methods"`
	BlockTypes []blockType  `json:"block_types"`
}

type helpPaths struct {
	HelpPath     string `json:"help_path"`
	ControlPath  string `json:"control_path"`
	LLMSTxtPath  string `json:"llms_txt_path"`
	LLMSHTMLPath string `json:"llms_html_path"`
}

// sessionAnswers are the methods a session answers itself, in the order
// session.help lists them.
var sessionAnswers = []string{
	"block_creator.list", "session.view", "session.list_blocks", "session.describe_block", "session.new_block", "session.detach_block",
	"session.list_clients", "session.own_block", "session.disown_block", "session.set_label", "session.set_window_label",
	"session.set_block_label", "session.new_window", "session.new_layer", "session.float_block", "session.resize_layer",
	"session.set_layer_state", "session.raise_layer", "session.lower_layer", "session.close_layer", "session.close_window",
	"session.move_window", "session.new_split", "session.focus_block", "session.zoom_block", "session.move_block",
	"session.swap_blocks", "session.focus_direction", "session.focus_next_pane", "session.focus_previous_pane",
	"session.focus_next_window", "session.focus_previous_window", "session.focus_window", "session.resize_pane", "block.method",
}

func blockPlaceMethods() []*method {
	ex := inSession{exSession}
	help := def("session.help", "Describe the methods a session answers, and its blocks' methods.", (*Server).sessionHelp).readsOnly().
		note("The result is help.all's, of the methods the session answers itself and the block methods of its creators, with an http field more.",
			"help.all describes every method of the server, and is what most clients want.")
	// The result holds schemas, whose type nests itself, so it has none of
	// its own, as in Rex.
	help.output, help.request = nil, indent(ex)
	return []*method{
		def("session.new_block", "Start a block in no window; session.move_block places it.", (*Server).sessionNewBlock).
			example(newBlockIn{inSession: ex, Flavor: ShellFlavor, Label: "logs"}, newBlockOut{BlockID: exBlock, Revision: 7}).
			note("The block runs, sends events and answers its methods, but no window shows it until session.move_block places it.",
				"options go to the flavor's creator as they are.",
				"A client attached to the session owns the block it starts; otherwise the block has no owner until one claims it with session.own_block.",
				"A missing flavor, or a label that is too long or has control characters, fails with bad_request; a flavor no creator provides, with not_found."),
		def("session.detach_block", "Take a block out of its window without closing it.", (*Server).sessionDetachBlock).
			example(blockIn{inSession: ex, BlockID: exBlock}, outRevision{Revision: 21}).
			note("The block runs on: session.list_blocks lists it as detached, and session.move_block places it again.",
				"The window it was alone in closes; a focused block's window gives the focus to another of its blocks.",
				"Detaching a detached block changes nothing. A block not in the session fails with not_found."),
		def("session.move_block", "Split another block and put this block, placed or detached, in the new half.", (*Server).sessionMoveBlock).
			example(moveBlockIn{inSession: ex, BlockID: exBlock, AnchorBlockID: "block:<other-uuid>"}, moveBlockOut{CreatedSplitID: "split:<uuid>", RemovedSplitID: "split:<other-uuid>", Revision: 22}).
			note("The block and the anchor may be in different windows. A focused block takes the focus with it, its new window becoming the active one; a detached block takes no focus.",
				"A zoom follows its block within its window, and ends when the block moves to another window. Moving another block leaves it.",
				"A window the move empties closes. Every split keeps its ID but the two the result names.",
				"The same block twice, a bad ratio, direction or side fail with bad_request; a block not in the session, or an anchor in no window, with not_found."),
		def("session.swap_blocks", "Swap the places of two blocks.", (*Server).sessionSwapBlocks).
			example(swapIn{inSession: ex, BlockID: exBlock, OtherBlockID: "block:<other-uuid>"}, outRevision{Revision: 23}).
			note("Both blocks must be in a window, the same or not. Only they move: the splits, their ratios and IDs stay.",
				"A block focused in the active window takes the focus with it, its new window becoming the active one; in another window the focus stays where it was.",
				"A zoom stays with its block while the block stays in its window, and ends otherwise.",
				"The same block twice fails with bad_request; a block in no window, with not_found."),
		def("session.describe_block", "Describe a block, and the methods and events it has.", (*Server).sessionDescribeBlock).readsOnly().looksUpNull("block_id").
			example(blockIn{inSession: ex, BlockID: exBlock}, describeOut{Block: listedBlock{BlockID: exBlock, Label: "shell", CreatorName: TerminalCreator, Flavor: ShellFlavor, Placement: "placed", WindowID: exWindow}}).
			note("api is as block_creator.list gives its creator's. Call a method as <creator>.<method> with session_id, block_id and its arguments under args.",
				"A block not in the session, detached ones aside, fails with not_found."),
		def("block_creator.list", "List the creators the server makes blocks with, and their flavors.", (*Server).blockCreatorList).readsOnly().
			example(struct{}{}, creatorsOut{Creators: []creator{{Name: TerminalCreator, Title: "Terminal", Flavors: []flavor{}}}}).
			note("The creators are sorted by name. Give a flavor's flavor to session.new_block or a layout's block, with options its options_schema allows.",
				"api.methods are the methods every block of the creator has: call one as <creator>.<method> with session_id, block_id and its arguments under args.",
				"A creator that a block plugin offers names it in plugin. While the plugin is down, the creator stays listed with an availability that says why, such as plugin_crashed, and creating a block from it fails with block_unavailable. A creator built into the server has neither.",
				"The list can change while the server runs. Every connected client then receives a block_creators_changed event with the new generation. Call this method again when that number is higher than the one you have, and after every reconnect."),
		def("session.destroy", "Destroy a session, closing every block in it.", (*Server).sessionDestroy).optional("session_id").
			example(destroyIn{inSession: ex}, struct{}{}).
			note("Every block of the session closes, its program hung up; every client is detached from it.",
				"The connection must be attached to the session, or the call fails with conflict; a session that does not exist fails with session_not_found."),
		def("session.move", "Move a session to another place in session.list's order.", (*Server).sessionMove).optional("session_id").
			example(moveSessionIn{inSession: ex}, struct{}{}).
			note("The order is every client's. Moving a session where it is changes nothing.",
				"The connection must be attached to the session it moves, or the call fails with conflict.",
				"before_session_id naming the session moved fails with bad_request; either ID naming no session, with session_not_found."),
		help,
	}
}

// optionsSchema is the shell flavor's options_schema, with the defaults
// of exit, which struct tags cannot give.
func optionsSchema() *jsonschema.Schema {
	s := schemaOf[BlockOptions]()
	delete(s.Properties, "step") // an onboarding block's
	exit := s.Properties["exit"].Properties
	exit["on_completion"].Default = json.RawMessage("true")
	exit["quick_exit_threshold_ms"].Default = json.RawMessage("250")
	return s
}

func (s *Server) blockCreatorList(*ctrl, struct{}) (creatorsOut, error) {
	// The generation is read first: a change after it reads as an older
	// one, so the client hears of it and asks again.
	s.plugins.mu.Lock()
	out := creatorsOut{Creators: []creator{}, Generation: s.plugins.generation}
	s.plugins.mu.Unlock()
	for _, c := range s.offered() {
		out.Creators = append(out.Creators, creator{Name: c.name, Title: c.title, Description: c.description, HostID: s.hostID, Plugin: c.plugin,
			Availability: s.creatorAvailability(c), Flavors: c.flavors, API: c.api()})
	}
	return out, nil
}

func (s *Server) sessionHelp(*ctrl, inSession) (any, error) {
	out := sessionHelp{HTTP: helpPaths{HelpPath: "/api/help", ControlPath: "/api/control"}, BlockTypes: blockTypes(s.offered())}
	all := helpAll(s.offered()).Methods
	for _, name := range sessionAnswers {
		if i := slices.IndexFunc(all, func(m MethodHelp) bool { return m.Name == name }); i >= 0 {
			out.Methods = append(out.Methods, all[i])
		}
	}
	return out, nil
}

func (s *Server) sessionNewBlock(c *ctrl, in newBlockIn) (newBlockOut, error) {
	label := strings.TrimSpace(in.Label)
	if err := validating(checkLabel(label)); err != nil {
		return newBlockOut{}, err
	}
	if err := validating(checkFlavor(in.Flavor)); err != nil {
		return newBlockOut{}, err
	}
	var cr *blockCreator
	var err error
	if in.Host == "" {
		if cr, err = s.creatable(in.Flavor); err != nil {
			return newBlockOut{}, err
		}
	}
	// A tunnel, an fs block or a plugin reads its own options as it starts.
	o := BlockOptions{raw: in.Options}
	if len(in.Options) > 0 && string(in.Options) != "null" && cr != nil && cr != tunnel && cr != fsCreator && cr.plugin == "" {
		if err := json.Unmarshal(in.Options, &o); err != nil {
			return newBlockOut{}, apiErr(CodeBadRequest, "options: %v", err)
		}
	}
	room := func() (*rsession, error) {
		rs, err := s.rsession(in.SessionID)
		if err != nil {
			return nil, err
		}
		return rs, s.roomForBlocks(1)
	}
	s.mu.Lock()
	_, err = room()
	s.mu.Unlock()
	if err != nil {
		return newBlockOut{}, err
	}
	layout, started, err := s.start(string(in.SessionID), "", &LayoutNode{Block: &LayoutBlock{Host: in.Host, Flavor: in.Flavor, Options: &o, Label: label}}, c)
	if err != nil {
		return newBlockOut{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := room()
	if err != nil {
		kill(started)
		return newBlockOut{}, err
	}
	rs.model.Detached = append(rs.model.Detached, layout.Block)
	s.adopt(rs, layout, started, c)
	return newBlockOut{BlockID: ID(layout.Block.ID), Revision: rs.model.Revision}, nil
}

func (s *Server) sessionDetachBlock(_ *ctrl, in blockIn) (outRevision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	id := string(in.BlockID)
	w := rs.placedIn(id)
	if w == nil && rs.detached(id) == nil {
		return outRevision{}, apiErr(CodeNotFound, "block not found: %s", id)
	}
	if w != nil {
		b, _ := s.unplace(rs, w, id)
		rs.model.Detached = append(rs.model.Detached, b)
		s.bump(rs)
	}
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionMoveBlock(_ *ctrl, in moveBlockIn) (moveBlockOut, error) {
	id, anchor := string(in.BlockID), string(in.AnchorBlockID)
	dir, sd := direction("horizontal"), side("after")
	if in.Direction != nil {
		dir = *in.Direction
	}
	if in.Side != nil {
		sd = *in.Side
	}
	switch {
	case id == anchor:
		return moveBlockOut{}, apiErr(CodeBadRequest, "input: validating: block_id and anchor_block_id must differ")
	case in.Ratio < 0 || in.Ratio >= 1:
		return moveBlockOut{}, apiErr(CodeBadRequest, "input: validating: split ratio must be greater than 0 and less than 1")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return moveBlockOut{}, err
	}
	from, to := rs.placedIn(id), rs.placedIn(anchor)
	if from == nil && rs.detached(id) == nil || to == nil {
		return moveBlockOut{}, apiErr(CodeNotFound, "block %s must be in the session, and %s in a window", id, anchor)
	}
	if from != to {
		if err := s.roomForWindows(rs, 0, to.ID, len(to.blocks())+1); err != nil {
			return moveBlockOut{}, err
		}
	}
	focused := from != nil && from.Focus == id
	// A zoom follows its block while it stays in its window's tiled
	// layout, or focused in a floating layer.
	zoomed := from == to && to.Zoom == id
	floatZoomed := from == to && to.FloatZoom == id
	var b *LayoutBlock
	removed := ""
	if from != nil {
		b, removed = s.unplace(rs, from, id)
	} else {
		b = rs.takeDetached(id)
	}
	n, _, layer := to.locate(anchor)
	old := *n
	sp := &LayoutSplit{ID: newID("split"), Direction: string(dir), Ratio: cmp(in.Ratio, 0.5), Before: &old, After: &LayoutNode{Block: b}}
	if sd == "before" {
		sp.Before, sp.After = sp.After, sp.Before
	}
	*n = LayoutNode{Split: sp}
	if zoomed && layer == nil {
		to.Zoom = id
	}
	if floatZoomed && layer != nil {
		to.FloatZoom = id
	}
	if focused {
		s.activate(rs, to)
		rs.focus(to, id)
	}
	s.bump(rs)
	return moveBlockOut{CreatedSplitID: ID(sp.ID), RemovedSplitID: ID(removed), Revision: rs.model.Revision}, nil
}

func (s *Server) sessionSwapBlocks(_ *ctrl, in swapIn) (outRevision, error) {
	a, b := string(in.BlockID), string(in.OtherBlockID)
	if a == b {
		return outRevision{}, apiErr(CodeBadRequest, "input: validating: block_id and other_block_id must differ")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return outRevision{}, err
	}
	wa, wb := rs.placedIn(a), rs.placedIn(b)
	if wa == nil {
		return outRevision{}, apiErr(CodeNotFound, "block %s not found in any window", a)
	}
	if wb == nil {
		return outRevision{}, apiErr(CodeNotFound, "block %s not found in any window", b)
	}
	// The block focused in the active window takes the focus with it.
	follow := ""
	if w := rs.window(rs.model.Active); w != nil && (w.Focus == a || w.Focus == b) {
		follow = w.Focus
	}
	na, _, _ := wa.locate(a)
	nb, _, _ := wb.locate(b)
	na.Block, nb.Block = nb.Block, na.Block
	windows := []*windowModel{wa}
	if wb != wa {
		windows = append(windows, wb)
	}
	for _, w := range windows {
		// Elsewhere the focus stays where it was, and a zoom with its
		// block while the window still holds it.
		switch w.Focus {
		case a:
			w.Focus = b
		case b:
			w.Focus = a
		}
		if _, _, f := w.locate(w.Zoom); (w.Zoom == a || w.Zoom == b) && (rs.placedIn(w.Zoom) != w || f != nil) {
			w.Zoom = ""
		}
		if _, _, f := w.locate(w.FloatZoom); w.FloatZoom != "" && (f == nil || w.Focus != w.FloatZoom) {
			w.FloatZoom = ""
		}
	}
	if follow != "" {
		w := rs.placedIn(follow)
		s.activate(rs, w)
		rs.focus(w, follow)
	}
	s.bump(rs)
	return outRevision{rs.model.Revision}, nil
}

func (s *Server) sessionDescribeBlock(_ *ctrl, in blockIn) (describeOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return describeOut{}, err
	}
	if s.blocks[string(in.BlockID)] == nil || !rs.hasBlock(string(in.BlockID)) {
		return describeOut{}, apiErr(CodeNotFound, "block not found: %s", quotedID("block", string(in.BlockID)))
	}
	blocks := s.listBlocks(rs)
	i := slices.IndexFunc(blocks, func(b listedBlock) bool { return b.BlockID == in.BlockID })
	return describeOut{Block: blocks[i], API: s.blocks[string(in.BlockID)].api()}, nil
}

func (s *Server) sessionDestroy(c *ctrl, in destroyIn) (struct{}, error) {
	s.mu.Lock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		s.mu.Unlock()
		return struct{}{}, err
	}
	// As Rex: the clients leave (in the order they attached, where Rex's
	// order varies), the view changes, its blocks close, and then the
	// session is gone; the clients that were attached hear it all.
	var attached, hearing []*ctrl
	for c := range s.ctrls {
		if _, ok := c.sessions[rs.model.ID]; ok {
			attached = append(attached, c)
		}
		if c.hears(rs.model.ID, "session_destroyed") {
			hearing = append(hearing, c)
		}
	}
	slices.SortFunc(attached, func(a, b *ctrl) int { return a.sessions[rs.model.ID].n - b.sessions[rs.model.ID].n })
	p, _ := json.Marshal(map[string]string{"session_id": rs.model.ID})
	if d := s.undoable(c, rs, in.UndoableForSecs); d > 0 && len(rs.model.Windows) > 0 {
		// As Rex: each client leaves as from session.detach, its blocks
		// passing on, all of them hearing it, and the session hides with
		// its blocks running.
		closed := s.holdSession(c, rs, d)
		for _, a := range attached {
			if s.releaseAll(a, rs) {
				s.bump(rs)
			}
			s.emit(rs, "client_disconnected", clientEvent{ClientID: a.id, Principal: a.principal})
		}
		for _, a := range attached {
			delete(a.sessions, rs.model.ID)
		}
		for _, h := range hearing {
			h.conn.event(Event{Type: "session_destroyed", Payload: p}, dropped{EventType: "session_destroyed", SessionID: rs.model.ID})
		}
		s.mu.Unlock()
		killNow(closed)
		return struct{}{}, nil
	}
	for _, c := range attached {
		s.emit(rs, "client_disconnected", clientEvent{ClientID: c.id, Principal: c.principal})
	}
	var closed []*block
	for _, id := range rs.model.blockIDs() {
		rs.closing = append(rs.closing, s.life(rs.node(id), "session"))
		closed = append(closed, s.dropBlock(id))
	}
	// Rex counts a change of the view for each block it takes out of a
	// window, and sends one session_view_changed for them all.
	if placed := len(rs.model.blockIDs()) - len(rs.model.Detached); placed > 0 {
		rs.model.Revision += uint64(placed - 1)
		s.bump(rs)
	} else {
		s.closed(rs)
	}
	for _, c := range attached {
		delete(c.sessions, rs.model.ID)
	}
	s.rsessions = slices.DeleteFunc(s.rsessions, func(o *rsession) bool { return o == rs })
	// shortcut: a session destroyed with undo keeps its agent's link until the server stops; drop it when its hold ends if the directory's leftovers matter.
	s.agents.dropSession(rs.model.ID)
	for _, c := range hearing {
		c.conn.event(Event{Type: "session_destroyed", Payload: p}, dropped{EventType: "session_destroyed", SessionID: rs.model.ID})
	}
	s.mu.Unlock()
	killNow(closed)
	return struct{}{}, nil
}

func (s *Server) sessionMove(_ *ctrl, in moveSessionIn) (struct{}, error) {
	if in.BeforeSessionID != nil && *in.BeforeSessionID == in.SessionID {
		return struct{}{}, apiErr(CodeBadRequest, "before_session_id must identify a different session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return struct{}{}, err
	}
	rest := slices.DeleteFunc(slices.Clone(s.rsessions), func(o *rsession) bool { return o == rs })
	at := len(rest)
	if in.BeforeSessionID != nil {
		before, err := s.rsession(*in.BeforeSessionID)
		if err != nil {
			return struct{}{}, err
		}
		at = slices.Index(rest, before)
	}
	was := slices.Index(s.rsessions, rs)
	s.rsessions = slices.Insert(rest, at, rs)
	if at == was {
		return struct{}{}, nil // as Rex: nothing moved, nothing said
	}
	ev := sessionMoved{SessionID: rs.model.ID}
	if at+1 < len(s.rsessions) {
		ev.BeforeSessionID = s.rsessions[at+1].model.ID
	}
	s.sessionEvent("session_moved", ev)
	return struct{}{}, nil
}
