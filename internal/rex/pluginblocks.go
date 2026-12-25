//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"gorex/internal/blockplugin"

	"github.com/google/jsonschema-go/jsonschema"
	"go.mitchellh.com/libghostty"
)

// How long a plugin has for what the server asks of its blocks, as
// recorded from Rex.
const (
	pluginBlockStart    = 30 * time.Second // block.create and block.restore
	pluginBlockSave     = 10 * time.Second
	pluginBlockSaveStop = 2 * time.Second // as the server stops
	pluginBlockClose    = 3 * time.Second
	pluginTerminalOpen  = 5 * time.Second
	// pluginSaveDelay is how long after a block is made, or its plugin
	// asks, it is saved, so that a burst of asking saves it once.
	pluginSaveDelay = 500 * time.Millisecond
)

// GoRex's own limits, where Rex has none or it is not known: on what waits
// for a plugin that does not read, on the events of a block not yet in its
// session, and on a block's snapshot.
const (
	maxPluginQueue   = 16 << 20
	maxEarlyEvents   = 1000
	maxOddActions    = 5 // that the log tells of, for each run
	maxSnapshotBytes = 256 << 20
	maxSnapshotFiles = 10000
)

// Why a plugin's block can't take calls, in Rex's words, beside its
// plugin's reasons.
var (
	blockRestoring    = Availability{State: "starting", Reason: "restoring", Message: "the block's creator is restoring it"}
	blockComingBack   = Availability{State: "unavailable", Reason: "restoring", Message: "the block is being restored"}
	blockFailed       = Availability{State: "unavailable", Reason: "block_failed", Message: "the block failed in its plugin"}
	blockNotRestored  = Availability{State: "unavailable", Reason: "restore_failed", Message: "the plugin could not restore the block"}
	blockIncompatible = Availability{State: "unavailable", Reason: "state_incompatible", Message: "the plugin cannot use the block's saved state"}
	blockNotOffered   = Availability{State: "unavailable", Reason: "plugin_missing", Message: "the plugin no longer offers this kind of block"}
)

// pluginBlock is what the server knows of a block a plugin runs; the
// server's mu guards it.
type pluginBlock struct {
	s       *Server
	plugin  string          // the plugin that made it, by name
	session string          // the session it is in, or was when a close held it
	options json.RawMessage // as its maker gave them, nil when it gave none
	creator *blockCreator   // as the plugin last offered it
	ui      []string
	// run is the plugin's run the block lives in, nil while in none.
	run *pluginRun
	// restoring: the plugin has not said yet whether it has the block back,
	// so what it would save is not the block's state.
	restoring bool
	// waiting: an earlier server saved the block, and no plugin has offered
	// its creator since.
	waiting bool
	// blocked: the plugin failed the block, which it is asked for again only
	// once somebody asks for the plugin's restart.
	blocked bool
	closed  bool
	focused bool            // as the plugin was last told
	leaving bool            // its run ends, so it hears nothing more
	life    context.Context // while it is in its run, which its calls wait for
	unlive  context.CancelFunc
	saveDue bool
	early   int    // the bytes of the events it had before its session, under evMu
	streams uint64 // the terminal streams it opened
	// settled is closed once a starting block no longer is.
	settled        chan struct{}
	events, action uint64 // the last numbers sent and read
	ctx            context.Context
	cancel         context.CancelFunc // ends its calls as it closes

	saving sync.Mutex // one snapshot at a time; taken before the server's mu
}

// savedPluginBlock is a plugin's block among the saved sessions; what the
// plugin saved of it is in files of its own.
type savedPluginBlock struct {
	Plugin  string          `json:"plugin"`
	Options json.RawMessage `json:"options,omitempty"`
	UI      []string        `json:"ui,omitempty"`
}

// pluginRun is one run of a plugin's program, as its blocks know it. What
// tells the plugin something without an answer goes through its queue, so
// that nothing but the queue's goroutine waits for a plugin to read.
type pluginRun struct {
	s       *Server
	name    string
	scratch string
	proc    *blockplugin.Plugin // set before any block joins
	blocks  map[string]*block   // those that live in it; under the server's mu
	odd     int                 // actions that could not be read; the reading goroutine's own

	mu     sync.Mutex
	queue  []*blockplugin.BlockEvent
	size   int               // of what is queued, in bytes
	behind bool              // it left too much unread
	acks   map[string]uint64 // by block, the last action read
	wake   chan struct{}
}

func newPluginBlock(s *Server, id, session, flavor string, cr *blockCreator, options json.RawMessage) *block {
	ctx, cancel := context.WithCancel(context.Background())
	b := &block{id: id, created: time.Now(), creator: cr, flavor: flavor, rules: &s.rules,
		streams: map[*stream]struct{}{}, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1),
		plug: &pluginBlock{s: s, plugin: cr.plugin, session: session, options: options, ctx: ctx, cancel: cancel}}
	b.offeredBy(cr)
	return b
}

// offeredBy gives a block its creator as the plugin offers it now, and with
// "terminal" in its user interface a terminal. As in Rex, it has that once:
// as it is made, or first brought back after the server started. A flavor the
// plugin no longer has keeps the user interface it had, as the block may
// still come back.
func (b *block) offeredBy(cr *blockCreator) {
	b.plug.creator = cr
	if i := slices.IndexFunc(cr.flavors, func(f flavor) bool { return f.Flavor == b.flavor }); i >= 0 {
		b.plug.ui = cr.flavors[i].UI
	}
	if !slices.Contains(b.plug.ui, "terminal") {
		return
	}
	if err := b.hostUI(b.startTerminal); err != nil {
		slog.Error("a plugin's block has no terminal", "plugin", b.plug.plugin, "block", b.id, "error", err)
	}
}

// pluginTerminal is a run of a plugin block's terminal UI.
type pluginTerminal struct {
	*blockplugin.Terminal
	b *block
	r *pluginRun
}

// startTerminal asks the block's plugin for its terminal UI.
func (b *block) startTerminal(ctx context.Context, sz blockplugin.TerminalSize) (uiRun, error) {
	p, s := b.plug, b.plug.s
	s.mu.Lock()
	r := p.run
	p.streams++
	open := &blockplugin.TerminalOpen{RequestHeader: blockplugin.RequestHeader{TimeoutMS: pluginTerminalOpen.Milliseconds()},
		BlockID: b.id, StreamID: p.streams, Size: sz, Env: []string{"TERM=xterm-256color", "COLORTERM=truecolor"}}
	away := r == nil || p.restoring || b.leavingUI()
	s.mu.Unlock()
	if away {
		return nil, errUIAway
	}
	t, err := r.proc.OpenTerminal(ctx, open)
	switch {
	case err == nil:
		return pluginTerminal{t, b, r}, nil
	case r.ended():
		return nil, errUIAway
	}
	return nil, err
}

// leavingUI reports whether the block's plugin is told to end, or the
// server stops; under the server's mu.
func (b *block) leavingUI() bool { return b.plug.leaving || b.plug.s.quitting }

func (r *pluginRun) ended() bool {
	select {
	case <-r.proc.Done():
		return true
	default:
		return false
	}
}

// Cancel tells the plugin that the server ended the run, but not one that
// ends itself, as in Rex.
func (t pluginTerminal) Cancel() error {
	t.b.plug.s.mu.Lock()
	leaving := t.b.leavingUI()
	t.b.plug.s.mu.Unlock()
	if leaving || t.r.ended() {
		return nil
	}
	return t.Terminal.Cancel()
}

// End is what the plugin says of the run's end, in the results Rex has.
func (t pluginTerminal) End() uiEnd {
	c, err := t.Closed()
	t.b.plug.s.mu.Lock()
	leaving := t.b.leavingUI()
	t.b.plug.s.mu.Unlock()
	switch {
	case leaving || t.r.ended():
		return uiEnd{err: errUIAway}
	case err != nil:
		return uiEnd{err: err}
	case c.TerminalResult == "done":
		return uiEnd{done: true}
	case c.TerminalResult == "stopped":
		return uiEnd{}
	case strings.TrimSpace(c.Message) == "":
		return uiEnd{err: errors.New("the terminal UI failed")}
	}
	return uiEnd{err: errors.New(c.Message)}
}

// savedBlock is a block of a plugin as the saved sessions have it, which
// waits for its plugin.
func (s *Server) savedBlock(id, session, flavor string, saved savedPluginBlock) (*block, error) {
	dot := strings.LastIndexByte(flavor, '.')
	if dot < 0 || saved.Plugin == "" {
		return nil, fmt.Errorf("%q of plugin %q is no plugin's flavor", flavor, saved.Plugin)
	}
	cr := &blockCreator{name: flavor[:dot], plugin: saved.Plugin, declared: &blockAPI{Methods: map[string]apiMethod{}}}
	b := newPluginBlock(s, id, session, flavor, cr, saved.Options)
	b.plug.waiting = true
	b.availability = b.waitsFor(nil)
	b.plug.ui = saved.UI
	return b, nil
}

// waitsFor says why a saved block's plugin has not brought it back, which
// has to do with who offers its creator now.
func (b *block) waitsFor(offered []*blockCreator) *Availability {
	why := fmt.Sprintf("the block waits for creator %s of owner %q to be registered", b.creator.name, b.plug.plugin)
	for _, c := range offered {
		if c.name == b.creator.name && c.plugin != "" && c.plugin != b.plug.plugin {
			why = fmt.Sprintf("plugin %s saved the block, and plugin %s now offers %s", b.plug.plugin, c.plugin, c.name)
		}
	}
	return &Availability{State: "unavailable", Reason: "creator_missing", Message: why}
}

// startPluginBlock asks a creator's plugin for a new block. No lock is held.
func (s *Server) startPluginBlock(id, session, flavor string, cr *blockCreator, options json.RawMessage, c *ctrl) (*block, error) {
	if string(options) == "null" {
		options = nil
	}
	// JSON has a deepest level, and one block past it would keep every
	// session from being saved.
	saved, err := json.Marshal(savedState{Sessions: []savedSession{{Plugins: map[string]savedPluginBlock{id: {Options: options}}}}})
	if err == nil {
		err = json.Unmarshal(saved, new(savedState))
	}
	if err != nil {
		return nil, apiErr(CodeBadRequest, "creating %q: options: %v", flavor, err)
	}
	b := newPluginBlock(s, id, session, flavor, cr, options)
	s.mu.Lock()
	r := s.supervisor.runOf(cr.plugin)
	if r == nil { // it ended just now
		s.mu.Unlock()
		b.closePlugin()
		return nil, noBlock(flavor, id, &pluginRestarting)
	}
	r.join(b)
	s.mu.Unlock()
	_, err = r.proc.Request(context.Background(), &blockplugin.BlockCreate{
		RequestHeader: blockplugin.RequestHeader{TimeoutMS: pluginBlockStart.Milliseconds()},
		SessionID:     session, BlockID: id, Creator: cr.name, Flavor: shortFlavor(flavor), Options: options, Caller: callerOf(c)})
	if err == nil {
		if names := uiReserved(*cr.declared); b.tui != nil && names != "" { // Rex asks the plugin first too
			b.closePlugin()
			return nil, apiErr(CodeBadRequest, "hosting the terminal UI of flavor %q: the block's API uses names reserved for its terminal: %s", flavor, names)
		}
		r.saveSoon(b)
		return b, nil
	}
	s.mu.Lock()
	b.unjoin()
	s.mu.Unlock()
	b.plug.cancel()
	b.finish()
	b.end()
	if b.tui != nil {
		b.tui.close()
	}
	var refused *blockplugin.Error
	switch {
	case errors.As(err, &refused):
		return nil, pluginRefusal(refused, fmt.Sprintf("creating %q: ", flavor))
	case errors.Is(err, context.DeadlineExceeded):
		return nil, apiErr(CodeTimeout, "creating %q: the plugin did not create the block within %s", flavor, pluginBlockStart)
	}
	return nil, noBlock(flavor, id, &Availability{Message: "the block is closing"})
}

// noBlock is the error for a new block whose creator can't make one now.
func noBlock(flavor, id string, a *Availability) error {
	return apiErr(CodeBlockUnavailable, "creating %q: block %s is unavailable: %s", flavor, id, firstOf(a.Message, a.Reason))
}

func shortFlavor(flavor string) string { return flavor[strings.LastIndexByte(flavor, '.')+1:] }

// callerOf is who asked for something, as a plugin reads it.
func callerOf(c *ctrl) json.RawMessage {
	if c == nil || c.id == "" {
		return nil
	}
	b, _ := json.Marshal(struct {
		ClientID  string    `json:"client_id"`
		Principal principal `json:"principal"`
	}{c.id, c.principal})
	return b
}

// pluginRefusal is a plugin's error as the API's: only these codes have
// a meaning to Rex.
func pluginRefusal(e *blockplugin.Error, doing string) error {
	code := map[string]string{"not_found": CodeNotFound, "conflict": CodeConflict, "invalid_input": CodeBadRequest, "refused": CodeRefused, "too_large": CodeTooLarge}[e.Code]
	if code == "" {
		code = CodeInternal
	}
	return apiErr(code, "%s%s", doing, pluginText(e.Message))
}

// pluginText is a plugin's words for people, on as many lines as it gave:
// a terminal may show them, which they must not drive.
func pluginText(s string) string {
	const most = 8 << 10
	if len(s) > most {
		s = s[:most] + "…"
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if strings.TrimSpace(s) == "" {
		return "internal"
	}
	return s
}

// pluginMethods are the methods a plugin's creator says its blocks have.
func pluginMethods(api *blockAPI) (map[string]*blockMethod, []clientAction, error) {
	methods, actions := map[string]*blockMethod{}, []clientAction{}
	for name, m := range api.Methods {
		schema := func(v any) (*jsonschema.Schema, error) {
			if v == nil {
				return nil, nil
			}
			b, _ := json.Marshal(v)
			s := new(jsonschema.Schema)
			if err := json.Unmarshal(b, s); err != nil {
				return nil, err
			}
			_, err := json.Marshal(s) // the help lists it: one that cannot be written fails all of it
			return s, err
		}
		in, err := schema(m.InputSchema)
		if err != nil {
			return nil, nil, fmt.Errorf("method %q: decoding input schema: %w", name, err)
		}
		out, err := schema(m.OutputSchema)
		if err != nil {
			return nil, nil, fmt.Errorf("method %q: decoding output schema: %w", name, err)
		}
		if in != nil && endless(in) {
			slog.Warn("not checking the arguments of a plugin's method, because checking them against its schema might never end", "method", name)
			in = nil
		}
		var resolved *jsonschema.Resolved
		if in != nil {
			if resolved, err = lenient(in).Resolve(nil); err != nil {
				return nil, nil, fmt.Errorf("method %q: resolving input schema: %w", name, err)
			}
		}
		methods[name] = &blockMethod{name: name, description: m.Description, args: in, output: out,
			run: func(s *Server, c *ctrl, b *block, args json.RawMessage) (any, error) {
				if len(args) == 0 {
					args = json.RawMessage("{}")
				}
				if resolved != nil {
					var v any
					json.Unmarshal(args, &v)
					if err := resolved.Validate(v); err != nil {
						return nil, apiErr(CodeBadRequest, "validating input: %v", err)
					}
				}
				return s.callPlugin(c, b, name, args)
			}}
		for _, a := range m.Actions {
			if a.Name == name { // as Rex lists them, an action goes by its method's name
				actions = append(actions, clientAction{Name: name, Title: a.Title, Description: a.Description, Category: a.Category, Keywords: a.Keywords, Repeats: a.Repeats})
			}
		}
	}
	return methods, actions, nil
}

// endless reports whether checking a value against a schema might never end,
// or fill the stack, which ends the server: a reference in it leads back to
// where it is without a step into the value, or too many follow each other.
// Of what a reference may mean it takes every meaning.
func endless(schema *jsonschema.Schema) bool {
	const most = 10000 // schemas checked in the place of one
	b, _ := json.Marshal(schema)
	var root any
	json.Unmarshal(b, &root)
	bases, anchors, all := []any{root}, map[string][]any{}, []any{}
	var find func(v any)
	find = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, e := range v {
				find(e)
			}
		case map[string]any:
			all = append(all, v)
			for k, e := range v {
				if id, ok := e.(string); ok && (k == "$id" || k == "$anchor" || k == "$dynamicAnchor") {
					id = strings.TrimPrefix(id, "#")
					anchors[id] = append(anchors[id], v)
					if k == "$id" {
						bases = append(bases, v)
					}
				}
				find(e)
			}
		}
	}
	find(root)
	if len(bases) > 100 {
		return true
	}
	meanings := func(ref string) []any {
		_, at, _ := strings.Cut(ref, "#")
		at, _ = url.PathUnescape(at)
		if at != "" && at[0] != '/' {
			return anchors[at]
		}
		out := slices.Clone(bases)
		for i := range out {
			for _, k := range strings.Split(at, "/")[1:] {
				k = strings.ReplaceAll(strings.ReplaceAll(k, "~1", "/"), "~0", "~")
				switch in := out[i].(type) {
				case map[string]any:
					out[i] = in[k]
				case []any:
					out[i] = nil
					if n, err := strconv.Atoi(k); err == nil && n >= 0 && n < len(in) {
						out[i] = in[n]
					}
				}
			}
		}
		return out
	}
	steps := map[uintptr]int{} // by schema, most while they are counted
	var count func(v any) int
	count = func(v any) int {
		m, ok := v.(map[string]any)
		if !ok {
			return 1
		}
		at := reflect.ValueOf(m).Pointer()
		if n, ok := steps[at]; ok {
			return n
		}
		steps[at] = most
		next := []any{m["not"], m["if"], m["then"], m["else"]}
		for _, k := range []string{"allOf", "anyOf", "oneOf"} {
			l, _ := m[k].([]any)
			next = append(next, l...)
		}
		for _, k := range []string{"dependentSchemas", "dependencies"} {
			d, _ := m[k].(map[string]any)
			next = slices.AppendSeq(next, maps.Values(d))
		}
		for _, k := range []string{"$ref", "$dynamicRef"} {
			if ref, ok := m[k].(string); ok {
				next = append(next, meanings(ref)...)
			}
		}
		n := 1
		for _, v := range next {
			if n += count(v); n >= most {
				return most
			}
		}
		steps[at] = n
		return n
	}
	return slices.ContainsFunc(all, func(v any) bool { return count(v) == most })
}

// callPlugin calls a block's method in its plugin, for as long as it
// takes, as Rex does: until the plugin answers or ends, or the block closes.
func (s *Server) callPlugin(c *ctrl, b *block, method string, args json.RawMessage) (json.RawMessage, error) {
	unavailable := func(why string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if a := b.availability; a != nil {
			why = a.Message
		}
		return apiErr(CodeBlockUnavailable, "block %s is unavailable: %s", b.id, why)
	}
	s.mu.Lock()
	r, life := b.plug.run, b.plug.life
	s.mu.Unlock()
	if r == nil {
		return nil, unavailable("the block is closing")
	}
	out, err := r.proc.Request(life, &blockplugin.BlockCall{BlockID: b.id, Method: method, Args: args, Caller: callerOf(c)})
	var refused *blockplugin.Error
	switch {
	case err == nil:
		return out, nil
	case errors.As(err, &refused):
		return nil, pluginRefusal(refused, "")
	case life.Err() != nil:
		return nil, unavailable("the block is closing")
	}
	return nil, unavailable(pluginCrashed.Message)
}

// join makes a block live in a run; under the server's mu.
func (r *pluginRun) join(b *block) {
	if b.plug.run != nil || b.plug.closed {
		panic("rex: block " + b.id + " is closed or lives in a run already")
	}
	b.plug.run, b.plug.events, b.plug.action, b.plug.leaving = r, 0, 0, false
	b.plug.life, b.plug.unlive = context.WithCancel(b.plug.ctx)
	r.blocks[b.id] = b
	r.s.pluginBlocks[b.id] = b
}

// unjoin takes a block out of its run, if it is in one; under the server's
// mu.
func (b *block) unjoin() {
	if r := b.plug.run; r != nil {
		delete(r.blocks, b.id)
		delete(r.s.pluginBlocks, b.id)
		b.plug.run, b.plug.restoring = nil, false
		b.plug.unlive()
	}
}

// pluginAvailability says why a plugin's block can't take calls, nil once
// it can, telling its session when it is in one; under the server's mu.
func (s *Server) pluginAvailability(b *block, a *Availability) {
	if b.plug.settled != nil {
		close(b.plug.settled)
		b.plug.settled = nil
	}
	if a != nil && a.State == "starting" {
		b.plug.settled = make(chan struct{})
	}
	if b.tui != nil {
		b.tui.unavailable(a != nil)
	}
	if was := b.availability; was == a || was != nil && a != nil && *was == *a {
		return
	}
	if rs, err := s.rsession(b.plug.session); err == nil && rs.hasBlock(b.id) && s.blocks[b.id] == b {
		s.setAvailability(rs, b, a)
	} else {
		b.availability = a
	}
}

// endRun lets go of the blocks of a run that has ended, which can't take
// calls for a.
func (s *Server) endRun(r *pluginRun, a Availability) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range r.blocks {
		b.unjoin()
		if !s.quitting {
			s.pluginAvailability(b, &a)
		}
	}
	s.stillWaiting()
}

// stillWaiting tells the saved blocks that wait for their plugin who offers
// their creator now; under the server's mu.
func (s *Server) stillWaiting() {
	if s.quitting {
		return
	}
	offered := s.offered()
	for _, id := range slices.Clone(s.blockOrder) {
		if b := s.blocks[id]; b.plug != nil && b.plug.waiting {
			s.pluginAvailability(b, b.waitsFor(offered))
		}
	}
}

// pluginsWithBlocks are the names of the plugins whose blocks the server has.
func (s *Server) pluginsWithBlocks() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, b := range s.blocks {
		if b.plug != nil {
			out[b.plug.plugin] = true
		}
	}
	return out
}

// strand tells the blocks of a plugin that live in none of its runs why
// they can't take calls, those their plugin failed only when it is to try
// them again.
func (s *Server) strand(plugin string, a Availability, again bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quitting {
		return
	}
	for _, id := range slices.Clone(s.blockOrder) {
		if b := s.blocks[id]; b.plug != nil && b.plug.plugin == plugin && b.plug.run == nil && !b.plug.waiting && (again || !b.plug.blocked) {
			if was := b.availability; was != nil && was.Reason == pluginOff.Reason && a.Reason == pluginRestarting.Reason {
				continue // as in Rex, it is off until it is asked for
			}
			b.plug.blocked = false // to be tried again, whatever happens first
			s.pluginAvailability(b, &a)
		}
	}
}

// bringBack asks a run for the plugin's blocks that live in none, those
// its plugin failed only when again.
func (r *pluginRun) bringBack(again bool) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for _, id := range slices.Clone(r.s.blockOrder) {
		if b := r.s.blocks[id]; b.plug != nil && b.plug.plugin == r.name && b.plug.run == nil && !b.plug.closed && (again || !b.plug.blocked) {
			r.restore(b)
		}
	}
	r.s.stillWaiting()
}

// restore asks the plugin for a block it had; under the server's mu.
func (r *pluginRun) restore(b *block) {
	s, p := r.s, b.plug
	offered := s.offered()
	i := slices.IndexFunc(offered, func(c *blockCreator) bool { return c.name == b.creator.name && c.plugin == r.name })
	if i < 0 {
		p.blocked = false // it is another thing it lacks now
		if !p.waiting {
			s.pluginAvailability(b, &blockNotOffered)
		}
		return
	}
	a, cr := &blockComingBack, offered[i]
	if p.waiting {
		a = &blockRestoring
		b.offeredBy(cr)
	}
	p.waiting, p.blocked = false, false
	r.join(b)
	life := p.life
	p.restoring = true
	s.pluginAvailability(b, a)
	req := &blockplugin.BlockRestore{RequestHeader: blockplugin.RequestHeader{TimeoutMS: pluginBlockStart.Milliseconds()},
		SessionID: p.session, BlockID: b.id, Creator: cr.name, Flavor: shortFlavor(b.flavor), Options: p.options}
	go func() {
		err := func() error {
			dir, err := r.snapshotOf(b)
			if err != nil {
				return &blockplugin.Error{Message: err.Error()} // the plugin is not to start it empty
			}
			if dir != "" {
				defer os.RemoveAll(dir)
			}
			req.Dir = dir
			_, err = r.proc.Request(life, req)
			return err
		}()
		s.mu.Lock()
		defer s.mu.Unlock()
		if p.run != r {
			return // it closed or failed, or the run ended, meanwhile
		}
		var refused *blockplugin.Error
		switch {
		case err == nil:
			p.restoring = false
			if p.saveDue { // it asked meanwhile, or is about to be saved anyway
				time.AfterFunc(pluginSaveDelay, func() { b.save(context.Background(), pluginBlockSave, false) })
			}
			rs, err := s.rsession(p.session)
			p.focused = err == nil && rs.focused() == b.id
			r.tell(b, "session_attached", sessionAttached{p.session, b.id}) // also one whose close may be undone, as in Rex
			s.pluginAvailability(b, nil)
		case errors.As(err, &refused), errors.Is(err, context.DeadlineExceeded):
			slog.Warn("the plugin could not restore a block", "plugin", r.name, "block", b.id, "creator", cr.name, "error", pluginLine(err.Error()))
			a := &blockNotRestored
			if refused != nil && refused.Code == "not_restorable" {
				a = &blockIncompatible
			}
			b.unjoin()
			p.blocked = true
			s.pluginAvailability(b, a)
		} // or the plugin is gone, and its run's end says why
	}()
}

// closePlugin closes a plugin's block, once, and returns when the plugin
// has let go of it, or had its time. No lock is held.
func (b *block) closePlugin() {
	p, s := b.plug, b.plug.s
	s.mu.Lock()
	if p.closed {
		s.mu.Unlock()
		return
	}
	r, quitting := p.run, s.quitting
	p.closed = true
	b.unjoin()
	s.pluginAvailability(b, &pluginExited) // wakes the calls that wait for it
	s.mu.Unlock()
	b.finish()
	b.end()
	p.cancel()
	if b.tui != nil {
		b.tui.close()
	}
	if r != nil {
		r.proc.Request(context.Background(), &blockplugin.BlockClose{RequestHeader: blockplugin.RequestHeader{TimeoutMS: pluginBlockClose.Milliseconds()}, BlockID: b.id})
	}
	if !quitting {
		p.saving.Lock()
		defer p.saving.Unlock()
		if err := os.RemoveAll(s.snapshotDir(b.id)); err != nil {
			slog.Warn("could not remove the snapshot of a closed block", "block", b.id, "error", err)
		}
	}
}

// finish says that a block without a program is done, as an exit does.
func (b *block) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-b.done:
	default:
		close(b.done)
	}
}

// hear is what a plugin says of its blocks. It runs on the goroutine that
// reads the plugin, so it never waits for it.
func (r *pluginRun) hear(m blockplugin.Message) {
	switch m := m.(type) {
	case *blockplugin.BlockAction:
		r.act(m)
	case *blockplugin.BlockFault:
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		b := r.blocks[m.BlockID]
		if b == nil {
			return
		}
		slog.Warn("a block failed in its plugin", "plugin", r.name, "block", b.id, "creator", b.creator.name, "message", pluginLine(m.Message), "stack", pluginText(m.Stack))
		b.unjoin()
		b.plug.blocked = true
		r.s.pluginAvailability(b, &blockFailed)
	}
}

// act does what a plugin's block asks for, a block that is not the
// plugin's left alone.
func (r *pluginRun) act(m *blockplugin.BlockAction) {
	var do struct {
		Type    string `json:"type"`
		Payload struct {
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(m.Action, &do); err != nil {
		if r.odd++; r.odd <= maxOddActions {
			slog.Warn("skipping an action from the plugin that could not be decoded", "plugin", r.name, "block", m.BlockID)
		}
	}
	r.s.mu.Lock()
	b := r.blocks[m.BlockID]
	news := b == nil || m.Seq > b.plug.action
	if b != nil && news {
		b.plug.action = m.Seq
	}
	early := b != nil && r.s.blocks[b.id] != b
	r.s.mu.Unlock()
	if news {
		r.ack(m.BlockID, m.Seq)
	}
	if b == nil {
		return
	}
	switch do.Type {
	case "event":
		if b.tui != nil && uiReserves("event", do.Payload.Name) {
			return // the terminal's own say what happens on it, as in Rex
		}
		e := blockEvt{name: do.Payload.Name}
		if len(do.Payload.Payload) > 0 {
			e.payload = do.Payload.Payload
		}
		b.evMu.Lock()
		if early {
			b.plug.early += len(e.name) + len(do.Payload.Payload)
		}
		if !early || len(b.events) < maxEarlyEvents && b.plug.early <= maxPluginQueue {
			b.queue(e)
		}
		b.evMu.Unlock()
		if !early {
			r.s.sendEvents(b) // here, so that a plugin sends no faster than clients are told
		}
	case "checkpoint":
		r.saveSoon(b)
	case "close":
		b.finish() // the block's watch closes it
	}
}

// ack tells the plugin that a block's actions up to seq were read.
func (r *pluginRun) ack(block string, seq uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.behind {
		return
	}
	if _, waits := r.acks[block]; !waits {
		r.grew(len(block))
	}
	r.acks[block] = max(seq, r.acks[block])
	r.poke()
}

// grew counts n more bytes that wait for the plugin to read them, and kills
// it when they are too many; under mu.
func (r *pluginRun) grew(n int) {
	if r.size += n; r.size > maxPluginQueue {
		r.behind, r.queue = true, nil
		slog.Warn("the plugin does not read its blocks' events, so it is killed", "plugin", r.name)
		go r.proc.Kill()
	}
}

func (r *pluginRun) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

type sessionAttached struct {
	SessionID string `json:"session_id"`
	BlockID   string `json:"block_id"`
}

// tell queues an event for a block of the run; under the server's mu.
func (r *pluginRun) tell(b *block, typ string, payload any) {
	ev, err := json.Marshal(struct {
		Type    string `json:"type"`
		Payload any    `json:"payload"`
	}{typ, payload})
	if err != nil {
		panic(fmt.Sprintf("rex: event %s for a plugin: %v", typ, err))
	}
	b.plug.events++
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.behind {
		return
	}
	r.queue = append(r.queue, &blockplugin.BlockEvent{BlockID: b.id, Seq: b.plug.events, Event: ev})
	r.grew(len(ev))
	r.poke()
}

// leftBehind reports whether the plugin was killed for what it left unread.
func (r *pluginRun) leftBehind() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.behind
}

// send writes what the run has for the plugin until the plugin is gone.
func (r *pluginRun) send() {
	for {
		select {
		case <-r.wake:
		case <-r.proc.Done():
			return
		}
		r.mu.Lock()
		queue, acks := r.queue, r.acks
		r.queue, r.size, r.acks = nil, 0, map[string]uint64{}
		r.mu.Unlock()
		for id, seq := range acks {
			if r.proc.Send(&blockplugin.Ack{BlockID: id, Seq: seq}) != nil {
				return
			}
		}
		for _, e := range queue {
			if r.proc.Send(e) != nil {
				return
			}
		}
	}
}

// tellPlugins passes a session's event on to its plugins' blocks, in the
// words Rex has for them; under the server's mu.
func (s *Server) tellPlugins(rs *rsession, typ string, payload any) {
	if l, ok := payload.(blockLife); ok && typ == "block_created" {
		if b := s.blocks[l.BlockID]; b.plug != nil {
			b.plug.session = rs.model.ID
		}
	}
	if len(s.pluginBlocks) == 0 {
		return
	}
	type about struct {
		BlockID string `json:"block_id"`
	}
	for _, b := range s.pluginBlocks {
		p := b.plug
		if typ == "block_created" && payload.(blockLife).BlockID == b.id {
			p.focused = false
			if !p.restoring && !p.leaving { // one that comes back hears it once it is
				p.run.tell(b, "session_attached", sessionAttached{rs.model.ID, b.id})
			}
			continue
		}
		if p.restoring || p.leaving || p.session != rs.model.ID || s.blocks[b.id] != b {
			continue
		}
		if typ == "session_view_changed" && p.focused != (rs.focused() == b.id) {
			p.focused = !p.focused
			// One that leaves for another session hears that it lost the
			// focus, one a client may bring back does not; and a terminal's
			// focus is its viewers'.
			if (p.focused || !s.held(b)) && len(b.ui()) == 0 {
				p.run.tell(b, "focus", map[string]string{"action": map[bool]string{true: "in", false: "out"}[p.focused]})
			}
		}
		if ev, ok := payload.(ownerChanged); !rs.hasBlock(b.id) && !(ok && ev.BlockID == b.id) {
			continue
		}
		switch typ {
		case "block_created", "block_closed":
			if id := payload.(blockLife).BlockID; id != b.id {
				p.run.tell(b, typ, about{id})
			}
		case "block_owner_changed":
			p.run.tell(b, "owner_changed", payload)
		case "session_view_changed":
			p.run.tell(b, typ, struct{}{})
		case "block_event":
			p.run.tell(b, typ, payload)
		case "client_connected", "client_disconnected", "client_connection_changed":
			e := payload.(clientEvent)
			p.run.tell(b, typ, struct {
				ClientID ID     `json:"client_id"`
				State    string `json:"connection_state,omitempty"`
			}{ID(e.ClientID), e.ConnectionState})
		}
	}
}

// completeEvent puts in what a client's key, mouse, wheel or focus event left out,
// as Rex does before it passes one on. It reports false for one with a word
// nobody knows for its action, which goes nowhere.
func completeEvent(event any) bool {
	var action *string
	var known []string // the first is what none means
	switch e := event.(type) {
	case *keyEvent:
		if _, err := libghostty.ParseKey(string(e.Key)); err != nil {
			e.Key = "unidentified"
		}
		e.Mods, e.ConsumedMods = mods(e.Mods).String(), mods(e.ConsumedMods).String()
		action, known = (*string)(&e.Action), []string{"press", "release", "repeat"}
	case *mouseEvent:
		if _, err := libghostty.ParseMouseButton(e.Button); err != nil {
			e.Button = "unknown"
		}
		e.Mods = mods(e.Mods).String()
		action, known = &e.Action, []string{"press", "release", "motion"}
	case *wheelEvent:
		e.Mods = mods(e.Mods).String()
		action, known = &e.DeltaMode, []string{"pixel", "line", "page"}
	case *focusEvent:
		action, known = &e.Action, []string{"in", "out"}
	}
	if action != nil && *action == "" {
		*action = known[0]
	}
	return action == nil || slices.Contains(known, *action)
}

// typeToPlugin passes a client's key, mouse, wheel, paste or focus event
// to a plugin's block.
func (s *Server) typeToPlugin(b *block, typ string, event any) error {
	if !completeEvent(event) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := b.availability; a != nil {
		return apiErr(CodeBlockUnavailable, "block %s is unavailable: %s", b.id, a.Message)
	}
	if b.plug.run == nil { // the server stops
		return apiErr(CodeBlockUnavailable, "block %s is unavailable: %s", b.id, pluginExited.Message)
	}
	b.plug.run.tell(b, typ, event)
	return nil
}

// saveSoon has a block saved a moment later.
func (r *pluginRun) saveSoon(b *block) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if b.plug.saveDue {
		return
	}
	b.plug.saveDue = true
	time.AfterFunc(pluginSaveDelay, func() { b.save(context.Background(), pluginBlockSave, false) })
}

// save asks the plugin for a snapshot of a block, and keeps it in place of
// the one before. When it fails the one before stays. No lock is held. The
// last save of a run goes ahead of one that is due.
func (b *block) save(ctx context.Context, within time.Duration, last bool) error {
	s, p := b.plug.s, b.plug
	p.saving.Lock()
	defer p.saving.Unlock()
	s.mu.Lock()
	r := p.run
	if !last {
		p.saveDue = p.restoring // only now, so that no more than one waits for the save before
		if p.leaving || s.quitting {
			r = nil
		}
	}
	if p.restoring {
		r = nil
	}
	s.mu.Unlock()
	if r == nil {
		return nil // what there is of it was saved, or is about to be
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(p.ctx, stop)() // a close does not wait for it
	err := func() error {
		dir, err := os.MkdirTemp(r.scratch, "snapshot-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		if _, err := r.proc.Request(ctx, &blockplugin.BlockSnapshot{RequestHeader: blockplugin.RequestHeader{TimeoutMS: within.Milliseconds()}, BlockID: b.id, Dir: dir}); err != nil {
			return err
		}
		return keepSnapshot(dir, s.snapshotDir(b.id))
	}()
	if err != nil {
		slog.Warn("saving block state failed; keeping what was saved before", "plugin", r.name, "block", b.id, "error", pluginLine(err.Error()))
	}
	return err
}

// saveAll saves every block of a run that is about to end, unavailable for
// a from then on, unless the server stops. It reports whether all were saved.
func (r *pluginRun) saveAll(ctx context.Context, a *Availability, within time.Duration) bool {
	r.s.mu.Lock()
	var blocks []*block
	for _, b := range r.blocks {
		blocks = append(blocks, b)
		if a != nil && a.Reason == pluginRemoved.Reason && !b.plug.restoring {
			r.tell(b, "creator_changed", struct{}{})
		}
		b.plug.leaving = a != nil
	}
	if a != nil && !r.s.quitting {
		for _, b := range blocks {
			r.s.pluginAvailability(b, a)
		}
	}
	r.s.mu.Unlock()
	var wg sync.WaitGroup
	errs := make([]error, len(blocks))
	for i, b := range blocks {
		wg.Go(func() { errs[i] = b.save(ctx, within, true) })
	}
	wg.Wait()
	return errors.Join(errs...) == nil
}

// snapshotDir is where a block's snapshot is kept: beside the saved
// sessions, or for a server that saves none, for as long as it runs.
func (s *Server) snapshotDir(id string) string {
	name := strings.TrimPrefix(id, "block:")
	if s.opts.Restore {
		return filepath.Join(s.dir, "blocks", name)
	}
	return filepath.Join(s.supervisor.runDir(), "saved", name)
}

// snapshotOf is a copy, for the plugin, of the last snapshot of a block,
// empty when it has none.
func (r *pluginRun) snapshotOf(b *block) (string, error) {
	b.plug.saving.Lock()
	defer b.plug.saving.Unlock()
	last, _, err := lastSnapshot(r.s.snapshotDir(b.id))
	if last == "" || err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(r.scratch, "restore-")
	if err != nil {
		return "", err
	}
	if err := copySnapshot(last, dir); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// lastSnapshot is the latest of the numbered snapshots in a block's
// directory, empty when there is none.
func lastSnapshot(dir string) (path string, n int, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", 0, nil
	}
	for _, e := range entries {
		if i, err := strconv.Atoi(e.Name()); err == nil && i > n {
			path, n = filepath.Join(dir, e.Name()), i
		}
	}
	return path, n, err
}

// keepSnapshot copies what a plugin saved to a block's directory, under
// the next number, and only then lets go of the snapshots before.
func keepSnapshot(from, dir string) error {
	_, n, err := lastSnapshot(dir)
	if err != nil {
		return err
	}
	half := filepath.Join(dir, "copying")
	if err := os.RemoveAll(half); err != nil {
		return err
	}
	if err := errors.Join(os.MkdirAll(half, 0o700), copySnapshot(from, half)); err != nil {
		os.RemoveAll(half)
		return err
	}
	kept := strconv.Itoa(n + 1)
	if err := os.Rename(half, filepath.Join(dir, kept)); err != nil {
		return err
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != kept {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// copySnapshot copies a snapshot's files, which must be regular ones, as
// in Rex, and no more than the server keeps for a block.
func copySnapshot(from, to string) error {
	if info, err := os.Lstat(from); err != nil {
		return err
	} else if !info.IsDir() { // nor a link to one, as in Rex
		return errors.New("the snapshot is no longer a directory")
	}
	root, err := os.OpenRoot(from + "/.") // which fails for a pipe, where from alone would wait for a writer
	if err != nil {
		return err
	}
	defer root.Close()
	files, left := 0, int64(maxSnapshotBytes)
	return fs.WalkDir(snapshotFiles{root}, ".", func(name string, d fs.DirEntry, err error) error {
		dest := filepath.Join(to, filepath.FromSlash(name))
		if files++; files > maxSnapshotFiles && err == nil {
			err = fmt.Errorf("the snapshot has more than %d files", maxSnapshotFiles)
		}
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return os.MkdirAll(dest, 0o700)
		case !d.Type().IsRegular():
			return fmt.Errorf("copy %s: not a regular file", name)
		}
		in, err := snapshotFiles{root}.Open(name)
		if err != nil {
			return err
		}
		defer in.Close()
		if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() { // it may have changed since
			return errors.Join(err, fmt.Errorf("copy %s: not a regular file", name))
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(in, left+1))
		if left -= n; left < 0 && err == nil {
			err = fmt.Errorf("the snapshot is larger than %d MiB", maxSnapshotBytes>>20)
		}
		return errors.Join(err, out.Close())
	})
}

// snapshotFiles opens the files of a snapshot without waiting, as a pipe
// put in the place of one would have it do.
type snapshotFiles struct{ *os.Root }

func (r snapshotFiles) Open(name string) (fs.File, error) {
	return r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// sweepSnapshots removes the snapshots of blocks no saved session has, as
// a server that was killed while one closed may leave; s.mu is held.
func (s *Server) sweepSnapshots() {
	entries, _ := os.ReadDir(filepath.Join(s.dir, "blocks"))
	for _, e := range entries {
		if s.blocks["block:"+e.Name()] == nil {
			os.RemoveAll(filepath.Join(s.dir, "blocks", e.Name()))
		}
	}
}
