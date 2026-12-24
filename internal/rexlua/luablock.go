package rexlua

import (
	"bufio"
	"bytes"
	gocontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"

	"gorex/internal/blockplugin"
	"gorex/internal/tui"
)

const (
	// stateFile holds a block's state in its snapshot.
	stateFile = "state.json"
	// drawEvery is the least time between two draws.
	drawEvery = time.Second / 120
	// escapeWait is how long an escape waits for the rest of a sequence.
	escapeWait = 50 * time.Millisecond
	// maxInputs is how many keys and the like may wait for a block that is
	// busy; more are dropped.
	maxInputs = 4096
	// maxCopies is how many copies wait for a screen.
	maxCopies = 8
)

// luaBlock is a block of a type the module declares.
type luaBlock struct {
	*worker
	p           *luaPlugin
	id, session string
	typ         *blockType
	// self is what the callbacks are given.
	self *lua.LTable
	// timeouts are how often each callback in a row ran out of time.
	timeouts map[string]int
	// saved is the state the server was last asked to save, or has, and
	// saving whether a look at it is due.
	saved []byte
	// drawFailed is how the last draw failed, "" when it did not.
	drawFailed string
	saving     bool

	ui struct {
		sync.Mutex
		*blockUI
		seq uint64
		// inputs are the keys and the like that wait.
		inputs int
		// failed is the last failure, to show on the last row, or above
		// draw's.
		failed *failure
		title  *string // as last set, nil until then
		copies []string
		prompt *blockPrompt
		// closing is whether self:close was called with a UI open, and
		// drawAsked whether draw did, whose frame is still to be shown;
		// ended is whether the block's last callback has begun, after which
		// it is not drawn, and over whether that has ended, after which it
		// does nothing.
		closing, drawAsked, ended, over bool
	}
	redraw chan struct{}
}

// blockPrompt is a question self:input asks.
type blockPrompt struct {
	tui.Prompt
	done chan struct{}
	ok   bool
}

// blockUI is a block's terminal UI on a connection.
type blockUI struct {
	conn   net.Conn
	stream uint64
	over   chan struct{}
	once   sync.Once
	// size and light are what the terminal last said, and again whether it
	// gave the size it had, as a terminal that was started anew does; the
	// block's lock guards them, and paint takes them.
	size         blockplugin.TerminalSize
	light, again bool
	// resized is whether the size is another than the last draw's.
	resized bool

	// painting is held by a draw, and guards the rest.
	painting sync.Mutex
	screen   *tui.Screen
	count    uint64
}

// makeSelf makes self: its id, options, state and cache are its own, and
// anything else is the prototype's, or a function every block has.
func (b *luaBlock) makeSelf(options, state json.RawMessage) {
	L := b.p.L
	b.self = L.NewTable()
	b.self.RawSetString("id", lua.LString(b.id))
	b.self.RawSetString("options", tableOr(L, options))
	b.self.RawSetString("state", tableOr(L, state))
	b.self.RawSetString("cache", L.NewTable())
	meta := L.NewTable()
	meta.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		v := L.GetTable(b.typ.proto, L.Get(2))
		if name, ok := L.Get(2).(lua.LString); ok && v == lua.LNil {
			if fn := b.p.members[string(name)]; fn != nil {
				v = fn
			}
		}
		L.Push(v)
		return 1
	}))
	L.SetMetatable(b.self, meta)
	b.p.r.selves[b.self] = b
}

// tableOr is raw, a JSON object or list, as a table, empty for none.
func tableOr(L *lua.LState, raw json.RawMessage) *lua.LTable {
	if t, ok := fromJSON(L, raw).(*lua.LTable); ok {
		return t
	}
	return L.NewTable()
}

// selfMembers are the functions every block has.
func selfMembers(L *lua.LState, p *luaPlugin) map[string]*lua.LFunction {
	p.r.selves = map[*lua.LTable]*luaBlock{}
	out := map[string]*lua.LFunction{}
	for name, body := range map[string]func(b *luaBlock, L *lua.LState) int{
		"after": func(b *luaBlock, L *lua.LState) int { return b.startTimer(L, "self:after", 2, false) },
		"every": func(b *luaBlock, L *lua.LState) int { return b.startTimer(L, "self:every", 2, true) },
		"emit":  (*luaBlock).emit,
		"input": (*luaBlock).input,
		"close": func(b *luaBlock, _ *lua.LState) int { b.closeSelf(); return 0 },
		"redraw": func(b *luaBlock, _ *lua.LState) int {
			b.changed()
			return 0
		},
		"set_title": func(b *luaBlock, L *lua.LState) int {
			title := L.CheckString(2)
			b.ui.Lock()
			b.ui.title = &title
			b.ui.Unlock()
			b.changed()
			return 0
		},
		"copy": func(b *luaBlock, L *lua.LState) int {
			text := L.CheckString(2)
			b.ui.Lock()
			if len(b.ui.copies) == maxCopies {
				b.ui.copies = b.ui.copies[1:]
			}
			b.ui.copies = append(b.ui.copies, text)
			b.ui.Unlock()
			b.changed()
			return 0
		},
	} {
		out[name] = L.NewFunction(func(L *lua.LState) int {
			self, _ := L.Get(1).(*lua.LTable)
			b := p.r.selves[self]
			if b == nil {
				L.RaiseError("%s must be called on a block, as self:%s()", name, name)
			}
			return body(b, L)
		})
	}
	return out
}

// act does something through the server.
func (b *luaBlock) act(typ string, payload any) {
	raw, err := json.Marshal(struct {
		Type    string `json:"type"`
		Payload any    `json:"payload"`
	}{typ, payload})
	if err != nil {
		panic(fmt.Sprintf("rexlua: a block's %s does not encode: %v", typ, err))
	}
	b.ui.Lock()
	defer b.ui.Unlock()
	if b.ui.over {
		return
	}
	b.ui.seq++
	b.p.send(blockplugin.BlockAction{BlockID: b.id, Seq: b.ui.seq, Action: raw})
}

// emit is self:emit(name, fields).
func (b *luaBlock) emit(L *lua.LState) int {
	if b.p.r.thread == nil {
		L.RaiseError("self:emit: draw cannot send an event, because Rex calls draw whenever it needs a frame. Send it from the callback that made the change")
	}
	name := L.CheckString(2)
	var fields *schema
	known := false
	for _, t := range b.p.r.types { // the types of a creator share its events
		if s, ok := t.events[name]; ok && t.creator == b.typ.creator {
			fields, known = s, true
		}
	}
	if !known {
		L.RaiseError("self:emit: block type %q declares no event %q", b.typ.name, name)
	}
	v := L.Get(3)
	if v != lua.LNil && v.Type() != lua.LTTable {
		L.RaiseError("self:emit: the fields of %q must be a table, got %s", name, v.Type())
	}
	payload := map[string]any{"name": name}
	mismatch := func(why any) { L.RaiseError("self:emit: the fields of %q do not match: %v", name, why) }
	raw := json.RawMessage("{}")
	if v != lua.LNil {
		var err error
		if raw, err = encodeObject(v); err != nil {
			mismatch(notJSON("fields", v))
		}
	}
	if fields == nil {
		if string(raw) != "{}" {
			mismatch("the event is declared with no fields")
		}
	} else {
		if err := fields.check(raw); err != nil {
			mismatch(err)
		}
		payload["payload"] = raw
	}
	if len(raw) > blockplugin.MaxLine/2 {
		L.RaiseError("self:emit: the fields of %q are larger than one message can carry", name)
	}
	b.act("event", payload)
	return 0
}

// notJSON is why v has no JSON form, with where it is in what is named
// name.
func notJSON(name string, v lua.LValue) error {
	path, err := badPath(name, v, nil)
	if path == name && name != "self.state" {
		return err
	}
	return fmt.Errorf("%s: %w", path, err)
}

func badPath(path string, v lua.LValue, seen []*lua.LTable) (string, error) {
	t, ok := v.(*lua.LTable)
	if ok && slices.Contains(seen, t) {
		return path, errors.New("cannot encode a table that contains itself")
	}
	// Only what fails is looked into: a table that is in many places would
	// take for ever.
	e := getEncoder()
	defer putEncoder(e)
	e.values = 0
	err := e.check(v)
	if err == nil || !ok || len(seen) >= jsonDepth {
		return path, err
	}
	seen = append(seen, t)
	for k, x := t.Next(lua.LNil); k != lua.LNil; k, x = t.Next(k) {
		at, bad := path, error(nil)
		switch k := k.(type) {
		case lua.LString:
			if memberName.MatchString(string(k)) {
				at, bad = badPath(path+"."+string(k), x, seen)
			} else {
				at, bad = badPath(fmt.Sprintf("%s[%q]", path, string(k)), x, seen)
			}
		case lua.LNumber:
			at, bad = badPath(fmt.Sprintf("%s[%v]", path, k), x, seen)
		default:
			bad = fmt.Errorf("cannot encode Lua table key %s as JSON object key", k.Type())
		}
		if bad != nil {
			return at, bad
		}
	}
	return path, err
}

// input is self:input{ title = "Filter" }: the text a person types on the
// block's last row, or nil when they leave it.
func (b *luaBlock) input(L *lua.LState) int {
	r := b.p.r
	if r.thread == nil {
		L.RaiseError("self:input: draw cannot wait. Call it from another callback, such as one in keys")
	}
	opts, ok := L.Get(2).(*lua.LTable)
	if !ok {
		L.RaiseError(`self:input: takes a table, as self:input{ title = "Filter" }, got %s`, L.Get(2).Type())
	}
	if why := r.whyNoPause(L); why != "" {
		L.RaiseError("self:input: cannot wait here: %s", why)
	}
	title, err := field(opts, "title", lua.LTString)
	if err != nil {
		L.RaiseError("self:input: %v", err)
	}
	if b.typ.draw == nil {
		L.RaiseError("self:input: block type %q has no draw, so it has no screen to ask on", b.typ.name)
	}
	r.unknownFields(L, "self:input", opts, "title")
	q := &blockPrompt{Prompt: tui.Prompt{Title: lua.LVAsString(title)}, done: make(chan struct{})}
	b.ui.Lock()
	ended, busy := b.ui.ended, b.ui.prompt != nil
	if !ended && !busy {
		b.ui.prompt = q
	}
	b.ui.Unlock()
	switch {
	case ended:
		L.RaiseError("self:input: the block is closing, so nobody can answer")
	case busy:
		L.RaiseError("self:input: the block already shows a prompt")
	}
	b.changed() // another block's callback may have asked
	r.paused = &pause{done: q.done, values: func(*lua.LState) []lua.LValue {
		b.ui.Lock()
		defer b.ui.Unlock()
		if !q.ok {
			return []lua.LValue{lua.LNil}
		}
		return []lua.LValue{lua.LString(q.Text())}
	}}
	return L.Yield()
}

// unknownFields warns of the fields of a table fn is given that it does not
// know.
func (r *run) unknownFields(L *lua.LState, fn string, t *lua.LTable, known ...string) {
	where := r.where(L)
	if r.plugin.warned[where] {
		return // told of already: draw may run a place often
	}
	var unknown []string
	eachNamed(t, func(name string, _ lua.LValue, wrong lua.LValueType) {
		if wrong == lua.LTNil && !slices.Contains(known, name) {
			unknown = append(unknown, strconv.Quote(name))
		}
	})
	if len(unknown) > 0 {
		r.plugin.warned[where] = true
		r.warn(where, fn+": ignored unknown fields: "+strings.Join(unknown, ", "))
	}
}

// closeSelf is self:close(): the UI ends well, which closes the block, or
// without one the server is asked to close it.
func (b *luaBlock) closeSelf() {
	own := b.p.r.scope.BlockID == b.id
	b.ui.Lock()
	open := b.ui.blockUI != nil
	if own && b.p.r.thread == nil {
		b.ui.drawAsked = open
	} else {
		b.ui.closing = open
	}
	b.ui.Unlock()
	switch {
	case !open:
		b.act("close", struct{}{})
	case !own:
		// The file's callback, or another block's, which none of this one
		// follows.
		go b.closeAsked()
	}
}

// closeAsked ends the UI if self:close asked for it.
func (b *luaBlock) closeAsked() {
	b.ui.Lock()
	closing, ui := b.ui.closing, b.ui.blockUI
	b.ui.Unlock()
	if closing && ui != nil {
		b.closeUI(ui, "")
	}
}

// call queues a method call.
func (b *luaBlock) call(m *blockplugin.BlockCall) {
	p := b.p
	method := b.typ.methods[m.Method]
	if method == nil {
		p.refuse(m.ID, "not_found", "not found: the block has no method %q", m.Method)
		return
	}
	args := m.Args
	if len(args) == 0 || string(args) == "null" || method.input == nil {
		args = json.RawMessage("{}")
	}
	if method.input != nil {
		if err := method.input.check(args); err != nil {
			p.refuse(m.ID, "invalid_input", "validating input: %v", err)
			return
		}
	}
	ctx, cancel := gocontext.WithCancel(gocontext.Background())
	if m.TimeoutMS > 0 {
		ctx, cancel = gocontext.WithTimeout(ctx, time.Duration(m.TimeoutMS)*time.Millisecond)
	}
	p.mu.Lock()
	p.calls[m.ID] = cancel
	p.mu.Unlock()
	what := "methods." + m.Method
	j := &job{what: what, fn: method.run, ctx: ctx}
	j.args = func(L *lua.LState) []lua.LValue { return []lua.LValue{tableOr(L, args), tableOr(L, m.Caller)} }
	j.done = func(out []lua.LValue, f *failure) {
		p.mu.Lock()
		delete(p.calls, m.ID)
		p.mu.Unlock()
		cancel()
		switch {
		case f == nil:
			b.answer(m.ID, out)
		case f.timeout:
			p.refuse(m.ID, "internal", "%s: %s ran for longer than %v", b.typ.name, what, callbackLimit)
		case f.canceled:
			p.refuse(m.ID, "canceled", "Rex canceled the request (abandoned)")
		default:
			p.refuse(m.ID, "internal", "%s", f.msg)
		}
	}
	if !b.push(j) {
		j.done(nil, &failure{canceled: true})
	}
}

// answer replies to a call with what its method returned: a value, or nil
// and why there is none.
func (b *luaBlock) answer(id uint64, out []lua.LValue) {
	p := b.p
	if out[0] == lua.LNil {
		if len(out) > 1 && out[1] != lua.LNil {
			p.refuse(id, "internal", "%s", out[1].String())
			return
		}
		p.reply(id, nil)
		return
	}
	raw, err := encodeJSON(out[0], false)
	switch {
	case err != nil:
		msg := fmt.Sprintf("the method's result cannot be sent: %v", notJSON("result", out[0]))
		p.log.Warn("luablock: callback failed", "block_type", b.typ.name, "block", b.id, "error", msg, "traceback", "")
		p.refuse(id, "internal", "%s", msg)
	case string(raw) == "null":
		p.reply(id, nil)
	default:
		p.reply(id, raw)
	}
}

// event queues what a block hears of its session.
func (b *luaBlock) event(raw json.RawMessage) {
	var e struct {
		Type    string         `json:"type"`
		Payload map[string]any `json:"payload"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&e); err != nil {
		b.p.log.Warn("skipping an event from Rex that could not be read", "error", err)
		return
	}
	table := map[string]any{"type": e.Type, "source": "session", "session_id": b.session}
	names := []string{e.Type}
	if e.Type == "block_event" {
		if e.Payload["block_id"] == b.id {
			return
		}
		for _, k := range []string{"block_id", "creator_name", "name", "payload"} {
			if v := e.Payload[k]; v != nil {
				table[k] = v
			}
		}
		names = []string{fmt.Sprintf("%v.%v", e.Payload["creator_name"], e.Payload["name"]), e.Type}
	} else {
		for _, k := range []string{"block_id", "client_id"} {
			if v := e.Payload[k]; v != nil {
				table[k] = v
			}
		}
		table["payload"] = e.Payload
	}
	for i, name := range names {
		if slices.Contains([]string{"paste", "mouse", "focus", "resize"}, name) {
			continue // a screen's own
		}
		if fn := b.typ.on[name]; fn != nil {
			b.push(&job{what: fmt.Sprintf("on[%q]", names[i]), fn: fn, event: true, args: func(L *lua.LState) []lua.LValue {
				return []lua.LValue{luaValue(L, table, nil)}
			}})
		}
	}
}

// ran follows each callback: the block is drawn, ends if it asked to, and
// is looked at for a change of its state.
func (b *luaBlock) ran() {
	b.changed()
	b.closeAsked()
	b.saveSoon()
}

// saveSoon has save look at the state in a while.
func (b *luaBlock) saveSoon() {
	b.ui.Lock()
	saving := b.saving
	b.saving = true
	b.ui.Unlock()
	if !saving {
		time.AfterFunc(saveDelay, b.save)
	}
}

// save asks the server to save the block if its state is not what it was.
func (b *luaBlock) save() {
	b.ui.Lock()
	b.saving = false
	b.ui.Unlock()
	if b.p.block(0, b.id) != b {
		return
	}
	b.p.vm.Lock()
	now, err := b.state()
	if err != nil {
		now = []byte(err.Error()) // which the snapshot then fails with
	}
	changed := !bytes.Equal(now, b.saved)
	b.saved = now
	b.p.vm.Unlock()
	if changed {
		b.act("checkpoint", struct{}{})
	}
}

// state is self.state as its file has it, nil for none. The Lua state is
// held.
func (b *luaBlock) state() ([]byte, error) {
	v := b.self.RawGetString("state")
	switch v.Type() {
	case lua.LTNil:
		return nil, nil
	case lua.LTTable:
	default:
		return nil, fmt.Errorf("self.state must be a table, got %s", v.Type())
	}
	raw, err := encodeJSON(v, false)
	if err != nil {
		return nil, notJSON("self.state", v)
	}
	return raw, nil
}

// snapshot writes the block's state for the server to keep.
func (b *luaBlock) snapshot(m *blockplugin.BlockSnapshot) {
	b.p.vm.Lock()
	raw, err := b.state()
	b.p.vm.Unlock()
	if err == nil && raw != nil {
		err = os.WriteFile(filepath.Join(m.Dir, stateFile), raw, 0o600)
	}
	if err != nil {
		raw = []byte(err.Error()) // so that the next look asks again, once it can be written
	}
	b.p.vm.Lock()
	b.saved = raw
	b.p.vm.Unlock()
	if err != nil {
		b.p.refuse(m.ID, "internal", "%v", err)
		return
	}
	b.p.reply(m.ID, nil)
}

// finish runs the block's last callback, close, once a running method has
// ended, and ends its UI. What else waited is dropped.
func (b *luaBlock) finish() {
	b.ending()
	for _, j := range b.finishWith(&job{what: "close", fn: b.typ.close, ctx: gocontext.Background(), after: b.gone}) {
		if j.done != nil {
			j.done(nil, &failure{canceled: true})
		}
	}
}

// ending is as the block ends: the running callback is stopped, but a
// method's, its UI ends, and nobody can answer what self:input asked, perhaps
// in a method or in another block's callback.
func (b *luaBlock) ending() {
	b.stop()
	b.ui.Lock()
	b.ui.ended = true
	if q := b.ui.prompt; q != nil {
		b.ui.prompt = nil
		close(q.done)
	}
	ui := b.ui.blockUI
	b.ui.closing, b.ui.drawAsked = false, false
	b.ui.Unlock()
	if ui != nil {
		b.closeUI(ui, "context canceled")
	}
}

// gone is after the last callback.
func (b *luaBlock) gone() {
	b.p.vm.Lock()
	delete(b.p.r.selves, b.self)
	b.p.vm.Unlock()
	b.ui.Lock()
	ui := b.ui.blockUI
	b.ui.over = true
	b.ui.Unlock()
	if ui != nil { // it opened meanwhile
		b.closeUI(ui, "context canceled")
	}
}

// drop ends the block without its close callback, as it failed.
func (b *luaBlock) drop() {
	b.p.mu.Lock()
	if b.p.blocks[b.id] == b {
		delete(b.p.blocks, b.id)
	}
	b.p.mu.Unlock()
	b.ending()
	for _, j := range b.finishWith(&job{after: b.gone}) {
		if j.done != nil {
			j.done(nil, &failure{canceled: true})
		}
	}
}

func (b *luaBlock) close(m *blockplugin.BlockClose) {
	b.p.mu.Lock()
	delete(b.p.blocks, b.id)
	b.p.mu.Unlock()
	b.finish()
	var late <-chan time.Time
	if m.TimeoutMS > 0 {
		late = time.After(time.Duration(m.TimeoutMS) * time.Millisecond)
	}
	select {
	case <-b.closed:
		b.p.reply(m.ID, nil)
	case <-late:
		b.p.refuse(m.ID, "deadline_exceeded", "%v", gocontext.DeadlineExceeded)
	}
}

// setFailed shows a failure on the block's last row, nil for none.
func (b *luaBlock) setFailed(f *failure) {
	b.ui.Lock()
	b.ui.failed = f
	b.ui.Unlock()
}

// changed asks for a draw.
func (b *luaBlock) changed() {
	select {
	case b.redraw <- struct{}{}:
	default:
	}
}

// openUI starts the block's terminal UI.
func (b *luaBlock) openUI(m *blockplugin.TerminalOpen) {
	p := b.p
	if b.typ.draw == nil {
		p.refuse(m.ID, "invalid_input", "block type %q has no draw, so it has no terminal UI", b.typ.name)
		return
	}
	if m.Size.Columns <= 0 {
		m.Size.Columns = 80
	}
	if m.Size.Rows <= 0 {
		m.Size.Rows = 24
	}
	on := func(name string) bool { return b.typ.on[name] != nil }
	ui := &blockUI{stream: m.StreamID, size: m.Size, over: make(chan struct{}), screen: tui.NewScreen(m.Size.Columns, m.Size.Rows, on("mouse"), on("focus"))}
	conn, err := blockplugin.DialData(p.data, m.Token)
	if err != nil {
		p.refuse(m.ID, "internal", "%v", err)
		return
	}
	ui.conn = conn
	b.ui.Lock()
	busy := b.ui.blockUI != nil
	if !busy {
		b.ui.blockUI = ui
	}
	b.ui.Unlock()
	if busy {
		conn.Close()
		p.refuse(m.ID, "conflict", "conflict: the block has a terminal UI already")
		return
	}
	p.reply(m.ID, nil)
	ui.painting.Lock()
	ui.write(ui.screen.Modes())
	ui.painting.Unlock()
	b.changed()
	go b.drawUI(ui)
	b.readUI(ui)
}

func (ui *blockUI) write(s string) {
	n, _ := ui.conn.Write([]byte(s)) // the reading side finds an error
	ui.count += uint64(n)
}

// cancelUI ends the UI on a stream, as the server asks.
func (b *luaBlock) cancelUI(stream uint64) {
	b.ui.Lock()
	ui := b.ui.blockUI
	b.ui.Unlock()
	if ui != nil && ui.stream == stream {
		b.closeUI(ui, "context canceled")
	}
}

// closeUI ends a UI, well when why is empty.
func (b *luaBlock) closeUI(ui *blockUI, why string) {
	ui.once.Do(func() {
		end := blockplugin.DataClosed{BlockID: b.id, StreamID: ui.stream, TerminalResult: "done"}
		if why != "" {
			end.Code, end.Message, end.TerminalResult = 1, why, "failed"
		}
		close(ui.over)
		ui.conn.Close() // which a draw that cannot go out waits for
		b.ui.Lock()
		asked := b.ui.closing || b.ui.drawAsked
		b.ui.blockUI, b.ui.closing, b.ui.drawAsked = nil, false, false
		b.ui.Unlock()
		ui.painting.Lock()
		end.Count = ui.count
		ui.painting.Unlock()
		b.p.send(end)
		if asked && why != "" { // which does not close the block
			b.act("close", struct{}{})
		}
	})
}

// readUI reads what the person does until the connection ends.
func (b *luaBlock) readUI(ui *blockUI) {
	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		in := bufio.NewReader(ui.conn)
		for {
			kind, payload, err := blockplugin.ReadFrame(in)
			if err != nil {
				return
			}
			if kind == blockplugin.FrameResize {
				if size, ok := blockplugin.ParseSize(payload); ok {
					b.resized(ui, size)
				}
				continue
			}
			if kind == blockplugin.FrameInput {
				chunks <- payload
			}
		}
	}()
	var d tui.Decoder
	for {
		var wait <-chan time.Time
		if d.Pending() {
			wait = time.After(escapeWait)
		}
		var events []tui.Event
		select {
		case p, ok := <-chunks:
			if !ok {
				b.closeUI(ui, "context canceled")
				return
			}
			events = d.Feed(p)
		case <-wait:
			events = d.Flush()
		}
		for _, e := range events {
			b.did(ui, e)
		}
	}
}

func (b *luaBlock) resized(ui *blockUI, size blockplugin.TerminalSize) {
	size.Columns, size.Rows = max(size.Columns, 1), max(size.Rows, 1)
	b.ui.Lock()
	same := ui.size.Columns == size.Columns && ui.size.Rows == size.Rows
	ui.size, ui.again, ui.resized = size, ui.again || same, true
	b.ui.Unlock()
	b.changed()
	if fn := b.typ.on["resize"]; fn != nil && !same {
		b.hears("resize", fn, map[string]any{"width": size.Columns, "height": size.Rows})
	}
}

// hears queues a callback of something the person did, with a table.
func (b *luaBlock) hears(name string, fn *lua.LFunction, table map[string]any) {
	b.queueInput(&job{what: "on." + name, fn: fn, args: func(L *lua.LState) []lua.LValue { return []lua.LValue{goTable(L, table)} }})
}

// queueInput queues a job of something the person did, unless too many wait.
func (b *luaBlock) queueInput(j *job) {
	b.ui.Lock()
	full := b.ui.inputs >= maxInputs
	if !full {
		b.ui.inputs++
	}
	b.ui.Unlock()
	if full {
		return
	}
	j.before = func() bool {
		b.ui.Lock()
		defer b.ui.Unlock()
		b.ui.inputs--
		return true
	}
	b.push(j)
}

// goTable is a table of strings, whole numbers and booleans.
func goTable(L *lua.LState, m map[string]any) *lua.LTable {
	t := L.NewTable()
	for k, v := range m {
		switch v := v.(type) {
		case string:
			t.RawSetString(k, lua.LString(v))
		case int:
			t.RawSetString(k, lua.LNumber(v))
		case bool:
			t.RawSetString(k, lua.LBool(v))
		}
	}
	return t
}

// did deals with one thing the person did.
func (b *luaBlock) did(ui *blockUI, e tui.Event) {
	t := b.typ
	switch e.Kind {
	case tui.Scheme:
		b.ui.Lock()
		changed := ui.light != e.On
		ui.light = e.On
		b.ui.Unlock()
		if changed {
			b.changed()
		}
	case tui.Focus:
		if fn := t.on["focus"]; fn != nil {
			b.hears("focus", fn, map[string]any{"focused": e.On})
		}
	case tui.Mouse:
		fn := t.on["mouse"]
		if fn == nil {
			return
		}
		m := map[string]any{"mods": e.Mods, "x": e.X, "y": e.Y}
		if e.Wheel != 0 {
			m["kind"], m["dy"] = "wheel", e.Wheel
		} else {
			m["kind"], m["button"] = e.Action, e.Button
		}
		b.hears("mouse", fn, m)
	case tui.Key, tui.Paste:
		b.ui.Lock()
		if q := b.ui.prompt; q != nil {
			done, ok := q.Handle(e)
			if done {
				q.ok, b.ui.prompt = ok, nil
				close(q.done)
			}
			b.ui.Unlock()
			b.changed()
			return
		}
		b.ui.Unlock()
		if e.Kind == tui.Paste {
			if fn := t.on["paste"]; fn != nil {
				b.hears("paste", fn, map[string]any{"text": e.Text})
			}
			return
		}
		if key, ok := t.keys[e.Key()]; ok {
			b.queueInput(&job{what: fmt.Sprintf("keys[%q]", key.name), fn: key.fn, key: true})
			return
		}
		if fn := t.key; fn != nil {
			table := map[string]any{"key": e.Key()}
			if e.Text != "" {
				table["text"] = e.Text
			}
			b.queueInput(&job{what: "key", fn: fn, key: true, args: func(L *lua.LState) []lua.LValue { return []lua.LValue{goTable(L, table)} }})
		}
	}
}

// drawUI draws the block when it asks for it, until the UI ends.
func (b *luaBlock) drawUI(ui *blockUI) {
	for {
		select {
		case <-ui.over:
			return
		case <-b.redraw:
		}
		began := time.Now()
		if b.paint(ui) {
			b.closeUI(ui, "")
			return
		}
		select {
		case <-ui.over:
			return
		case <-time.After(drawEvery - time.Since(began)):
		}
	}
}

// paint draws the block and sends what changed. It reports whether draw
// called self:close.
func (b *luaBlock) paint(ui *blockUI) (closing bool) {
	ui.painting.Lock()
	defer ui.painting.Unlock()
	scr := ui.screen
	b.p.vm.Lock()
	b.ui.Lock()
	if b.ui.ended || b.ui.closing { // the latter ends as the callback that said so does
		b.ui.Unlock()
		b.p.vm.Unlock()
		return false
	}
	modes := "" // written once no lock but painting is held, as it may wait
	if ui.again {
		modes = scr.Modes()
	}
	if ui.resized || ui.light != scr.Light {
		scr.Resize(ui.size.Columns, ui.size.Rows)
		scr.Light, ui.again, ui.resized = ui.light, false, false
	}
	if b.ui.title != nil {
		scr.SetTitle(*b.ui.title)
	}
	for _, text := range b.ui.copies {
		scr.Copy(text)
	}
	b.ui.copies = nil
	b.ui.Unlock()
	f := b.draw(scr.Clear())
	b.p.vm.Unlock()

	b.ui.Lock()
	closing = b.ui.closing || b.ui.drawAsked
	if f != nil {
		all, y := scr.Clear(), 0
		if b.ui.failed != nil {
			y = b.ui.failed.show(all, y) + 1
		}
		f.show(all, y)
	}
	last := scr.All()
	last = last.Cut(0, last.Height-1, last.Width, 1)
	switch {
	case b.ui.prompt != nil:
		b.ui.prompt.Draw(last)
	case b.ui.failed != nil && f == nil:
		last.Fill(tui.Style{})
		last.Print(1, 1, tui.Span{Text: b.ui.failed.title() + b.ui.failed.msg, Style: alarm})
	}
	b.ui.Unlock()
	ui.write(modes + scr.Flush())
	return closing
}

var (
	red   = tui.Shade{Light: tui.Indexed(1), Dark: tui.Indexed(1)}
	alarm = tui.Style{Bold: true, Reverse: true, FG: red}
)

// title is what failed, as the block's screen has it.
func (f *failure) title() string {
	if f.timeout {
		return " " + f.what + " was stopped "
	}
	return " " + f.what + " failed "
}

// show draws a failure below row y: a title, the error over as many rows as
// it takes, and where it happened, a place to a row. It returns its last row.
func (f *failure) show(on tui.Frame, y int) int {
	y++
	on.Print(1, y, tui.Span{Text: f.title(), Style: alarm})
	for _, text := range strings.Split(f.msg, "\n") {
		for _, line := range tui.Wrap(text, on.Width, on.Height-y) {
			y++
			on.Print(1, y, tui.Span{Text: line, Style: tui.Style{FG: red}})
		}
	}
	for _, line := range strings.Split(f.trace, "\n") {
		y++
		on.Print(1, y, tui.Span{Text: "  " + line, Style: tui.Style{Dim: true}})
	}
	return y
}

// draw runs the type's draw on a frame. The Lua state is held.
func (b *luaBlock) draw(frame tui.Frame) *failure {
	r, L := b.p.r, b.p.L
	b.p.runs(b, "draw")
	work{host: r.host, scope: Scope{SessionID: b.session, BlockID: b.id}}.restore(r)
	defer work{host: r.host}.restore(r)
	defer r.endWork(0)
	ctx, cancel := gocontext.WithTimeout(gocontext.Background(), drawLimit)
	defer cancel()
	L.SetContext(ctx)
	defer L.RemoveContext()
	pass := new(drawing)
	defer func() { pass.over = true }()
	err := L.CallByParam(lua.P{Fn: b.typ.draw, Protect: true}, b.self, frameValue(L, frame, pass))
	if err == nil {
		b.drawFailed = ""
		return nil
	}
	f := &failure{what: "draw"}
	f.msg, f.trace = callbackError(err, true)
	if ctx.Err() != nil {
		f.timeout, f.msg = true, fmt.Sprintf("it ran for more than %v", drawLimit)
	}
	if b.drawFailed == f.msg {
		return f // told of already
	}
	b.drawFailed = f.msg
	b.p.log.Warn("luablock: draw failed", "block_type", b.typ.name, "block", b.id, "error", f.msg, "traceback", f.trace)
	return f
}
