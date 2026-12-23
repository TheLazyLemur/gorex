//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// blockHost is a server, Rex or GoRex, that runs testdata/blocks as its
// plugin "probe", and a client of it.
type blockHost struct {
	t       *testing.T
	rex     string // Rex's program, empty for a GoRex server
	dir     string
	stop    func()
	c       *revConn
	session string
	blocks  []string // those made, in order, "" once closed
	names   map[string]string
	fresh   bool               // the client came after the server started again
	last    string             // what the last call was answered
	read    int                // how much of the plugin's log was told
	seq     map[string]float64 // the last event each block heard
}

const probeLua = `rex.plugin{ name = "probe", command = { %q, %q } }`

func init() { // here, as Windows runs no plugins
	if runtime.GOOS != "linux" {
		return // Rex 1.1.0-preview.2, the Mac's, has no terminal methods for it; preview.3 has
	}
	farScenarios = append(farScenarios, struct{ name, script string }{"plugin's terminal", `
conf 1 ` + fmt.Sprintf(probeLua, filepath.Join(sshDir, "blocks"), filepath.Join(sshDir, "far-log")) + `
stop 1
again 1
sleep 500
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER","flavor":"com.example.probe.screen"}}}
save $B block:[0-9a-f-]{36}
sleep 500
0 block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":70,"rows":5}}
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 block.method {"session_id":"$S","block_id":"$B","method":"title","args":{}}
0 block.method {"session_id":"$S","block_id":"$B","method":"input_mode","args":{}}
0 com.example.probe.size {"session_id":"$S","block_id":"$B"}
0 block.method {"session_id":"$S","block_id":"$B","method":"nope","args":{}}
0 session.describe_block {"session_id":"$S","block_id":"$B"}
sleep 300
sent
events 0
`})
}

func newBlockHost(t *testing.T, rex string) *blockHost {
	h := &blockHost{t: t, rex: rex, dir: testDir(t), names: map[string]string{}, seq: map[string]float64{}}
	h.conf(h.lua())
	h.start()
	h.session = h.make("session.create", `{"label":"one"}`, "session_id")
	h.attach()
	h.settle()
	h.told()
	return h
}

func (h *blockHost) lua() string {
	return fmt.Sprintf(probeLua, filepath.Join(sshDir, "blocks"), filepath.Join(h.dir, "log"))
}

func (h *blockHost) conf(lua string) { writeFile(h.t, filepath.Join(h.dir, "init.lua"), lua) }

func (h *blockHost) start() {
	if h.rex != "" {
		h.stop = runRex(h.t, h.rex, h.dir, "--restore=true")
	} else {
		c, done := serveAt(h.t, h.dir)
		stopped := false
		h.stop = func() {
			if !stopped {
				stopped = true
				c.Shutdown()
				<-done
			}
		}
		h.t.Cleanup(h.stop)
	}
	h.c, _ = dialRevision(h.t, socketIn(h.dir), `{"type":"hello","api_revision":44}`)
	if h.c == nil {
		h.t.Fatal("the server takes no connection of revision 44")
	}
}

func (h *blockHost) attach() {
	if _, err := h.c.call(h.t, "session.attach", `{"session_id":"`+h.session+`"}`); err != nil {
		h.t.Fatal(err.Message)
	}
}

// order has the plugin follow orders from now on: pairs of a message's
// type and what to do, as JSON.
func (h *blockHost) order(pairs ...string) {
	m := map[string]json.RawMessage{}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i]] = json.RawMessage(pairs[i+1])
	}
	b, _ := json.Marshal(m)
	tmp := filepath.Join(h.dir, "log.orders.new")
	writeFile(h.t, tmp, string(b))
	if err := os.Rename(tmp, filepath.Join(h.dir, "log.orders")); err != nil {
		h.t.Fatal(err)
	}
}

// ask calls a method, and gives its result or error with the IDs named.
func (h *blockHost) ask(method, payload string) string {
	res, err := h.c.call(h.t, method, payload)
	if err != nil {
		// Rex says one or the other, as it happens.
		why := strings.Replace(err.Message, "the block is closing", "the plugin crashed", 1)
		h.last = fmt.Sprintf("error %d %s: %s", err.Status, err.Code, why)
		return h.named(h.last)
	}
	var v any
	json.Unmarshal(res, &v)
	b, _ := json.Marshal(v) // the order of members means nothing
	h.last = variesByRun.ReplaceAllString(string(b), "")
	return h.named(h.last)
}

var variesByRun = regexp.MustCompile(`"(to_)?revision":\d+,?|"host_id":"[^"]+",?|"retry_at":"[^"]*",?`)

// make calls a method that makes a block, or a session, and returns its ID.
func (h *blockHost) make(method, payload, member string) string {
	res, err := h.c.call(h.t, method, payload)
	if err != nil {
		h.t.Fatalf("%s %s: %s", method, payload, err.Message)
	}
	var out map[string]any
	json.Unmarshal(res, &out)
	id, _ := out[member].(string)
	if ids, ok := out[member].([]any); ok {
		id = ids[0].(string)
	}
	h.names[id] = fmt.Sprintf("%s#%d", strings.Split(id, ":")[0], len(h.names))
	return id
}

func (h *blockHost) named(s string) string {
	return anyID.ReplaceAllStringFunc(s, func(id string) string {
		if n := h.names[id]; n != "" {
			return n
		}
		return id[:strings.Index(id, ":")] + "#?"
	})
}

// block makes a block, detached or in a window of its own.
func (h *blockHost) block(flavor, options string, window bool) string {
	id := ""
	if window {
		id = h.make("session.new_window", fmt.Sprintf(`{"session_id":%q,"layout":{"block":{"flavor":"com.example.probe.%s","options":%s}}}`, h.session, flavor, options), "block_ids")
	} else {
		id = h.make("session.new_block", fmt.Sprintf(`{"session_id":%q,"flavor":"com.example.probe.%s","options":%s}`, h.session, flavor, options), "block_id")
	}
	h.blocks = append(h.blocks, id)
	return id
}

// at is the i-th block, counted around, of those still there; one the
// server never had when there is none.
func (h *blockHost) at(i int) string {
	var live []string
	for _, id := range h.blocks {
		if id != "" {
			live = append(live, id)
		}
	}
	if len(live) == 0 {
		return "block:00000000-0000-7000-8000-000000000000"
	}
	return live[i%len(live)]
}

func (h *blockHost) method(i int, method, args string) string {
	return h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":%q,"args":%s}`, h.session, h.at(i), method, args))
}

// says has a block's plugin write lines, $ID in them its answer's.
func (h *blockHost) says(i int, lines ...string) string {
	args, _ := json.Marshal(map[string]any{"lines": lines})
	return h.method(i, "say", string(args))
}

func (h *blockHost) close(i int) string {
	id := h.at(i)
	out := h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, id))
	h.gone(id)
	return out
}

func (h *blockHost) gone(id string) {
	if j := slices.Index(h.blocks, id); j >= 0 {
		h.blocks[j] = ""
	}
}

// again stops the server and starts it again on the same directory.
func (h *blockHost) again() {
	h.stop()
	h.start()
	h.attach()
	h.fresh = true
}

// listed are the session's blocks and the server's plugins, in words that do
// not vary from run to run.
func (h *blockHost) listed() string {
	var list struct {
		Blocks []map[string]any `json:"blocks"`
	}
	res, _ := h.c.call(h.t, "session.list_blocks", `{"session_id":"`+h.session+`"}`)
	json.Unmarshal(res, &list)
	var out []string
	for _, b := range list.Blocks {
		if a, ok := b["availability"].(map[string]any); ok {
			delete(a, "retry_at")
		}
		s, _ := json.Marshal(b)
		out = append(out, h.named(string(s)))
	}
	slices.Sort(out)
	var status struct {
		Plugins []map[string]any `json:"plugins"`
	}
	res, _ = h.c.call(h.t, "server.status", `{}`)
	json.Unmarshal(res, &status)
	for _, p := range status.Plugins {
		delete(p, "pid")
		for _, k := range []string{"last_error", "availability"} {
			if m, ok := p[k].(map[string]any); ok {
				delete(m, "at")
				delete(m, "retry_at")
			}
		}
		s, _ := json.Marshal(p)
		out = append(out, string(s))
	}
	return variesByRun.ReplaceAllString(strings.Join(out, "\n"), "")
}

// settle waits until nothing changes and nothing is on its way, and returns
// what is listed then.
func (h *blockHost) settle() string {
	log := func() int64 {
		st, err := os.Stat(filepath.Join(h.dir, "log"))
		if err != nil {
			return 0
		}
		return st.Size()
	}
	last, size, since := h.listed(), log(), time.Now()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		now, n := h.listed(), log()
		if now != last || n != size || regexp.MustCompile(`"reason":"(restoring|plugin_(restarting|crashed|starting))"`).MatchString(now) {
			last, size, since = now, n, time.Now()
		}
		if time.Since(since) > 700*time.Millisecond { // the first snapshot of a block comes within that
			return now
		}
	}
	return last + "\nnot settled"
}

// told is what the plugin and the client heard since the last time, for each
// block in order. Blocks come back in any order, so what else the plugin's
// blocks hear while they do is left out, and events are checked to be
// numbered one by one in place of comparing their numbers.
func (h *blockHost) told() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "log"))
	by := map[string][]string{}
	acks, back, gone := map[string]uint64{}, map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(b[h.read:])), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		typ, _ := m["type"].(string)
		id, _ := m["block_id"].(string)
		delete(m, "id")
		switch typ {
		case "ping", "hello", "block.snapshot", "cancel":
			continue // when they come varies
		case "ack":
			acks[id] = uint64(m["seq"].(float64))
			continue
		}
		if dir, ok := m["dir"].(string); ok {
			m["dir"] = strings.TrimRight(filepath.Base(dir), "0123456789")
		}
		if c, ok := m["caller"].(map[string]any); ok {
			m["caller"] = slices.Sorted(func(yield func(string) bool) {
				for k := range c {
					if !yield(k) {
						return
					}
				}
			})
		}
		if ev, ok := m["event"].(map[string]any); ok {
			if m["seq"] != h.seq[id]+1 {
				h.t.Errorf("block %s heard event %v after %v", h.named(id), m["seq"], h.seq[id])
			}
			h.seq[id]++
			delete(m, "seq")
			if back[id] && ev["type"] != "session_attached" || gone[id] && ev["type"] == "session_view_changed" {
				continue
			}
			gone[id] = ev["type"] == "creator_changed" // the change of the view as its blocks go comes to some, in Rex
		}
		if typ == "block.restore" {
			h.seq[id], back[id] = 0, true
			delete(m, "timeout_ms")
		}
		if ev, ok := m["event"].(map[string]any); ok && ev["type"] == "block_event" {
			id += " of block_event" // when it comes between the calls varies
		}
		if ms, ok := m["timeout_ms"].(float64); ok { // what is left of it, in Rex
			m["timeout_ms"] = math.Round(ms/1000) * 1000
		}
		switch typ {
		case "block.close":
			delete(m, "timeout_ms") // of which much may be gone
		case "terminal.open", "frame", "data.cancel":
			if m["end"] != nil || m["flooded"] != nil || m["kind 3"] != nil {
				continue // seen while something else went on, or Rex 1.1.0-preview.3's alone: whether a client watches
			}
			id += " of its terminal" // whose connection is its own
		}
		s, _ := json.Marshal(m)
		at := len(by[id])
		for strings.Contains(string(s), `"session_view_changed"`) && at > 0 && strings.Contains(by[id][at-1], `"owner_changed"`) {
			at-- // Rex tells them in another order than GoRex
		}
		by[id] = slices.Insert(by[id], at, h.named(string(s)))
	}
	h.read = len(b)
	for id := range back { // whether a plugin that ends still hears that its terminal did varies in Rex
		id += " of its terminal"
		if by[id] = slices.DeleteFunc(by[id], func(l string) bool { return strings.Contains(l, `"data.cancel"`) }); len(by[id]) == 0 {
			delete(by, id)
		}
	}
	for id, seq := range acks {
		by[id] = append(by[id], fmt.Sprint("acked up to ", seq))
	}
	var out []string
	for id, lines := range by {
		out = append(out, h.named(id)+":\n  "+strings.Join(lines, "\n  "))
	}
	slices.Sort(out)
	last, heard := map[string]string{}, map[string][]string{}
	events := h.c.sessionEvents()
	if h.fresh { // it may have missed how the first blocks came back
		h.fresh, events = false, nil
	}
	for _, e := range events {
		if e.Type != "block_event" && !strings.HasPrefix(e.Type, "block_") {
			continue
		}
		var p map[string]any
		json.Unmarshal(e.Payload, &p)
		if a, ok := p["availability"].(map[string]any); ok {
			delete(a, "retry_at")
		}
		s, _ := json.Marshal(p)
		id, _ := p["block_id"].(string)
		line := "  " + e.Type + " " + h.named(string(s))
		if line != last[id] { // Rex tells a crash twice, the second time with when it tries again
			heard[id] = append(heard[id], line)
		}
		last[id] = line
	}
	for _, id := range slices.Sorted(maps.Keys(heard)) {
		out = append(out, "the client, of "+h.named(id)+":\n"+strings.Join(heard[id], "\n"))
	}
	return strings.Join(out, "\n")
}

// blockStep is something done to a host, which returns what came of it.
type blockStep struct {
	name string
	do   func(h *blockHost) string
}

// briefly is what the client hears of a block as its plugin begins to
// restore it, which Rex leaves out when the plugin is quick.
var briefly = regexp.MustCompile(`(?m)^ *block_availability_changed .*"reason":"restoring".*\n`)

const replyLine = `{"type":"reply","id":$ID}`

func eventLine(block string, seq int, name string) string {
	return fmt.Sprintf(`{"type":"block.action","block_id":%q,"seq":%d,"action":{"type":"event","payload":{"name":%q}}}`, block, seq, name)
}

func refusal(code string) string {
	return fmt.Sprintf(`{"lines":["{\"type\":\"reply\",\"id\":$ID,\"error\":{\"code\":\"%s\",\"message\":\"no: %s\"}}"]}`, code, code)
}

// obeying does a step while the plugin follows orders.
func obeying(pairs []string, do func(h *blockHost) string) func(h *blockHost) string {
	return func(h *blockHost) string {
		h.order(pairs...)
		out := do(h)
		out += "\n" + h.settle()
		h.order()
		return out
	}
}

func restartProbe(h *blockHost) string { return h.ask("server.plugin_restart", `{"name":"probe"}`) }

func newProbe(h *blockHost) string {
	out := h.ask("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.example.probe.page"}`)
	if id := anyID.FindString(h.last); !strings.HasPrefix(out, "error") {
		h.names[id] = fmt.Sprintf("block#%d", len(h.names))
	}
	return h.named(h.last)
}

func noProbe(*blockHost) string { return "" }

func probeOff(h *blockHost) string {
	return strings.Replace(h.lua(), "{ name", "{ enabled = false, name", 1)
}

// blockSteps are the planned steps: each kind of message, then what goes
// wrong with it.
func blockSteps() []blockStep {
	get := func(i int) func(*blockHost) string {
		return func(h *blockHost) string { return h.method(i, "get", `{}`) }
	}
	steps := []blockStep{
		{"makes a block", func(h *blockHost) string { return h.named(h.block("page", `{"state":"a"}`, false)) }},
		{"opens a window", func(h *blockHost) string { return h.named(h.block("screen", `{"state":"b"}`, true)) }},
		{"options of any kind", func(h *blockHost) string {
			return h.named(h.block("page", `{"size":"big","command":7}`, true) + h.block("page", `[1]`, true) + h.block("strict", `7`, false) + h.block("page", `null`, false))
		}},
		{"calls", func(h *blockHost) string {
			return strings.Join([]string{h.method(0, "get", `{}`), h.method(1, "get", `null`), h.method(1, "set", `{"state":"b2"}`), h.method(1, "get", `{}`)}, "\n")
		}},
		{"calls that are wrong", func(h *blockHost) string {
			return strings.Join([]string{h.method(0, "set", `{}`), h.method(0, "set", `null`), h.method(0, "set", `{"state":1}`), h.method(0, "set", `{"state":"a","more":1}`), h.method(0, "nope", `{}`), h.method(0, "write", `{}`),
				h.ask("com.example.probe.get", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(0))),
				h.ask("com.example.none.get", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(0)))}, "\n")
		}},
		{"describes", func(h *blockHost) string {
			return h.ask("session.describe_block", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(0)))
		}},
		{"events a client sends", func(h *blockHost) string {
			var out []string
			for _, e := range []string{`{"type":"key","payload":{"key":"a","action":"press"}}`, `{"type":"key","payload":{"key":"key_a","text":"a","mods":"shift"}}`, `{"type":"paste","payload":{"text":"hi"}}`, `{"type":"mouse","payload":{"action":"press","button":"left","buttons":{"left":true},"x":1,"y":2,"pixel":{"x":3,"y":4}}}`, `{"type":"mouse","payload":{"button":"nope","mods":"ctrl+nope+shift"}}`, `{"type":"mouse","payload":{"action":"nope"}}`, `{"type":"wheel","payload":{"delta_mode":"nope"}}`, `{"type":"mouse","payload":{"x":1.5}}`, `{"type":"key","payload":{"action":"nope"}}`, `{"type":"key"}`, `{"type":"focus","payload":{}}`, `{"type":"wheel","payload":{"x":1,"y":2,"delta_y":1.5}}`, `{"type":"focus","payload":{"action":"out"}}`, `{"type":"key","payload":{"key":7}}`, `{"type":"nope"}`} {
				out = append(out, strings.SplitN(h.ask("block.event", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"event":%s}`, h.session, h.at(0), e)), "json:", 2)[0])
			}
			return strings.Join(out, "\n")
		}},
		{"actions", func(h *blockHost) string {
			return h.says(0, eventLine("$BLOCK", 10, "changed"), eventLine("$BLOCK", 10, "undeclared"), eventLine("$BLOCK", 3, "old"),
				eventLine("block:00000000-0000-7000-8000-000000000000", 1, "of no block"), `{"type":"block.action","block_id":"$BLOCK","seq":11,"action":{"type":"nope"}}`, `{"type":"block.action","block_id":"$BLOCK","seq":12}`, replyLine)
		}},
		{"another block's action", func(h *blockHost) string { return h.says(0, eventLine(h.at(1), 20, "of another block"), replyLine) }},
		{"answers", func(h *blockHost) string {
			return strings.Join([]string{h.says(0, `{"type":"reply","id":$ID,"result":[1,{"a":null}]}`), h.says(0, `{"type":"reply","id":$ID,"result":null}`), h.says(0, `{"type":"reply","id":$ID,"result":1,"error":{"code":"conflict","message":"both"}}`), h.says(0, replyLine, replyLine)}, "\n")
		}},
		{"transfers a window", func(h *blockHost) string {
			var list struct {
				Blocks []listedBlock `json:"blocks"`
			}
			res, _ := h.c.call(h.t, "session.list_blocks", `{"session_id":"`+h.session+`"}`)
			json.Unmarshal(res, &list)
			i := slices.IndexFunc(list.Blocks, func(b listedBlock) bool { return string(b.BlockID) == h.at(1) })
			two := h.make("session.create", `{"label":"two"}`, "session_id")
			h.c.call(h.t, "session.attach", `{"session_id":"`+two+`"}`)
			h.make("session.new_block", `{"session_id":"`+two+`","flavor":"com.example.probe.page"}`, "block_id")
			out := h.ask("session.transfer_window", fmt.Sprintf(`{"session_id":%q,"window_id":%q,"to_session_id":%q}`, h.session, list.Blocks[i].WindowID, two))
			out += h.settle()
			out += h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"get"}`, two, h.at(1)))
			restartProbe(h)
			out += h.settle()
			out += h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"get"}`, two, h.at(1)))
			out += h.ask("session.destroy", fmt.Sprintf(`{"session_id":%q}`, two))
			h.gone(h.at(1))
			return out
		}},
		{"closes undoably", func(h *blockHost) string {
			id := h.block("page", `{"state":"u"}`, true)
			h.settle()
			out := h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"undoable_for_secs":30}`, h.session, id))
			out += h.settle() + h.told()
			out += h.ask("client.undo_close", `{}`)
			out += h.settle()
			return out + h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"get"}`, h.session, id))
		}},
		{"undoes a close after a restart", func(h *blockHost) string {
			id := h.block("page", `{"state":"u"}`, true)
			h.settle()
			h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"undoable_for_secs":30}`, h.session, id))
			restartProbe(h)
			out := h.settle() + h.told()
			out += h.ask("client.undo_close", `{}`)
			out += h.settle()
			return out + h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"get"}`, h.session, id))
		}},
		{"closes itself", func(h *blockHost) string {
			id := h.block("page", `{}`, false)
			h.gone(id)
			h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"say","args":{"lines":["{\"type\":\"block.action\",\"block_id\":\"$BLOCK\",\"seq\":1,\"action\":{\"type\":\"close\"}}","{\"type\":\"reply\",\"id\":$ID}"]}}`, h.session, id))
			return "" // the answer, or that the block closed first
		}},
		{"closes one that will not", obeying([]string{"block.close", refusal("conflict")}, func(h *blockHost) string { h.block("page", `{}`, true); return h.close(1) })},
		{"restarts", func(h *blockHost) string { return restartProbe(h) }},
		{"has its state", get(0)},
		{"crashes in a call", obeying([]string{"block.call order", `"exit"`}, func(h *blockHost) string { h.settle(); return h.method(0, "order", `{}`) })},
		{"has its state after a crash", get(0)},
		{"can't make one", func(h *blockHost) string {
			var out []string
			for _, code := range []string{"not_found", "conflict", "invalid_input", "refused", "too_large", "bad_request", "timeout", "not_supported", "client_unavailable", "internal", "block_unavailable", ""} {
				h.order("block.create", refusal(code))
				out = append(out, newProbe(h))
			}
			h.order("block.create", `{"lines":["{\"type\":\"reply\",\"id\":$ID,\"error\":{}}"]}`)
			out = append(out, newProbe(h))
			h.order()
			return strings.Join(out, "\n")
		}},
		{"crashes making one", obeying([]string{"block.create", `"exit"`}, newProbe)},
		{"fails", func(h *blockHost) string {
			return h.says(0, `{"type":"block.fault","block_id":"$BLOCK","message":"bad\nluck","stack":"a\nb"}`, eventLine("$BLOCK", 90, "late")) + h.settle() + h.method(0, "get", `{}`)
		}},
		{"stays failed after a crash", obeying([]string{"block.call order", `"exit"`}, func(h *blockHost) string { return h.method(1, "order", `{}`) })},
		{"is tried again", restartProbe},
		{"failed one is offered no more, then is", func(h *blockHost) string {
			out := h.says(0, `{"type":"block.fault","block_id":"$BLOCK","message":"bad luck"}`)
			h.order("hello", `{"lines":["{\"type\":\"welcome\",\"version\":\"v2\",\"creators\":[]}"]}`)
			restartProbe(h)
			out += h.settle()
			h.order()
			h.conf(strings.Replace(h.lua(), "{ name", `{ env = { A = "1" }, name`, 1))
			h.ask("server.config_reload", `{}`)
			out += h.settle() + h.method(0, "get", `{}`)
			restartProbe(h)
			return out
		}},
		{"can't restore", obeying([]string{"block.restore", refusal("internal")}, restartProbe)},
		{"can't use the state", obeying([]string{"block.restore", refusal("not_restorable")}, restartProbe)},
		{"has what was saved before", func(h *blockHost) string { restartProbe(h); return h.settle() + h.method(0, "get", `{}`) }},
		{"can't save", obeying([]string{"block.snapshot", refusal("internal")}, func(h *blockHost) string { h.method(0, "set", `{"state":"unsaved"}`); return restartProbe(h) })},
		{"lost what it could not save", get(0)},
	}
	// Rex waits for ever for a pipe in the place of the directory: it is left
	// to TestSnapshotsThatCannotBeUsed.
	for _, bad := range []string{`ln -s /etc/hosts "$1/state2"`, `mkfifo "$1/pipe"`, `mkdir "$1/a"; echo 1 > "$1/a/b"; chmod 0 "$1/a/b"`, `rmdir "$1"`, `rmdir "$1"; echo 1 > "$1"`, `rmdir "$1"; mkdir "$1.d"; echo linked > "$1.d/state"; ln -s "$1.d" "$1"`} {
		steps = append(steps, blockStep{"saves with " + bad, func(h *blockHost) string {
			writeFile(h.t, filepath.Join(h.dir, "log.sh"), bad)
			h.method(0, "set", `{"state":"unsaved"}`)
			h.order("block.snapshot", `{"then":"sh"`+map[bool]string{true: `,"lines":["{\"type\":\"reply\",\"id\":$ID}"]`}[strings.HasPrefix(bad, "rmdir")]+`}`)
			restartProbe(h)
			out := h.settle()
			h.order()
			return out + h.method(0, "get", `{}`)
		}})
	}
	reload := func(lua func(h *blockHost) string) func(h *blockHost) string {
		return func(h *blockHost) string {
			h.conf(lua(h))
			h.ask("server.config_reload", `{}`)
			return h.settle() + "\n" + h.method(0, "get", `{}`) + "\n" + newProbe(h) + "\n" + h.settle()
		}
	}
	return append(steps,
		blockStep{"plugin disabled", reload(probeOff)},
		blockStep{"plugin enabled", reload((*blockHost).lua)},
		blockStep{"plugin removed", reload(noProbe)},
		blockStep{"describes one whose plugin is gone", func(h *blockHost) string {
			return h.ask("session.describe_block", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(0)))
		}},
		blockStep{"plugin added back disabled", reload(probeOff)},
		blockStep{"plugin under another name", reload(func(h *blockHost) string { return strings.Replace(h.lua(), `"probe"`, `"other"`, 1) })},
		blockStep{"plugin added back", reload((*blockHost).lua)},
		blockStep{"another catalogue", obeying([]string{"hello", `{"lines":["{\"type\":\"welcome\",\"version\":\"v2\",\"creators\":[]}"]}`}, restartProbe)},
		blockStep{"the old catalogue", restartProbe},
		blockStep{"server starts again", func(h *blockHost) string {
			h.method(0, "set", `{"state":"kept"}`)
			h.again()
			return h.settle() + h.method(0, "get", `{}`)
		}},
		blockStep{"server stops, nothing saved", obeying([]string{"block.snapshot", refusal("internal")}, func(h *blockHost) string {
			h.method(0, "set", `{"state":"unsaved"}`)
			h.again()
			return h.settle() + h.method(0, "get", `{}`)
		})},
		blockStep{"server starts without the plugin", func(h *blockHost) string {
			h.conf("")
			h.again()
			return h.settle() + h.method(0, "get", `{}`) + h.ask("session.describe_block", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(1)))
		}},
		blockStep{"and again", func(h *blockHost) string { h.again(); return h.settle() }},
		blockStep{"the plugin comes", func(h *blockHost) string {
			h.conf(h.lua())
			h.ask("server.config_reload", `{}`)
			return h.settle() + h.method(0, "get", `{}`)
		}},
		blockStep{"closes all", func(h *blockHost) string { return h.close(0) + h.close(0) + h.close(0) }},
	)
}

// randomBlockSteps are n steps of a random sequence, over the same blocks as
// the planned ones left.
func randomBlockSteps(r *rand.Rand, n int) []blockStep {
	var out []blockStep
	for range n {
		i, state := r.IntN(8), jsonString(randomText(r))
		var s blockStep
		switch r.IntN(14) {
		case 0, 1:
			window := r.IntN(2) == 0
			s = blockStep{fmt.Sprint("random: new ", window, state), func(h *blockHost) string { return h.named(h.block("page", `{"state":`+state+`}`, window)) }}
		case 2, 3:
			s = blockStep{fmt.Sprint("random: set ", i, state), func(h *blockHost) string { return h.method(i, "set", `{"state":`+state+`}`) }}
		case 4:
			s = blockStep{fmt.Sprint("random: get ", i), func(h *blockHost) string { return h.method(i, "get", `{}`) }}
		case 5:
			s = blockStep{fmt.Sprint("random: close ", i), func(h *blockHost) string { return h.close(i) }}
		case 6:
			s = blockStep{"random: restart", restartProbe}
		case 7:
			s = blockStep{fmt.Sprint("random: crash ", i), obeying([]string{"block.call order", `"exit"`}, func(h *blockHost) string { return h.method(i, "order", `{}`) })}
		case 8:
			s = blockStep{fmt.Sprint("random: fault ", i), func(h *blockHost) string {
				return h.says(i, `{"type":"block.fault","block_id":"$BLOCK","message":"x"}`)
			}}
		case 9:
			on := []string{"block.restore", "block.snapshot"}[r.IntN(2)]
			s = blockStep{"random: restart, refusing " + on, obeying([]string{on, refusal("internal")}, restartProbe)}
		case 10:
			s = blockStep{"random: server again", func(h *blockHost) string { h.again(); return "" }}
		case 11:
			s = blockStep{fmt.Sprint("random: detach ", i), func(h *blockHost) string {
				return h.ask("session.detach_block", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, h.at(i)))
			}}
		case 13:
			lua := []func(*blockHost) string{noProbe, probeOff}[r.IntN(2)]
			s = blockStep{"random: goes and comes", func(h *blockHost) string {
				h.conf(lua(h))
				h.ask("server.config_reload", `{}`)
				out := h.settle()
				h.conf(h.lua())
				h.ask("server.config_reload", `{}`)
				return out
			}}
		case 12:
			seq := r.IntN(5)
			s = blockStep{fmt.Sprint("random: event ", i, seq, state), func(h *blockHost) string {
				return h.says(i, fmt.Sprintf(`{"type":"block.action","block_id":"$BLOCK","seq":%d,"action":{"type":"event","payload":{"name":"changed","payload":{"state":%s}}}}`, seq, state), replyLine)
			}}
		}
		out = append(out, s)
	}
	return out
}

// TestPluginBlocksMatchRex takes a throwaway Rex and a GoRex server through
// the same steps with the same plugin's blocks, planned and random ones, and
// compares after each what the client was answered, the blocks and the
// plugin as listed, what the plugin was sent of each block and what the
// session's clients heard. What is not compared: when a snapshot is asked
// for, revisions, times, the first of the two events Rex sends of a crash,
// and that a client heard that a block is being restored.
func TestPluginBlocksMatchRex(t *testing.T) {
	// given
	// ... Rex and GoRex with the same plugin, and a session each
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	bin := rexBinary(t)
	testHome(t)
	runs := map[string][]blockStep{"planned": blockSteps(), "random": randomBlockSteps(rand.New(rand.NewPCG(seed, 0)), 40)}
	says := map[string]*[2][]string{}
	var wg sync.WaitGroup
	for name, steps := range runs {
		said := &[2][]string{}
		says[name] = said
		for i, h := range []*blockHost{newBlockHost(t, bin), newBlockHost(t, "")} {
			// when
			// ... each takes the steps
			wg.Go(func() {
				for _, step := range steps {
					out := step.do(h)
					said[i] = append(said[i], out+"\n"+h.settle()+"\n"+h.told())
				}
			})
		}
	}
	wg.Wait()

	// then
	// ... the same came of every step
	for name, steps := range runs {
		theirs, ours := says[name][0], says[name][1]
		if len(theirs) != len(steps) || len(ours) != len(steps) {
			t.Fatalf("of %d %s steps Rex took %d and GoRex %d", len(steps), name, len(theirs), len(ours))
		}
		for i, step := range steps {
			if briefly.ReplaceAllString(theirs[i], "") != briefly.ReplaceAllString(ours[i], "") {
				t.Errorf("%s step %d, %s: Rex says\n%s\nGoRex says\n%s", name, i, step.name, theirs[i], ours[i])
			}
		}
	}
}
