//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// These are GoRex's alone: a host that lies, hangs or goes away, which no
// server of Rex's does. What the two do alike is in diff_farblock_test.go.

// hostTimes shortens how long servers wait for a host, until the test ends.
func hostTimes(t *testing.T, answer, ping time.Duration) {
	t.Helper()
	testHome(t) // whose servers end before this does
	was := hostWaits
	hostWaits.answer, hostWaits.ping, hostWaits.linger = answer, ping, 50*time.Millisecond
	t.Cleanup(func() { hostWaits = was })
}

// within waits until what is true.
func within(t *testing.T, d time.Duration, what string, is func() bool) {
	t.Helper()
	for until := time.Now().Add(d); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("not within %v: %s", d, what)
		}
	}
}

// owned is what the host was told last of who owns a block, once it was: the
// server does not wait for that.
func (p *farPair) owned() ownIn {
	p.t.Helper()
	var f struct{ Payload ownIn }
	within(p.t, 10*time.Second, "the host hears who owns the block", func() bool {
		for _, l := range p.relay.taken() {
			if strings.Contains(l, `"method":"session.own_block"`) {
				json.Unmarshal([]byte(l[strings.Index(l, "{"):]), &f)
			}
		}
		return len(f.Payload.BlockIDs) > 0
	})
	return f.Payload
}

// ask is a call on client n of the pair: an answer, or an error's text.
func (p *farPair) ask(n int, method, payload string) string {
	payload = strings.NewReplacer("$SH", farSh, "$S", p.session, "$OTHER", p.other, "$DATA", terminalProtocol).Replace(payload)
	answer, _ := farCall(p.t, p.c[n], method, payload)
	return answer
}

// newBlock makes a block on the host, or fails the test.
func (p *farPair) newBlock() string {
	p.t.Helper()
	var out newBlockOut
	answer := p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER",$SH}`)
	if json.Unmarshal([]byte(strings.TrimPrefix(answer, "ok ")), &out) != nil || out.BlockID == "" {
		p.t.Fatalf("no block: %s", answer)
	}
	return string(out.BlockID)
}

// left are the sessions still on the host.
func (p *farPair) left() []string {
	var out struct {
		Sessions []struct {
			Label string `json:"label"`
		} `json:"sessions"`
	}
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(1, "session.list", `{}`), "ok ")), &out)
	labels := []string{}
	for _, s := range out.Sessions {
		labels = append(labels, s.Label)
	}
	return labels
}

// lie has the relay change what the host says, until told nil.
func (r *wireRelay) lie(change func(way string, msg []byte) [][]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.change = change
}

// answering changes the host's answer to the next call of a method.
func (r *wireRelay) answering(method string, with func(answer []byte) [][]byte) {
	var mu sync.Mutex
	id, done := "", false
	r.lie(func(way string, msg []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		var f struct{ Type, ID, Method string }
		json.Unmarshal(msg, &f)
		switch {
		case way == "->" && f.Method == method && id == "":
			id = f.ID
		case way == "<-" && f.Type == "response" && f.ID == id && id != "" && !done:
			done = true
			return with(msg)
		}
		return [][]byte{msg}
	})
}

// swap gives an answer with the value at member of its payload replaced.
func swap(member string, value any) func([]byte) [][]byte {
	return func(msg []byte) [][]byte {
		var f map[string]any
		json.Unmarshal(msg, &f)
		f["payload"].(map[string]any)[member] = value
		b, _ := json.Marshal(f)
		return [][]byte{b}
	}
}

// answerError gives an error in place of an answer.
func answerError(code, message string, status int) func([]byte) [][]byte {
	return func(msg []byte) [][]byte {
		var f map[string]any
		json.Unmarshal(msg, &f)
		delete(f, "payload")
		f["error"] = map[string]any{"code": code, "message": message, "status": status}
		b, _ := json.Marshal(f)
		return [][]byte{b}
	}
}

// TestFarHostLiesOnCreate has the host answer the making of a block wrongly:
// the call fails in time, no block is made, the next one is, and nothing of it
// is left on the host.
func TestFarHostLiesOnCreate(t *testing.T) {
	hostTimes(t, 700*time.Millisecond, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	first := p.newBlock()
	host := ""
	for _, l := range p.relay.taken() {
		if _, after, ok := strings.Cut(l, `"payload":{"block_id":"`); ok && strings.Contains(l, "<-") && strings.Contains(l, `"response"`) {
			host, _, _ = strings.Cut(after, `"`)
		}
	}
	if !isID("block", host) {
		t.Fatalf("the host's block is not on the wire: %q", host)
	}
	for _, c := range []struct {
		name, method string
		with         func([]byte) [][]byte
		want         string // of the client's answer
	}{
		{"no ID", "session.new_block", swap("block_id", "nonsense"), "no block ID"},
		{"another kind of ID", "session.new_block", swap("block_id", "session:"+noUUID), "no block ID"},
		{"a number", "session.new_block", swap("block_id", 7), "error 500"},
		{"the ID of another block", "session.new_block", swap("block_id", host), "twice"},
		{"no payload", "session.new_block", func(msg []byte) [][]byte {
			return [][]byte{[]byte(strings.Replace(string(msg), `"payload"`, `"gone"`, 1))}
		}, "error 500"},
		{"no answer", "session.new_block", func([]byte) [][]byte { return nil }, "did not answer in time"},
		{"no JSON", "session.new_block", func([]byte) [][]byte { return [][]byte{[]byte("{nonsense")} }, "error 409 conflict"},
		{"cut off", "session.new_block", func(msg []byte) [][]byte { return [][]byte{msg[:len(msg)/2]} }, "error 409 conflict"},
		{"over the limit", "session.new_block", func(msg []byte) [][]byte {
			return [][]byte{[]byte(`{"type":"response","id":"1","payload":"` + strings.Repeat("x", maxMessageBytes) + `"}`)}
		}, "error 409 conflict"},
		{"a code that is none", "session.new_block", answerError("made \x1b[31mup", "no", 418), `error 500 internal: creating "com.superlogical.terminal.shell": no`},
		{"a status that is none", "session.new_block", answerError("conflict", "no", 9999), `error 409 conflict: creating "com.superlogical.terminal.shell": no`},
		{"control characters", "session.new_block", answerError("conflict", "a\x1b]0;b\x07\nc", 409), "a ]0;b  c"},
		{"a long text", "session.new_block", answerError("conflict", strings.Repeat("y", 500_000), 409), "yyy…"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p.relay.answering(c.method, c.with)
			at := time.Now()
			got := p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER",$SH}`)
			p.relay.lie(nil)
			if !strings.HasPrefix(got, "error") || !strings.Contains(got, c.want) || len(got) > 2*maxHostMessage {
				t.Errorf("the client got %.300s", got)
			}
			if took := time.Since(at); took > 5*time.Second {
				t.Errorf("it took %v", took)
			}
			within(t, 10*time.Second, "the block of before answers", func() bool {
				return strings.HasPrefix(p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+first+`","method":"size","args":{}}`), "ok ")
			})
			next := p.newBlock()
			p.ask(0, "block.close", `{"session_id":"$S","block_id":"`+next+`"}`)
		})
	}
	if n := strings.Count(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), `"block_id"`); n != 1 {
		t.Errorf("%d blocks here", n)
	}
	p.ask(0, "block.close", `{"session_id":"$S","block_id":"`+first+`"}`)
	within(t, 10*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarHostLiesInEvents has the host tell of blocks it was not given, in
// names that are none, in payloads too large, and far too often.
func TestFarHostLiesInEvents(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	var local newBlockOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.new_block", `{"session_id":"$S",$SH}`), "ok ")), &local)
	owned := p.owned()
	there := struct{ session, block string }{owned.SessionID, string(owned.BlockIDs[0])}
	event := func(session, typ, payload string) []byte {
		return []byte(fmt.Sprintf(`{"type":"event","seq":9,"payload":{"type":"session_event","payload":{"session_id":%q,"event":{"type":%q,"payload":%s}}}}`, session, typ, payload))
	}
	blockEvent := func(session, block, name, payload string) []byte {
		return event(session, "block_event", fmt.Sprintf(`{"block_id":%q,"creator_name":"x","name":%q,"payload":%s}`, block, name, payload))
	}
	lies := [][]byte{
		blockEvent(there.session, string(local.BlockID), "bell", `{"lie":1}`),
		blockEvent(p.session, string(local.BlockID), "bell", `{"lie":2}`),
		blockEvent(p.session, mine, "bell", `{"lie":3}`),
		blockEvent(there.session, there.block, "Bad \x1b name", `{"lie":4}`),
		blockEvent(there.session, there.block, "", `{"lie":5}`),
		blockEvent(there.session, there.block, strings.Repeat("a", 100), `{"lie":6}`),
		blockEvent(there.session, there.block, "bell", `{"lie":7,"x":"`+strings.Repeat("x", maxHostEvent)+`"}`),
		event(there.session, "block_closed", `{"block_id":"`+string(local.BlockID)+`"}`),
		event(p.session, "block_closed", `{"block_id":"`+mine+`"}`),
		event(there.session, "block_created", `{"block_id":"block:`+noUUID+`","lie":8}`),
		event(there.session, "session_destroyed", `{"lie":9}`),
		event(there.session, "block_owner_changed", `{"block_id":"`+there.block+`","owner":"client:`+noUUID+`","lie":10}`),
		[]byte(`{"type":"event","seq":9,"payload":{"type":"client_call_requested","payload":{"lie":11}}}`),
		[]byte(`{"type":"request","id":"1","method":"session.destroy","payload":{"session_id":"` + p.session + `","lie":12}}`),
		[]byte(`{"type":"event","seq":9,"payload":{"type":"session_event","payload":{"session_id":7,"event":"lie"}}}`),
		blockEvent(there.session, there.block, "bell", `{"true":1}`), // the only one that is not
	}
	told := false
	p.relay.lie(func(way string, msg []byte) [][]byte {
		if way == "<-" && !told {
			told = true
			return append([][]byte{msg}, lies...)
		}
		return [][]byte{msg}
	})
	size := `{"session_id":"$S","block_id":"` + mine + `","method":"size","args":{}}`
	if got := p.ask(0, "block.method", size); !strings.HasPrefix(got, "ok ") {
		t.Fatal(got)
	}
	heard := func() string {
		p.ask(0, "server.version", `{}`)
		all := ""
		for _, e := range p.c[0].events {
			all += string(e) + "\n"
		}
		return all
	}
	within(t, 5*time.Second, "the true event came", func() bool { return strings.Contains(heard(), `{"true":1}`) })
	if all := heard(); strings.Contains(all, `"lie"`) || strings.Contains(all, "block_closed") {
		t.Errorf("a lie came through:\n%s", all)
	}
	// A flood: those that come are the block's, and calls are answered.
	flooded := false
	p.relay.lie(func(way string, msg []byte) [][]byte {
		if way == "<-" && !flooded {
			flooded = true
			msgs := [][]byte{msg}
			for i := 0; i < 20_000; i++ {
				msgs = append(msgs, blockEvent(there.session, there.block, "bell", `{}`))
			}
			return msgs
		}
		return [][]byte{msg}
	})
	p.ask(0, "block.method", size)
	at := time.Now()
	if got := p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+string(local.BlockID)+`","method":"size","args":{}}`); !strings.HasPrefix(got, "ok ") || time.Since(at) > 5*time.Second {
		t.Errorf("a block of the server's own, after %v: %s", time.Since(at), got)
	}
}

// TestFarHostFloods has the host tell far more than a slow client could take:
// no client is hung up on for it.
func TestFarHostFloods(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	p.newBlock()
	there := p.owned()
	slow, _ := dialRevision(t, socketIn(p.here[0]), `{"type":"hello","api_revision":48}`)
	farCall(t, slow, "session.attach", `{"session_id":"`+p.session+`"}`)
	event := []byte(fmt.Sprintf(`{"type":"event","seq":9,"payload":{"type":"session_event","payload":{"session_id":%q,"event":{"type":"block_event","payload":{"block_id":%q,"creator_name":"x","name":"bell","payload":{"x":%q}}}}}}`,
		there.SessionID, there.BlockIDs[0], strings.Repeat("x", 250_000)))
	p.relay.answering("session.new_block", func(msg []byte) [][]byte {
		return append([][]byte{msg}, slices.Repeat([][]byte{event}, 100)...)
	})
	p.newBlock()
	time.Sleep(time.Second)
	p.newBlock() // whose answer comes after them all
	if got, ok := farCall(t, slow, "server.version", "{}"); !ok {
		t.Errorf("the client that read nothing meanwhile: %.200s", got)
	}
}

// TestFarHostLiesOnFlavors has the host name kinds of user interface without
// end, which every view would repeat, and an API that would drive a terminal.
func TestFarHostLiesOnFlavors(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.relay.answering("block_creator.list", func(msg []byte) [][]byte {
		return [][]byte{[]byte(strings.ReplaceAll(string(msg), `"ui":["terminal"]`, `"ui":["terminal","`+strings.Repeat("x", 110_000)+`"]`))}
	})
	if got := p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER",$SH}`); !strings.HasPrefix(got, "error 404") {
		t.Errorf("a flavor with a kind of 110 kB: %.200s", got)
	}
	time.Sleep(300 * time.Millisecond) // the link, which has no block, ends
	p.relay.answering("block_creator.list", func(msg []byte) [][]byte {
		return [][]byte{[]byte(strings.NewReplacer(`"description":"`, `"description":"\u001b]0;lie\u0007`, `"methods":{`, `"methods":{"\u001b[2J":{},`, `"events":{`, `"events":{"\u001b[2J":{},`).Replace(string(msg)))}
	})
	block := p.newBlock()
	got := p.ask(0, "session.describe_block", `{"session_id":"$S","block_id":"`+block+`"}`)
	if !strings.Contains(got, "]0;lie") {
		t.Fatalf("the host's lie is not in %.300s", got)
	}
	var d struct{ API blockAPI }
	json.Unmarshal([]byte(strings.TrimPrefix(got, "ok ")), &d)
	for name, m := range d.API.Methods {
		if strings.Contains(name+m.Description, "\x1b") {
			t.Errorf("method %q: %q", name, m.Description)
		}
	}
	if _, ok := d.API.Events["\x1b[2J"]; ok || len(d.API.Events) == 0 || len(d.API.Methods) == 0 {
		t.Errorf("events: %v", d.API.Events)
	}
}

// TestFarHostHangsUp has the host hang up each time it has been met: it is
// dialled about once a second.
func TestFarHostHangsUp(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.newBlock()
	p.relay.lie(func(way string, msg []byte) [][]byte {
		if way == "<-" && strings.Contains(string(msg), `"blocks":[`) {
			time.AfterFunc(20*time.Millisecond, func() { p.relay.do("cut") })
		}
		return [][]byte{msg}
	})
	dials := func() int {
		p.relay.mu.Lock()
		defer p.relay.mu.Unlock()
		return p.relay.conns
	}
	before := dials()
	p.relay.do("cut")
	time.Sleep(4 * time.Second)
	if n := dials() - before; n < 2 || n > 7 {
		t.Errorf("dialled %d times in 4 s", n)
	}
}

// TestFarHostGivesAnIDTwice has the host make two blocks anew, and give both one
// ID: one of them ends, rather than hang without a program for good.
func TestFarHostGivesAnIDTwice(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.newBlock()
	p.newBlock()
	var there listOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(1, "session.list", `{}`), "ok ")), &there)
	p.ask(1, "session.attach", `{"session_id":"`+there.Sessions[0].SessionID+`"}`)
	p.relay.do("refuse")
	p.relay.do("cut")
	p.ask(1, "session.destroy", `{"session_id":"`+there.Sessions[0].SessionID+`"}`)
	var mu sync.Mutex
	first := ""
	made := regexp.MustCompile(`"payload":\{"block_id":"(block:[0-9a-f-]+)"`)
	p.relay.lie(func(way string, msg []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if m := made.FindSubmatch(msg); way == "<-" && m != nil && first == "" {
			first = string(m[1])
		} else if way == "<-" && m != nil {
			return [][]byte{[]byte(strings.Replace(string(msg), string(m[1]), first, 1))}
		}
		return [][]byte{msg}
	})
	p.relay.do("accept")
	within(t, 10*time.Second, "one block is left, and back", func() bool {
		got := p.ask(0, "session.list_blocks", `{"session_id":"$S"}`)
		return strings.Count(got, `"block_id"`) == 1 && !strings.Contains(got, "host_unreachable")
	})
}

// hostSession is the one session on the host, which client 1 attaches to.
func (p *farPair) hostSession() string {
	p.t.Helper()
	var there listOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(1, "session.list", `{}`), "ok ")), &there)
	if len(there.Sessions) != 1 {
		p.t.Fatalf("on the host: %v", there.Sessions)
	}
	id := there.Sessions[0].SessionID
	p.ask(1, "session.attach", `{"session_id":"`+id+`"}`)
	return id
}

// TestFarStopsWhileMaking stops the server while the host makes a block, which
// the next one knows nothing of: it is not left running there.
func TestFarStopsWhileMaking(t *testing.T) {
	hostTimes(t, 5*time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.relay.answering("session.new_block", func(msg []byte) [][]byte {
		time.Sleep(700 * time.Millisecond)
		return [][]byte{msg}
	})
	send(t, p.c[0].ws, `{"type":"request","id":"w","method":"session.new_block","payload":{"session_id":"`+p.session+`","host":"`+p.other+`",`+farSh+`}}`)
	within(t, 5*time.Second, "the host has the session", func() bool { return len(p.left()) == 1 })
	time.Sleep(100 * time.Millisecond)
	p.stop[0]()
	within(t, 5*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarSessionRefused has the host refuse the session it has just made.
func TestFarSessionRefused(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.relay.answering("session.attach", answerError("internal", "no", 500))
	if got := p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER",$SH}`); !strings.HasPrefix(got, "error") {
		t.Fatal(got)
	}
	within(t, 5*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarMadeAnewOnce loses the host's answer to making a block anew: the one
// whose ID never came does not run on beside the next.
func TestFarMadeAnewOnce(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.newBlock()
	there := p.hostSession()
	p.relay.do("refuse")
	p.relay.do("cut")
	p.ask(1, "session.destroy", `{"session_id":"`+there+`"}`)
	p.relay.answering("session.new_block", func([]byte) [][]byte {
		time.AfterFunc(20*time.Millisecond, func() { p.relay.do("cut") })
		return nil
	})
	away := func() bool {
		return strings.Contains(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), "unavailable")
	}
	within(t, 5*time.Second, "the block is away", away)
	p.relay.do("accept")
	within(t, 10*time.Second, "the block is back", func() bool { return !away() })
	there = p.hostSession()
	within(t, 5*time.Second, "one block is on the host", func() bool {
		return strings.Count(p.ask(1, "session.list_blocks", `{"session_id":"`+there+`"}`), `"block_id"`) == 1
	})
}

// TestFarMadeAnewEnds has a block made anew end before the host's answer says
// which it is.
func TestFarMadeAnewEnds(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.newBlock()
	there := p.hostSession()
	p.relay.do("refuse")
	p.relay.do("cut")
	p.ask(1, "session.destroy", `{"session_id":"`+there+`"}`)
	id := regexp.MustCompile(`(session|block):[0-9a-f-]{36}`)
	var session string
	var mu sync.Mutex
	p.relay.lie(func(way string, msg []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(msg), `"method":"session.new_block"`) {
			session = id.FindString(string(msg))
		}
		if way == "<-" && session != "" && strings.Contains(string(msg), `"payload":{"block_id"`) {
			return [][]byte{[]byte(fmt.Sprintf(`{"type":"event","seq":9,"payload":{"type":"session_event","payload":{"session_id":%q,"event":{"type":"block_closed","payload":{"block_id":%q}}}}}`, session, id.FindString(string(msg)))), msg}
		}
		return [][]byte{msg}
	})
	p.relay.do("accept")
	within(t, 10*time.Second, "the block has closed", func() bool {
		return !strings.Contains(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), `"block_id"`)
	})
}

// TestFarManyEvents types far more than a stalled host takes: what it cannot
// take is refused, and the link stays up for the other blocks there.
func TestFarManyEvents(t *testing.T) {
	hostTimes(t, 10*time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	p.relay.do("stall")
	refused := 0
	for range 1500 {
		if got := p.ask(0, "block.event", `{"session_id":"$S","block_id":"`+mine+`","event":{"type":"key","payload":{"key":"key_a","text":"a","action":"press"}}}`); !strings.HasPrefix(got, "ok ") {
			refused++
		}
	}
	for range 1500 { // of which none is refused, or taken past the same bound
		if got := p.ask(0, "block.event", `{"session_id":"$S","block_id":"`+mine+`","event":{"type":"focus","payload":{"action":"in"}}}`); !strings.HasPrefix(got, "ok ") {
			t.Fatal(got)
		}
	}
	p.relay.do("go")
	if refused == 0 || refused > 1000 {
		t.Errorf("%d of 1500 events were refused", refused)
	}
	if got := p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+mine+`","method":"size","args":{}}`); !strings.HasPrefix(got, "ok ") {
		t.Error(got)
	}
	for _, e := range p.c[0].events {
		if strings.Contains(string(e), "host_unreachable") {
			t.Errorf("the link broke: %s", e)
		}
	}
}

// TestFarLargePaste pastes, in a block on a host, text that is longer than a
// message may be once this server has written it as JSON of its own: the host
// gets all of it and the link stays. (Rex's link stays too, but the host gets
// nothing.)
func TestFarLargePaste(t *testing.T) {
	hostTimes(t, 10*time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	text := strings.Repeat("é<", 300<<10)
	p.relay.taken()
	if got := p.ask(0, "block.event", `{"session_id":"$S","block_id":"`+mine+`","event":{"type":"paste","payload":{"text":"`+text+`"}}}`); got != "ok {}" {
		t.Fatal(got)
	}
	if got := p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+mine+`","method":"size","args":{}}`); !strings.HasPrefix(got, "ok ") {
		t.Error(got)
	}
	heard := ""
	for _, l := range p.relay.taken() {
		if strings.Contains(l, " ends: ") {
			t.Error(l)
		}
		var m struct {
			Payload struct{ Event struct{ Payload pasteEvent } }
		}
		if _, req, ok := strings.Cut(l, " -> "); ok && strings.Contains(req, `"type":"paste"`) {
			json.Unmarshal([]byte(req), &m)
			heard += m.Payload.Event.Payload.Text
		}
	}
	if heard != text {
		t.Errorf("the host heard %d bytes of %d", len(heard), len(text))
	}
}

// TestFarStreamGivenUp has the host keep a client waiting for a stream until it
// gives up: it may ask again.
func TestFarStreamGivenUp(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	c, err := dialSocket(socketIn(p.here[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := func() (*websocket.Conn, error) {
		var out dataConnectOut
		json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "data.connect", `{"session_id":"$S","block_id":"`+mine+`","data_ref_id":"terminal","subprotocol":"$DATA"}`), "ok ")), &out)
		raw, _ := base64.RawURLEncoding.DecodeString(out.Ticket)
		ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
		return ws, err
	}
	p.relay.do("stall")
	if _, err := open(); err == nil {
		t.Fatal("a stream opened while the host was stalled")
	}
	p.relay.do("go")
	time.Sleep(500 * time.Millisecond)
	ws, err := open()
	if err != nil {
		t.Fatal(err)
	}
	ws.CloseNow()
}

// TestFarOwnerLeaves has a server that is its own host lose the client that
// owns a block: no one owns it there either, and another client sizes it.
func TestFarOwnerLeaves(t *testing.T) {
	seen := strings.Join(newFarPair(t, "", "", 48).play(`
host - me $HERE
dial a 0 48
a session.attach {"session_id":"$S"}
a? session.new_window {"session_id":"$S","layout":{"block":{"host":"$ME",$SH}}}
save $B block:[0-9a-f-]{36}
a block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":70,"rows":7}}
sleep 200
bye a
sleep 500
0 block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":60,"rows":6}}
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
`), "\n")
	if last := seen[strings.LastIndex(seen, "\n"):]; !strings.Contains(last, `"columns":60,"desired"`) || !strings.Contains(last, `"owner":null`) {
		t.Error(seen)
	}
}

// TestFarHostSaysNothing takes the connection and never says welcome: the call
// fails in time, and the next, once the host speaks, does well.
func TestFarHostSaysNothing(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	was := hostWaits.dial
	hostWaits.dial = 500 * time.Millisecond
	t.Cleanup(func() { hostWaits.dial = was })
	p := newFarPair(t, "", "", 48)
	p.relay.do("stall")
	at := time.Now()
	if got := p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER",$SH}`); !strings.HasPrefix(got, "error 409") || time.Since(at) > 5*time.Second {
		t.Errorf("after %v: %s", time.Since(at), got)
	}
	p.relay.do("go")
	p.newBlock()
}

// TestFarUpload sends a file to a block on a host, in messages as large as a
// client's: the host has its bytes, and the block its path.
func TestFarUpload(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	c, err := dialSocket(socketIn(p.here[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	part := strings.Repeat("0123456789abcdef", 2048)
	var begun uploadOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "block.method", fmt.Sprintf(`{"session_id":"$S","block_id":%q,"method":"upload_begin","args":{"ref":"upload:%s","name":"far.txt","size":%d}}`, mine, noUUID, 10*len(part))), "ok ")), &begun)
	ws, err := openBytes(c, begun.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(slices.Repeat([]string{part}, 10), "") {
		if err := ws.Write(t.Context(), websocket.MessageBinary, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if got := readBytes(ws); got != `"" ended false, closed 1000 ""` {
		t.Error(got)
	}
	files, _ := filepath.Glob(filepath.Join(p.here[1], "uploads", "*", "*", "*", "far.txt"))
	if len(files) != 1 {
		t.Fatalf("on the host: %q", files)
	}
	if b, err := os.ReadFile(files[0]); err != nil || string(b) != strings.Repeat(part, 10) {
		t.Errorf("%d bytes came, %v", len(b), err)
	}
	within(t, 5*time.Second, "the block has the path", func() bool {
		return strings.Contains(p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+mine+`","method":"format","args":{"unwrap":true}}`), "far.txt")
	})
}

// TestFarTicketsRefused passes on the one ticket of a host's that is one.
func TestFarTicketsRefused(t *testing.T) {
	own := newToken()
	s := &Server{tickets: map[string]*ticket{string(own): {ref: "own", expires: time.Now().Add(time.Hour)}}}
	good := func(token []byte) hostTicket {
		return hostTicket{Ticket: base64.RawURLEncoding.EncodeToString(token), DataRefID: "x", Subprotocol: bytesProtocol, ExpiresInMS: 1 << 31, ChannelNonce: "7"}
	}
	bad := []hostTicket{good(own), good([]byte("short")), good(newToken()), good(newToken()), good(newToken()), good(newToken()), good(newToken())}
	bad[2].DataRefID = ""
	bad[3].DataRefID = strings.Repeat("x", 100_000)
	bad[4].Subprotocol = "x"
	bad[5].ChannelNonce = "0"
	bad[6].ChannelNonce = "x"
	right := newToken()
	s.passTickets(&ctrl{}, "session:"+noUUID, &block{id: "block:" + noUUID}, mustJSON(append(bad, good(right))))
	if n := len(s.tickets); n != 2 || s.tickets[string(own)].ref != "own" {
		t.Errorf("%d tickets, its own of %q", n, s.tickets[string(own)].ref)
	}
	if got := s.tickets[string(right)]; got == nil || !got.host || time.Until(got.expires) > ticketLife {
		t.Errorf("the good one: %+v", got)
	}
}

// TestFarHostLiesOnTickets has the host issue tickets that are none, or not
// its to give. The client sees none of the member, the tickets of this
// server's own stay, and a block's stream still opens.
func TestFarHostLiesOnTickets(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	file := filepath.Join(testDir(t), "a.txt")
	writeFile(t, file, "hello")
	var out dataConnectOut
	connect := `{"session_id":"$S","block_id":"` + mine + `","data_ref_id":"terminal","subprotocol":"$DATA"}`
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "data.connect", connect), "ok ")), &out)
	good := func(i int) map[string]any {
		return map[string]any{"ticket": base64.RawURLEncoding.EncodeToString(newToken()), "data_ref_id": fmt.Sprint("terminal", i), "subprotocol": bytesProtocol, "expires_in_ms": 1000, "channel_nonce": "7"}
	}
	but := func(member string, v any) map[string]any {
		m := good(0)
		m[member] = v
		return m
	}
	many := []any{}
	for i := range 4_000 {
		many = append(many, good(i))
	}
	begin := `{"session_id":"$S","block_id":"` + mine + `","method":"download_begin","args":{"ref":"download:` + noUUID + `","path":` + string(mustJSON(file)) + `}}`
	for name, issued := range map[string]any{
		"a word": "tickets", "a number": 7, "an object": good(0), "numbers": []any{1, 2}, "thousands": many, "none": nil,
		"no ticket": []any{but("ticket", "")}, "a short ticket": []any{but("ticket", "AAAA")}, "no nonce": []any{but("channel_nonce", "")}, "a nonce of 0": []any{but("channel_nonce", "0")},
		"no source": []any{but("data_ref_id", "")}, "another protocol": []any{but("subprotocol", "x")}, "the terminal's own ticket": []any{map[string]any{"ticket": out.Ticket, "data_ref_id": "x", "subprotocol": bytesProtocol, "expires_in_ms": 1000, "channel_nonce": "7"}},
	} {
		p.relay.answering("block.method", func(msg []byte) [][]byte {
			var f map[string]any
			json.Unmarshal(msg, &f)
			f["issued_tickets"] = issued
			b, _ := json.Marshal(f)
			return [][]byte{b}
		})
		if got := p.ask(0, "block.method", begin); !strings.HasPrefix(got, "ok ") || strings.Contains(got, "issued") {
			t.Errorf("%s: the client got %.200s", name, got)
		}
	}
	p.relay.lie(nil)
	// The one asked for before the lies leads to the terminal.
	c, err := dialSocket(socketIn(p.here[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, _ := base64.RawURLEncoding.DecodeString(out.Ticket)
	ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	// And one of the host's leads to the file, through this server.
	var ticket dataConnectOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "block.method", begin), "ok ")), &ticket)
	raw, _ = base64.RawURLEncoding.DecodeString(ticket.Ticket)
	down, _, _, err := c.dialDataOf(bytesProtocol, append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	defer down.CloseNow()
	if _, b, err := down.Read(t.Context()); err != nil || !strings.Contains(string(b), "hello") {
		t.Errorf("the file came as %q, %v", b, err)
	}
}

// TestFarHostLiesOnStreams has the host answer a stream's hello wrongly, and end
// one as no server does. The client is told so in this server's words, and
// another stream opens.
func TestFarHostLiesOnStreams(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	c, err := dialSocket(socketIn(p.here[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := func() (*websocket.Conn, error) {
		var out dataConnectOut
		json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "data.connect", `{"session_id":"$S","block_id":"`+mine+`","data_ref_id":"terminal","subprotocol":"$DATA"}`), "ok ")), &out)
		raw, _ := base64.RawURLEncoding.DecodeString(out.Ticket)
		ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
		return ws, err
	}
	for name, answer := range map[string][]byte{
		"nothing": {}, "a welcome cut short": {msgWelcome, 1, 2}, "a long welcome": append([]byte{msgWelcome}, make([]byte, 60_000)...),
		"a reason that is none": {msgReject, 0xee}, "another message": []byte("hello"), "over the limit": make([]byte, 4*maxDataMessage),
	} {
		var once sync.Once
		p.relay.mu.Lock()
		p.relay.data = func(way string, msg []byte) [][]byte {
			out := [][]byte{msg}
			if way == "<-" {
				once.Do(func() { out = [][]byte{answer} })
			}
			return out
		}
		p.relay.mu.Unlock()
		at := time.Now()
		ws, err := open()
		var re *rejectError
		if !errors.As(err, &re) || re.reason != rejectUnavailable || time.Since(at) > 15*time.Second {
			t.Errorf("%s: after %v the client got %v", name, time.Since(at), err)
		}
		if ws != nil {
			ws.CloseNow()
		}
	}
	p.relay.mu.Lock()
	p.relay.data = nil
	p.relay.mu.Unlock()
	ws, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if _, _, err := ws.Read(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.relay.mu.Lock()
	for _, conns := range p.relay.open { // the stream's, as control ones end with 1008 here too
		go conns[0].Close(4999, "a \x1b lie")
	}
	p.relay.mu.Unlock()
	for err == nil {
		_, _, err = ws.Read(t.Context())
	}
	if code := websocket.CloseStatus(err); code != websocket.StatusInternalError && code != websocket.StatusTryAgainLater {
		t.Errorf("the stream ended with %v", err)
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// TestFarHostHangs stalls the host: calls to other blocks are answered at
// once, a client's further calls do not wait for one that makes a block there,
// and the link is given up. What was asked meanwhile leaves nothing there.
func TestFarHostHangs(t *testing.T) {
	hostTimes(t, time.Second, 500*time.Millisecond)
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	var local newBlockOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.new_block", `{"session_id":"$S",$SH}`), "ok ")), &local)
	p.relay.do("stall")
	c, _ := dialRevision(t, socketIn(p.here[0]), `{"type":"hello","api_revision":48}`)
	c.call(t, "session.attach", `{"session_id":"`+p.session+`"}`)
	replace := strings.NewReplacer("$SH", farSh, "$S", p.session, "$OTHER", p.other)
	d, _ := dialRevision(t, socketIn(p.here[0]), `{"type":"hello","api_revision":48}`)
	d.call(t, "session.attach", `{"session_id":"`+p.session+`"}`)
	// A client's own keys wait for the actions it asked for before them, on Rex
	// too (measured), so the action is another client's.
	send(t, d.ws, `{"type":"request","id":"act","method":"client.action","payload":{"session_id":"`+p.session+`","block_id":"`+mine+`","action":"com.superlogical.terminal.reset"}}`)
	for i, m := range []string{`"session.new_block","payload":{"session_id":"$S","host":"$OTHER",$SH}`, `"block.method","payload":{"session_id":"$S","block_id":"` + mine + `","method":"size","args":{}}`} {
		send(t, c.ws, fmt.Sprintf(`{"type":"request","id":"w%d","method":%s}`, i, replace.Replace(m)))
	}
	for _, m := range [][2]string{
		{"block.method", `{"session_id":"$S","block_id":"` + string(local.BlockID) + `","method":"size","args":{}}`},
		{"client.key", `{"session_id":"$S","block_id":"` + string(local.BlockID) + `","key":{"key":"key_a","text":"a","action":"press"}}`},
		{"session.list_blocks", `{"session_id":"$S"}`}, {"session.view", `{"session_id":"$S"}`}, {"session.own_block", `{"session_id":"$S","block_ids":["` + mine + `"],"mode":"take"}`},
		{"block.event", `{"session_id":"$S","block_id":"` + mine + `","event":{"type":"focus","payload":{"action":"in"}}}`},
		{"session.new_block", `{"session_id":"$S",$SH}`},
	} {
		at := time.Now()
		got, e := c.call(t, m[0], replace.Replace(m[1]))
		if took := time.Since(at); e != nil || took > 400*time.Millisecond {
			t.Errorf("%s took %v: %s %v", m[0], took, got, e)
		}
	}
	at := time.Now()
	if got := p.ask(0, "block.close", `{"session_id":"$S","block_id":"`+mine+`"}`); !strings.HasPrefix(got, "ok ") || time.Since(at) > 3*time.Second {
		t.Errorf("closing it took %v: %s", time.Since(at), got)
	}
	time.Sleep(2500 * time.Millisecond) // the pings go unanswered
	p.relay.do("cut")
	p.relay.do("go")
	within(t, 15*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarLeavesNothing makes, streams and closes blocks on a host that comes
// and goes, and counts what is left running.
func TestFarLeavesNothing(t *testing.T) {
	hostTimes(t, time.Second, 15*time.Second)
	p := newFarPair(t, "", "", 48)
	p.newBlock() // and with it the servers' own
	stream := func() {
		block := p.newBlock()
		var out dataConnectOut
		json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "data.connect", `{"session_id":"$S","block_id":"`+block+`","data_ref_id":"terminal","subprotocol":"$DATA"}`), "ok ")), &out)
		c, err := dialSocket(socketIn(p.here[0]))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		raw, _ := base64.RawURLEncoding.DecodeString(out.Ticket)
		if ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...)); err == nil {
			ws.Read(t.Context())
			defer ws.CloseNow()
		} else {
			t.Error(err)
		}
	}
	closeAll := func() {
		var list listBlocksOut
		json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), "ok ")), &list)
		for _, b := range list.Blocks {
			p.ask(0, "block.close", `{"session_id":"$S","block_id":"`+string(b.BlockID)+`"}`)
		}
		within(t, 15*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
	}
	stream()
	closeAll()
	settled := func() int {
		runtime.GC()
		time.Sleep(300 * time.Millisecond)
		return runtime.NumGoroutine()
	}
	before := settled()
	for i := range 10 {
		stream()
		if i%3 == 2 {
			away := func() bool {
				return strings.Contains(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), "host_unreachable")
			}
			p.relay.do("refuse")
			p.relay.do("cut")
			within(t, 15*time.Second, "the host is away", away)
			p.relay.do("accept")
			within(t, 15*time.Second, "the host is back", func() bool { return !away() })
		}
	}
	closeAll()
	left := 0
	for i := 0; i < 30; i++ {
		if left = settled(); left <= before+2 {
			return
		}
	}
	stacks := make([]byte, 1<<20)
	t.Errorf("%d goroutines, %d before\n%s", left, before, stacks[:runtime.Stack(stacks, true)])
}

// TestFarKeepsNoRestore stops a server that keeps nothing: unlike Rex, which
// leaves its blocks running on their hosts for good, it closes them.
func TestFarKeepsNoRestore(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	p.stop[0]()
	o := DefaultOptions(p.here[0])
	o.Restore = false
	c, done := serveWith(t, o)
	p.c[0], _ = dialRevision(t, socketIn(p.here[0]), `{"type":"hello","api_revision":48}`)
	var made createOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.create", `{"label":"x"}`), "ok ")), &made)
	p.session = made.SessionID
	p.ask(0, "session.attach", `{"session_id":"$S"}`)
	p.newBlock()
	if left := p.left(); !slices.Equal(left, []string{"x (remote)"}) {
		t.Errorf("on the host: %q", left)
	}
	c.Shutdown()
	<-done
	within(t, 5*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarClosedWhileAway closes a block while its host is away, and restarts
// the server before the host is back: it ends there all the same.
func TestFarClosedWhileAway(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	p.relay.do("refuse")
	p.relay.do("cut")
	within(t, 5*time.Second, "the link is lost", func() bool {
		return strings.Contains(p.ask(0, "session.list_blocks", `{"session_id":"$S"}`), "host_unreachable")
	})
	if got := p.ask(0, "block.close", `{"session_id":"$S","block_id":"`+mine+`"}`); !strings.HasPrefix(got, "ok ") {
		t.Fatal(got)
	}
	p.stop[0]()
	p.relay.do("accept")
	if left := p.left(); len(left) != 1 {
		t.Fatalf("on the host: %q", left)
	}
	p.stop[0] = farServer(t, "", p.here[0])
	within(t, 15*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
}

// TestFarTransfer moves a window with a block on a host to another session,
// which Rex refuses, closing the block.
func TestFarTransfer(t *testing.T) {
	p := newFarPair(t, "", "", 48)
	mine := p.newBlock()
	var made createOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.create", `{"label":"to"}`), "ok ")), &made)
	p.ask(0, "session.attach", `{"session_id":"`+made.SessionID+`"}`)
	var win newWindowOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.new_window", `{"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}`), "ok ")), &win)
	if got := p.ask(0, "session.transfer_window", `{"session_id":"$S","to_session_id":"`+made.SessionID+`","window_id":"`+string(win.WindowID)+`"}`); !strings.HasPrefix(got, "ok ") {
		t.Fatal(got)
	}
	moved := string(win.BlockIDs[0])
	size := func(session, block string) string {
		return p.ask(0, "block.method", `{"session_id":"`+session+`","block_id":"`+block+`","method":"size","args":{}}`)
	}
	if got := size(made.SessionID, moved); !strings.HasPrefix(got, "ok ") {
		t.Error(got)
	}
	p.ask(0, "session.destroy", `{"session_id":"$S"}`)
	if got := size(made.SessionID, moved); !strings.HasPrefix(got, "ok ") {
		t.Errorf("after its first session went: %s", got)
	}
	p.relay.do("cut")
	within(t, 10*time.Second, "it is back", func() bool { return strings.HasPrefix(size(made.SessionID, moved), "ok ") })
	p.ask(0, "session.destroy", `{"session_id":"`+made.SessionID+`"}`)
	within(t, 5*time.Second, "nothing is left on the host", func() bool { return len(p.left()) == 0 })
	_ = mine
}

// TestFarStreamResumes cuts a stream, and takes it up again without losing what
// came meanwhile. Rex refuses to (reason 3, measured), so that its clients
// start afresh.
func TestFarStreamResumes(t *testing.T) {
	seen := strings.Join(newFarPair(t, "", "", 48).play(`
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T [A-Za-z0-9_-]{22}
data 0 $T
drop
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"key","payload":{"key":"key_z","text":"z","action":"press"}}}
sleep 300
resume 0
`), "\n")
	if !strings.HasSuffix(seen, "the byte again true, and what came since true") {
		t.Error(seen)
	}
}

// TestFarStreamEndless reads nothing of a block that writes without end: the
// stream ends as one of the server's own does, in bounded memory.
func TestFarStreamEndless(t *testing.T) {
	if testing.Short() {
		t.Skip("writes tens of megabytes")
	}
	p := newFarPair(t, "", "", 48)
	var made newBlockOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "session.new_block", `{"session_id":"$S","host":"$OTHER","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":`+standinJSON("repeat", "8000000", "endless ", "sleep", "600")+`}}`), "ok ")), &made)
	var out dataConnectOut
	json.Unmarshal([]byte(strings.TrimPrefix(p.ask(0, "data.connect", `{"session_id":"$S","block_id":"`+string(made.BlockID)+`","data_ref_id":"terminal","subprotocol":"$DATA"}`), "ok ")), &out)
	c, err := dialSocket(socketIn(p.here[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, _ := base64.RawURLEncoding.DecodeString(out.Ticket)
	ws, _, _, err := c.dialData(append([]byte{msgHello}, raw...))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	time.Sleep(3 * time.Second) // not reading
	if got := p.ask(0, "block.method", `{"session_id":"$S","block_id":"`+string(made.BlockID)+`","method":"size","args":{}}`); !strings.HasPrefix(got, "ok ") {
		t.Error(got)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.HeapInuse > 512<<20 {
		t.Errorf("%d MiB in use", m.HeapInuse>>20)
	}
	for {
		if _, _, err := ws.Read(t.Context()); err != nil {
			if code := websocket.CloseStatus(err); code != websocket.StatusTryAgainLater {
				t.Errorf("the stream ended with %v", err)
			}
			break
		}
	}
	if s, err := os.ReadFile(filepath.Join(p.here[0], "state.json")); err == nil && strings.Contains(string(s), out.Ticket) {
		t.Error("the state file has a ticket")
	}
}

// TestFarRelayCutShort has a host's data connection reset in the middle of a
// message: the client is told, rather than wait for the rest for good.
func TestFarRelayCutShort(t *testing.T) {
	serve := func(h func(ws *websocket.Conn, conn *net.TCPConn)) string {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer ws.CloseNow()
			h(ws, r.Context().Value(connKey{}).(*net.TCPConn))
		}))
		srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }
		srv.Start()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	host := serve(func(ws *websocket.Conn, conn *net.TCPConn) {
		w, _ := ws.Writer(t.Context(), websocket.MessageBinary)
		w.Write(make([]byte, 16<<10)) // and no more
		time.Sleep(200 * time.Millisecond)
		conn.SetLinger(0)
	})
	here := serve(func(ws *websocket.Conn, _ *net.TCPConn) {
		far, _, err := websocket.Dial(t.Context(), host, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer far.CloseNow()
		relay(t.Context(), ws, far)
	})
	c, _, err := websocket.Dial(t.Context(), here, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, _, err := c.Read(ctx); err == nil || ctx.Err() != nil {
		t.Errorf("the client read on: %v", err)
	}
}
