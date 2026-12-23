//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

// TestPluginBlockIsNeverLost has a server start again and again while the
// plugin of one of its blocks is broken in every way at hand, and checks
// that the block stays with its last good state until the plugin works.
func TestPluginBlockIsNeverLost(t *testing.T) {
	// given
	// ... a block whose plugin saved its state, which its options don't have
	testHome(t)
	h := newBlockHost(t, "")
	h.block("page", `{"state":"new","of":[1]}`, true)
	h.method(0, "set", `{"state":"good"}`)
	restartProbe(h)
	h.settle()
	gone := strings.Replace(h.lua(), filepath.Join(sshDir, "blocks"), "/no/such/program", 1)

	// when
	// ... the server starts with the plugin gone, missing, refusing,
	// without the block's kind, failing the block, crashing on it, and then
	// failing to save what it can't read, or too much
	h.method(0, "set", `{"state":"lost at the crash"}`)
	var reasons []string
	for _, start := range []struct{ lua, orders string }{
		{"", `{}`},
		{gone, `{}`},
		{h.lua(), `{"hello":{"lines":["{\"type\":\"bye\",\"reason\":\"no\"}"]}}`},
		{h.lua(), `{"hello":{"lines":["{\"type\":\"welcome\",\"creators\":[]}"]}}`},
		{h.lua(), `{"block.restore":{"lines":["{\"type\":\"reply\",\"id\":$ID,\"error\":{\"code\":\"not_restorable\"}}"]},"block.snapshot":"huge"}`},
		{h.lua(), `{"block.restore":"exit"}`},
		{h.lua(), `{"block.snapshot":"huge"}`},
		{h.lua(), `{"block.snapshot":{"lines":[]}}`},
	} {
		h.order("block.snapshot", `{"lines":["{\"type\":\"reply\",\"id\":$ID,\"error\":{}}"]}`)
		h.conf(start.lua)
		h.stop()
		writeFile(t, filepath.Join(h.dir, "log.orders"), start.orders)
		h.start()
		h.attach()
		time.Sleep(700 * time.Millisecond) // a crashing plugin never settles
		var list listBlocksOut
		res, _ := h.c.call(t, "session.list_blocks", `{"session_id":"`+h.session+`"}`)
		json.Unmarshal(res, &list)
		for _, b := range list.Blocks {
			reasons = append(reasons, fmt.Sprintf("%s %+v", b.Placement, b.Availability))
		}
	}
	h.stop()
	h.order()
	h.start()
	h.attach()
	h.settle()

	// then
	// ... the block was there each time, saying why it can't be used, and
	// has its state at last
	missing := `placed &{State:unavailable Reason:creator_missing Message:the block waits for creator com.example.probe of owner "probe" to be registered`
	want := []string{missing, missing, missing, missing, "placed &{State:unavailable Reason:state_incompatible", "placed &{State:unavailable Reason:plugin_crashed", "placed <nil>", "placed <nil>"}
	if len(reasons) != len(want) {
		t.Fatalf("the blocks were %q, want %d", reasons, len(want))
	}
	for i := range want {
		if !strings.HasPrefix(reasons[i], want[i]) {
			t.Errorf("at start %d the block was %s, want %s", i, reasons[i], want[i])
		}
	}
	if got := h.method(0, "get", `{}`); got != `{"state":"good"}` {
		t.Errorf("the block's state is %s, want good", got)
	}
}

// TestPluginBlocksWaitForNoOne checks that while a plugin hangs with a call
// unanswered and its pipes full, the server answers everybody else, and
// that closing the plugin's block takes no longer than Rex gives it.
func TestPluginBlocksWaitForNoOne(t *testing.T) {
	// given
	// ... two blocks of a plugin that hangs as it saves one, with a call of
	// that one waiting
	testHome(t)
	h := newBlockHost(t, "")
	h.block("page", `{"state":"a"}`, true)
	h.block("page", `{"state":"b"}`, true)
	h.settle()
	h.order("block.snapshot", `"hang"`)
	h.says(0, `{"type":"block.action","block_id":"$BLOCK","seq":1,"action":{"type":"checkpoint"}}`, replyLine)
	time.Sleep(pluginSaveDelay + 200*time.Millisecond)
	caller, _ := dialRevision(t, socketIn(h.dir), `{"type":"hello","api_revision":44}`)
	caller.call(t, "session.attach", `{"session_id":"`+h.session+`"}`)
	answered := make(chan string, 1)
	go func() {
		defer close(answered) // also when the call gives up, which ends this goroutine
		_, err := caller.call(t, "block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"order"}`, h.session, h.at(0)))
		answered <- fmt.Sprint(err != nil && err.Code == CodeBlockUnavailable)
	}()
	time.Sleep(200 * time.Millisecond)

	// when
	// ... a client types more than the pipe holds, asks for this and that,
	// and closes the block
	began := time.Now()
	for range 40 {
		h.ask("block.event", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"event":{"type":"paste","payload":{"text":%q}}}`, h.session, h.at(0), strings.Repeat("x", 10000)))
	}
	list := h.ask("block_creator.list", `{}`)
	shell := h.ask("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.superlogical.terminal.shell"}`)
	h.listed()
	took := time.Since(began)
	h.close(0)
	closed := time.Since(began)

	// then
	// ... all was answered at once, but for the close, which waited its 3 s
	// and ended the call
	if !strings.Contains(list, "com.example.probe") || !strings.Contains(shell, "block_id") || took > 2*time.Second {
		t.Errorf("after %s the creators are %s and a shell %s", took, list, shell)
	}
	if closed-took > 4*time.Second {
		t.Errorf("the close took %s, want 3 s", closed-took)
	}
	if got := <-answered; got != "true" {
		t.Errorf("the call that waited failed as unavailable: %s", got)
	}
}

// TestPluginBlocksUnderChaos has clients make, call, move, close and undo a
// plugin's blocks at random, all at once, while the plugin crashes, floods,
// fails and lies, and its entry comes and goes. Run it with -race.
func TestPluginBlocksUnderChaos(t *testing.T) {
	// given
	// ... a server with the plugin, whose crashes are retried at once
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	testHome(t)
	started := make(chan *Server, 1)
	serving = func(s *Server) {
		s.supervisor.times.backoff = time.Millisecond
		started <- s
	}
	t.Cleanup(func() { serving = nil })
	h := newBlockHost(t, "")
	srv := <-started
	flood := strings.Repeat(`"{\"type\":\"block.action\",\"block_id\":\"$BLOCK\",\"seq\":1,\"action\":{\"type\":\"event\",\"payload\":{\"name\":\"changed\"}}}",`, 300)

	// when
	// ... for a few seconds all of it happens at once
	var wg sync.WaitGroup
	until := time.Now().Add(6 * time.Second)
	for n := range 5 {
		c, _ := dialRevision(t, socketIn(h.dir), `{"type":"hello","api_revision":44}`)
		c.call(t, "session.attach", `{"session_id":"`+h.session+`"}`)
		r := rand.New(rand.NewPCG(seed, uint64(n)))
		wg.Go(func() {
			for time.Now().Before(until) {
				var list listBlocksOut
				res, _ := c.call(t, "session.list_blocks", `{"session_id":"`+h.session+`"}`)
				json.Unmarshal(res, &list)
				id := "block:00000000-0000-7000-8000-000000000000"
				if len(list.Blocks) > 0 {
					id = string(list.Blocks[r.IntN(len(list.Blocks))].BlockID)
				}
				of := fmt.Sprintf(`{"session_id":%q,"block_id":%q`, h.session, id)
				asks := [][2]string{
					{"session.new_block", `{"session_id":"` + h.session + `","flavor":"com.example.probe.page","options":{"state":"x"}}`},
					{"session.new_window", `{"session_id":"` + h.session + `","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.example.probe.page"}},"after":{"block":{"flavor":"com.example.probe.screen"}}}}}`},
					{"block.method", of + `,"method":"get"}`},
					{"block.method", of + `,"method":"set","args":{"state":"y"}}`},
					{"block.method", of + `,"method":"say","args":{"lines":[` + flood + `"{\"type\":\"reply\",\"id\":$ID}"]}}`},
					{"block.method", of + `,"method":"say","args":{"lines":["{\"type\":\"block.fault\",\"block_id\":\"$BLOCK\"}","{\"type\":\"reply\",\"id\":$ID}"]}}`},
					{"block.method", of + `,"method":"say","args":{"lines":["{\"type\":\"block.action\",\"block_id\":\"$BLOCK\",\"seq\":1,\"action\":{\"type\":\"close\"}}","{\"type\":\"reply\",\"id\":$ID}"]}}`},
					{"block.method", of + `,"method":"say","args":{"lines":["{\"type\":\"block.action\",\"block_id\":\"$BLOCK\",\"seq\":1,\"action\":{\"type\":\"checkpoint\"}}","junk","{\"type\":\"reply\",\"id\":$ID}"]}}`},
					{"block.method", of + `,"method":"say","args":{"lines":[],"then":"exit"}}`},
					{"block.method", of + `,"method":"resize","args":{"columns":40,"rows":7}}`},
					{"block.method", of + `,"method":"print","args":{"raw":true,"data":"\u001b[?1049hx\u001b[6n\u001b]2;t\u0007"}}`},
					{"block.method", of + `,"method":"print","args":{"end":"\"count\":$COUNT,\"message\":\"no\""}}`},
					{"block.method", of + `,"method":"print","args":{"end":"\"count\":$COUNT,\"terminal_result\":\"done\""}}`},
					{"block.method", of + `,"method":"write","args":{"data":"typed"}}`},
					{"block.method", of + `,"method":"reset"}`},
					{"block.close", of + `}`},
					{"block.close", of + `,"undoable_for_secs":1}`},
					{"client.undo_close", `{}`},
					{"session.detach_block", of + `}`},
					{"server.plugin_restart", `{"name":"probe"}`},
				}
				ask := asks[r.IntN(len(asks))]
				if len(list.Blocks) < 8 {
					ask = asks[r.IntN(2)]
				}
				c.call(t, ask[0], ask[1])
			}
		})
	}
	wg.Go(func() {
		for i := 0; time.Now().Before(until); i++ {
			h.conf([]string{"", h.lua()}[i%2])
			srv.loadConfig()
			time.Sleep(300 * time.Millisecond)
		}
	})
	wg.Wait()
	h.conf(h.lua())
	srv.loadConfig()
	time.Sleep(1200 * time.Millisecond) // for the closes to undo
	restartProbe(h)
	h.settle()

	// then
	// ... every block left works, and the server knows of no other
	var list listBlocksOut
	res, _ := h.c.call(t, "session.list_blocks", `{"session_id":"`+h.session+`"}`)
	json.Unmarshal(res, &list)
	if len(list.Blocks) == 0 {
		t.Error("no block is left to check")
	}
	for _, b := range list.Blocks {
		if got := h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"get"}`, h.session, b.BlockID)); !strings.HasPrefix(got, `{"state":`) {
			t.Errorf("block %s answers %s", b.BlockID, got)
		}
	}
	srv.mu.Lock()
	blocks, live := len(srv.blocks), len(srv.pluginBlocks)
	srv.mu.Unlock()
	saved, _ := os.ReadDir(filepath.Join(h.dir, "blocks"))
	if blocks != len(list.Blocks) || live != blocks || len(saved) > blocks {
		t.Errorf("the session has %d blocks, the server %d, its plugin %d and the disk %d", len(list.Blocks), blocks, live, len(saved))
	}
	// ... and the server stops in good time
	began := time.Now()
	h.stop()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the server took %s to stop", took)
	}
}

// TestPluginSchemasThatHurt checks that what a plugin's schemas and a
// block's options may hold ends neither the server nor its saves.
func TestPluginSchemasThatHurt(t *testing.T) {
	// given
	// ... a plugin with a schema that checking never ends for, and one with
	// a schema that can't be written again
	testHome(t)
	h := newBlockHost(t, "")
	creator := func(name, schemas string) string {
		return `{"name":"` + name + `","title":"T","description":"D","flavors":[{"name":"page","title":"P","description":"D"}],"api":{"methods":{"get":{"description":"D",` + schemas + `}}}}`
	}
	line, _ := json.Marshal(`{"type":"welcome","api_revision":44,"version":"v1","creators":[` +
		creator("com.example.probe", `"input_schema":{"$ref":"#"}`) + `,` +
		creator("com.example.in", `"input_schema":{"$defs":{},"definitions":{}}`) + `,` +
		creator("com.example.out", `"output_schema":{"$defs":{},"definitions":{}}`) + `]}`)
	h.order("hello", `{"lines":[`+string(line)+`]}`)
	restartProbe(h)
	h.settle()

	// when
	// ... the method is called, all is listed, and a block is made whose
	// options are as deep as JSON goes
	h.block("page", `{"state":"kept"}`, true)
	got := h.method(0, "get", `{"any":1}`)
	help := h.ask("help.all", `{}`)
	deep := h.ask("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.example.probe.page","options":`+strings.Repeat("[", 9997)+strings.Repeat("]", 9997)+`}`)
	h.stop()
	saved, err := os.ReadFile(filepath.Join(h.dir, "state.json"))

	// then
	// ... the first works, the others are left out, and the sessions are saved
	if got != `{"state":"kept"}` {
		t.Errorf("the method answered %s", got)
	}
	if !strings.Contains(help, "com.example.probe") || strings.Contains(help, "com.example.in") || strings.Contains(help, "com.example.out") {
		t.Errorf("the help is %.300s, want com.example.probe alone of the plugin's", help)
	}
	if !strings.HasPrefix(deep, "error 400") {
		t.Errorf("the deep options were answered %.200s, want a bad request", deep)
	}
	if err != nil || !strings.Contains(string(saved), h.at(0)) {
		t.Errorf("the block was not saved: %v %.300s", err, saved)
	}
}

// TestEndless checks which schemas are taken as ones that checking a value
// against might never end for.
func TestEndless(t *testing.T) {
	double := `{"$ref":"#/$defs/a0","$defs":{`
	for i := range 40 {
		double += fmt.Sprintf(`"a%d":{"anyOf":[{"$ref":"#/$defs/a%d"},{"$ref":"#/$defs/a%d"}]},`, i, i+1, i+1)
	}
	double += `"a40":{}}}`
	for schema, want := range map[string]bool{
		`{"$ref":"#"}`:                true,
		`{"allOf":[{"$ref":"#"}]}`:    true,
		`{"$dynamicRef":"#"}`:         true,
		`{"$ref":"#a","$anchor":"a"}`: true,
		`{"properties":{"a":{"$ref":"#/properties/b"},"b":{"not":{"$ref":"#/properties/a"}}}}`: true,
		double: true,
		`{"type":"object","properties":{"next":{"$ref":"#"}}}`:                                                      false,
		`{"$ref":"#/$defs/tree","$defs":{"tree":{"type":"object","additionalProperties":{"$ref":"#/$defs/tree"}}}}`: false,
		`{"anyOf":[{"$ref":"#/$defs/a~1b"},{"type":"null"}],"$defs":{"a/b":{"items":{"$ref":"#"}}}}`:                false,
	} {
		// given
		// ... a schema
		s := new(jsonschema.Schema)
		if err := json.Unmarshal([]byte(schema), s); err != nil {
			t.Fatal(err)
		}

		// when
		// ... it is looked through
		got := endless(s)

		// then
		// ... it is told from one that ends
		if got != want {
			t.Errorf("endless(%.100s) = %t, want %t", schema, got, want)
		}
	}
}

// TestSnapshotsThatCannotBeUsed checks that a pipe put in the place of a
// file is not read, and that a new snapshot leaves none before it behind.
func TestSnapshotsThatCannotBeUsed(t *testing.T) {
	// given
	// ... a block with two snapshots, as a server killed between two steps
	// leaves it, and a plugin's directory with a pipe that has a writer
	from, dir := testDir(t), testDir(t)
	for _, n := range []string{"4", "5"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(from, "state"), "good")
	pipe := filepath.Join(from, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := os.OpenFile(pipe, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	// when
	// ... it is kept, then the pipe in its place, then without the pipe
	bad := keepSnapshot(from, dir)
	piped := keepSnapshot(pipe, dir)
	after := glob(t, dir)
	os.Remove(pipe)
	good := keepSnapshot(from, dir)

	// then
	// ... the first two fail and change nothing, and the last alone is left
	if bad == nil || piped == nil || strings.Join(after, " ") != "4 5" {
		t.Errorf("with a pipe: %v, as a pipe: %v, and %v is there", bad, piped, after)
	}
	if left := glob(t, dir); good != nil || strings.Join(left, " ") != "6" {
		t.Errorf("without: %v, and %v is there", good, left)
	}
}

// glob is the names in dir, in order.
func glob(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// TestDamagedStateIsSetAside checks that a state file that can't be read
// costs neither itself nor the snapshots of the blocks it named.
func TestDamagedStateIsSetAside(t *testing.T) {
	// given
	// ... a stopped server with a block's snapshot, its state file cut short
	testHome(t)
	h := newBlockHost(t, "")
	h.block("page", `{"state":"good"}`, true)
	restartProbe(h)
	h.settle()
	h.stop()
	state := filepath.Join(h.dir, "state.json")
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, state, string(b[:len(b)/2]))

	// when
	// ... it starts twice
	h.start()
	h.stop()
	h.start()
	h.stop()

	// then
	// ... both are there
	if cut, err := os.ReadFile(state + ".bad"); err != nil || string(cut) != string(b[:len(b)/2]) {
		t.Errorf("the state set aside is %.100q, %v", cut, err)
	}
	if left := glob(t, filepath.Join(h.dir, "blocks.bad", strings.TrimPrefix(h.at(0), "block:"))); len(left) != 1 {
		t.Errorf("the snapshots set aside are %v, want one", left)
	}
}
