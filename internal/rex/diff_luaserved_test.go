//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// luaPage is a module with blocks that keep state, %s its version. What its
// callbacks print, the server logs.
const luaPage = `local lib = require("lib")
local V = %q
local json = rex.json.encode
rex.block_type{name="com.example.probe.page", title="Page", description="A page", options={k="string?"},
  create=function(self) print("create", V, lib.v, self.options.k, json(self.state)) self.state.n = self.state.n or 0 end,
  close=function(self) print("close", V, self.options.k) end,
  draw=function(self, f) f:print(1, 1, "n=" .. self.state.n) end,
  keys={j=function(self) self.state.n = self.state.n + 1 end},
  events={changed={n="number"}},
  methods={
    inc={run=function(self) self.state.n = self.state.n + 1 self:emit("changed", {n=self.state.n}) return self.state.n end, title="Increment"},
    get=function(self) return {v=V, lib=lib.v, state=self.state, options=self.options, settings=rex.plugin_settings} end,
    show=function(self, args, ctx) return {args=args, client=ctx.client_id ~= nil} end,
    bad=function(self) self.state.f = print end,
    loop=function() while true do end end,
    flood=function(self) for i = 1, 3000 do self:emit("changed", {n=i}) end return "flooded" end,
    leave=function(self) self:close() return "left" end,
    run={args={code="string", id="string?", far="string?", sid="string?"}, run=function(self, a)
      local f, why = loadstring("local self, id, far, sid = ... " .. a.code)
      if not f then return nil, why end
      local r, e = f(self, a.id, a.far, a.sid)
      return {r=r, e=e}
    end}}}
`

const luaProbe = "rex.plugin{ name = \"probe\", module = \"m\" }\n"

// newLuaHost starts a server, Rex's or GoRex's program, that runs luaPage.
func newLuaHost(t *testing.T, bin string) *blockHost {
	h := &blockHost{t: t, rex: bin, dir: testDir(t), names: map[string]string{}, seq: map[string]float64{}}
	h.put("m.lua", fmt.Sprintf(luaPage, "v1"))
	h.put("lib.lua", `return {v="l1"}`)
	h.conf(luaProbe)
	h.start()
	h.session = h.make("session.create", `{"label":"one"}`, "session_id")
	h.attach()
	h.settle()
	return h
}

func (h *blockHost) put(name, text string) { writeFile(h.t, filepath.Join(h.dir, name), text) }

// logged are the lines the server logged of the plugin since the last time:
// what it printed, and the warnings of its callbacks. Blocks come back in any
// order, so they are sorted.
func (h *blockHost) logged() string {
	b, err := os.ReadFile(filepath.Join(h.dir, "rex.log"))
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(b[h.read:]), "\n") {
		// Rex tells of the module's connection as well.
		if m := luaSaid.FindStringSubmatch(line); m != nil && !strings.HasPrefix(m[1], "level=INFO") {
			said := strings.ReplaceAll(strings.ReplaceAll(m[1], `\t`, " "), h.dir, "$D")
			out = append(out, h.named(strings.Join(strings.Fields(said), " ")))
		}
	}
	h.read = len(b)
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// luaSaid is a line of a plugin's in the server's log.
var luaSaid = regexp.MustCompile(`INFO +(.*?)(?: command="[^"]*")?(?: component=\S+)? plugin=\S+ stream=`)

// edit writes files, and has the server read its configuration again; it
// returns what a block then says, and what the log says of it.
func (h *blockHost) edit(files ...string) string {
	for i := 0; i < len(files); i += 2 {
		h.put(files[i], files[i+1])
	}
	h.ask("server.config_reload", `{}`)
	out := h.settle()
	return out + "\n" + h.method(0, "get", `{}`) + "\n" + h.method(1, "get", `{}`)
}

// lua runs code in the first block, where id is the second's, far a block of
// another session and sid the first's session.
func (h *blockHost) lua1(far, code string) string {
	args, _ := json.Marshal(map[string]string{"code": code, "id": h.at(1), "far": far, "sid": h.session})
	return code + ": " + requestNumber.ReplaceAllString(h.method(0, "run", string(args)), "control-N")
}

var requestNumber = regexp.MustCompile(`control-\d+`)

// plugin is the process ID of the module's process.
func (h *blockHost) plugin() int {
	res, _ := h.c.call(h.t, "server.status", `{}`)
	var status struct {
		Plugins []struct {
			PID int `json:"pid"`
		} `json:"plugins"`
	}
	json.Unmarshal(res, &status)
	if len(status.Plugins) != 1 || status.Plugins[0].PID == 0 {
		h.t.Fatalf("no plugin runs: %s", res)
	}
	return status.Plugins[0].PID
}

// check is what rex config check says of the configuration.
func (h *blockHost) check() string {
	cmd := exec.Command(h.rex, "config", "check", filepath.Join(h.dir, "init.lua"))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.CombinedOutput()
	return fmt.Sprintf("%s(%v)", strings.ReplaceAll(string(out), h.dir, "$D"), err)
}

// luaServedSteps are the steps, with calls of rex.call, own, that Rex refuses.
func luaServedSteps(own []string) []blockStep {
	both := func(h *blockHost) string { return h.method(0, "get", `{}`) + "\n" + h.method(1, "get", `{}`) }
	steps := []blockStep{
		{"makes blocks", func(h *blockHost) string {
			return h.named(h.block("page", `{"k":"a"}`, true)) + h.named(h.block("page", `{}`, true)) + h.settle()
		}},
		{"refuses options", func(h *blockHost) string {
			return h.ask("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.example.probe.page","options":{"k":5}}`) + h.ask("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.example.probe.nosuch"}`)
		}},
		{"methods", func(h *blockHost) string {
			return strings.Join([]string{h.method(0, "inc", `{}`), h.method(0, "inc", `{}`), h.method(1, "inc", `{}`), both(h), h.method(0, "nosuch", `{}`), h.method(0, "run", `{}`), h.method(0, "show", `{"x":[1,{"y":null}]}`), h.method(0, "run", `{"code":"return 1","more":2}`)}, "\n")
		}},
		{"keys and drawing", func(h *blockHost) string {
			h.method(0, "resize", `{"columns":20,"rows":3}`)
			h.settle()
			h.method(0, "input", `{"parts":[{"text":"j"},{"key":"j"}]}`)
			h.settle()
			out := both(h) + h.method(0, "format", `{}`)
			if !strings.Contains(out, "n=4") {
				h.t.Errorf("two keys after two calls drew %s", out)
			}
			return out
		}},
		{"config check", (*blockHost).check},
		{"reloads nothing new", func(h *blockHost) string {
			pid := h.plugin()
			out := h.edit()
			return fmt.Sprint(out, h.plugin() == pid)
		}},
		{"reloads a changed module", func(h *blockHost) string { return h.edit("m.lua", fmt.Sprintf(luaPage, "v2")) }},
		{"reloads a changed file it requires", func(h *blockHost) string { return h.edit("lib.lua", `return {v="l2"}`) }},
		{"does not parse", func(h *blockHost) string { return h.edit("m.lua", `rex.block_type{`) + h.check() }},
		{"a file beside it does not parse", func(h *blockHost) string {
			return h.edit("m.lua", fmt.Sprintf(luaPage, "v3"), "other.lua", "x x") + h.check()
		}},
		{"parses again", func(h *blockHost) string { return h.edit("other.lua", "print(1)") }},
		{"fails as it loads", func(h *blockHost) string { return h.edit("m.lua", `error("boom")`) }},
		{"dies as it loads", func(h *blockHost) string { return h.edit("m.lua", `rex.exec{"sh", "-c", "kill -9 $PPID"}`) }},
		{"loads again", func(h *blockHost) string { return h.edit("m.lua", fmt.Sprintf(luaPage, "v4")) }},
		{"offers other types", func(h *blockHost) string {
			return h.edit("m.lua", `rex.block_type{name="com.example.probe.other", title="T"}`)
		}},
		{"offers it again, once restarted", func(h *blockHost) string {
			out := h.edit("m.lua", fmt.Sprintf(luaPage, "v5"))
			restartProbe(h)
			return out + h.settle() + both(h)
		}},
		{"the module is gone", func(h *blockHost) string {
			if err := os.Remove(filepath.Join(h.dir, "m.lua")); err != nil {
				h.t.Fatal(err)
			}
			return h.edit() + h.check()
		}},
		{"the module is a directory's init.lua", func(h *blockHost) string {
			return h.edit("m/init.lua", fmt.Sprintf(luaPage, "v6")) + h.check()
		}},
		{"other settings", func(h *blockHost) string {
			h.conf(`rex.plugin{ name = "probe", module = "m", settings = { a = { 1, "x" } } }`)
			return h.edit()
		}},
		{"reloads while callbacks wait", func(h *blockHost) string {
			out := h.method(0, "run", `{"code":"self:after(0, function() rex.sleep(60) print('slept') end) return 1"}`)
			out += h.method(1, "run", `{"code":"self:after(0, function() while true do end end) return 1"}`)
			return out + h.edit("m/init.lua", fmt.Sprintf(luaPage, "v6b"))
		}},
		{"disabled", func(h *blockHost) string {
			h.conf(`rex.plugin{ name = "probe", module = "m", enabled = false }`)
			return h.edit()
		}},
		{"enabled", func(h *blockHost) string { h.conf(luaProbe); return h.edit() }},
		{"killed", func(h *blockHost) string {
			// Its state as it was at the last restart, in both: GoRex saves it
			// 2 seconds after a change as well.
			syscall.Kill(h.plugin(), syscall.SIGKILL)
			return h.settle() + both(h)
		}},
		{"state that cannot be saved", func(h *blockHost) string {
			out := h.method(1, "bad", `{}`)
			restartProbe(h)
			return out + h.settle() + both(h)
		}},
		{"a loop", func(h *blockHost) string {
			out := h.method(0, "loop", `{}`)
			return out + "\n" + h.method(1, "get", `{}`) + "\n" + h.method(0, "get", `{}`)
		}},
		{"a flood", func(h *blockHost) string { return h.method(0, "flood", `{}`) + h.method(1, "get", `{}`) }},
		{"the server starts again", func(h *blockHost) string {
			h.method(1, "inc", `{}`)
			h.again()
			return h.settle() + both(h)
		}},
		{"undoes a close", func(h *blockHost) string {
			id := h.at(0)
			h.method(0, "inc", `{}`)
			out := h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"undoable_for_secs":30}`, h.session, id)) + h.settle()
			out += h.ask("client.undo_close", `{}`) + h.settle()
			return out + both(h)
		}},
		{"undoes a close after a restart", func(h *blockHost) string {
			id := h.at(0)
			h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"undoable_for_secs":30}`, h.session, id))
			restartProbe(h)
			out := h.settle() + h.ask("client.undo_close", `{}`) + h.settle()
			return out + both(h)
		}},
		{"what a block may reach", func(h *blockHost) string {
			two := h.make("session.create", `{"label":"two"}`, "session_id")
			h.c.call(h.t, "session.attach", `{"session_id":"`+two+`"}`)
			far := h.make("session.new_window", `{"session_id":"`+two+`","layout":{"block":{"flavor":"com.example.probe.page"}}}`, "block_ids")
			out := ""
			for _, name := range []string{"attach", "attach_all", "bootstrap", "create", "destroy", "detach", "list", "move", "transfer_window", "nosuch", "own_block", "disown_block", "focus_window", "set_label", "new_split", "describe_block", "list_blocks"} {
				out += h.lua1(far, fmt.Sprintf(`local r, e = rex.session.%s{} return r and "done", e`, name)) + "\n"
			}
			for _, code := range []string{
				`return rex.session.describe_block{block_id=far}`, `return rex.session.set_label{label="two", session_id="session:00000000-0000-7000-8000-000000000000"}`,
				`return rex.block(id):inc{}`, `return rex.block(id):call("show", {x=1, y=2}).args`, `return rex.block(id):nosuch{}`, `return rex.block(self.id):inc{}`,
				`return rex.block(id):close{}`, `return rex.block(id):event{type="paste", text="x"}`, `return rex.block():close{}`,
				`return rex.block(far)`, `return rex.block("page", {session="two"})`, `return rex.block("nosuch")`,
				`return rex.block.call("com.example.probe", "inc", {block_id=id})`, `return rex.block.call("com.example.probe", "inc", {block_id=far})`,
				`return rex.block.call("com.example.q", "inc", {block_id=id})`, `return rex.block.call("server", "stop", {block_id=id})`, `return rex.block(id, "server"):stop{}`, `return rex.block.call("client", "list", {block_id=id})`,
				`return rex.block.call("com.example.probe", "inc", {block_id="nope"})`,
				`return rex.block.call("com.example.probe", "inc", {block_id=self.id})`, `return rex.block.call("com.example.probe", "inc")`,
				`return rex.client.list{}`, `return rex.client.perform{action="x", client_id="client:x"}`,
				`return rex.call("server.nosuch", {})`, `local r, e = rex.call("session.list", {}) return #r.sessions, e`,
			} {
				out += h.lua1(far, code) + "\n"
			}
			for _, code := range own {
				out += h.lua1(far, `local r, e = `+code+` return r == nil, e:match("code=conflict") ~= nil`) + "\n"
			}
			return out + h.ask("session.destroy", `{"session_id":"`+two+`"}`)
		}},
		{"a file that listens", func(h *blockHost) string {
			out := h.edit("m/init.lua", fmt.Sprintf(luaPage, "v7")+`
rex.on("block_created", function(ctx, ev) print("made", ctx.origin, ctx.session_id == ev.session_id, ev.flavor, #rex.session.list{}.sessions) end)
rex.on("com.example.probe.changed", function(ctx, ev) print("changed", ctx.block_id == ev.block_id, ev.n) error("oh") end)`)
			time.Sleep(time.Second) // until it listens
			newProbe(h)
			h.method(0, "inc", `{}`)
			h.settle()
			return out
		}},
		{"leaves", func(h *blockHost) string {
			id := h.at(0)
			// Rex says now and then that the plugin crashed: the block may be
			// gone before its answer.
			h.method(0, "leave", `{}`)
			h.gone(id)
			return h.settle() + h.method(0, "get", `{}`)
		}},
		{"removed", func(h *blockHost) string { h.conf(""); return h.edit() }},
	}
	return steps
}

// luaVersion is a program's version, and how each server starts a module.
var luaVersion = regexp.MustCompile(`"version":"[^"]*",?|"(program|command|args)":(\[[^]]*\]|"[^"]*"),?`)

// TestLuaBlocksServedLikeRex takes a throwaway Rex and a GoRex server through
// the same steps with the same Lua module: its methods and what it draws,
// each way its files and its entry change, a crash, a server's restart, an
// undone close and what its blocks may reach. It compares after each what the
// client was answered, the blocks and the plugin as listed, and what the
// module printed, a block's state in it as it is made, or made again.
func TestLuaBlocksServedLikeRex(t *testing.T) {
	// given
	// ... Rex and GoRex with the same module, and a session each
	bins := []string{rexBinary(t), gorexCLIBin(t)}
	// Without a session of its own the connection of rex.call reaches none;
	// what each server says of that differs. Rex 1.1.0-preview.3 lets it
	// reach, and destroy, the block's own; GoRex does as preview.2.
	var own []string
	if rexBefore3(t, bins[0]) {
		own = []string{`rex.call("session.view", {session_id=sid})`, `rex.call("block.event", {session_id=sid, block_id=id, event={type="paste", payload={text="x"}}})`, `rex.call("session.destroy", {session_id=sid})`, `rex.invoke("nosuch")`}
	}
	testHome(t)
	steps := luaServedSteps(own)
	var said [2][]string
	var wg sync.WaitGroup
	for i, bin := range bins {
		h := newLuaHost(t, bin)
		// when
		// ... each takes the steps
		wg.Go(func() {
			for _, step := range steps {
				out := step.do(h)
				said[i] = append(said[i], luaVersion.ReplaceAllString(out+"\n"+h.settle()+"\n"+h.logged(), ""))
			}
		})
	}
	wg.Wait()
	if len(said[0]) != len(steps) || len(said[1]) != len(steps) {
		t.Fatal("a server did not take every step")
	}

	// then
	// ... the same came of every step
	for i, step := range steps {
		if theirs, ours := strings.Split(said[0][i], "\n"), strings.Split(said[1][i], "\n"); !slices.Equal(theirs, ours) {
			t.Errorf("step %d, %s:\n%s", i, step.name, unlike(theirs, ours))
		}
	}
}

// TestLuaBlocksKeepTheirState kills a module's process once its blocks were
// changed: each comes back as it was 2 seconds before, by its own state. Rex
// 1.1.0-preview.2 loses what changed since its last snapshot, and preview.3
// keeps it as GoRex does.
func TestLuaBlocksKeepTheirState(t *testing.T) {
	// given
	// ... three blocks with a state of their own
	testHome(t)
	h := newLuaHost(t, gorexCLIBin(t))
	for i := range 3 {
		h.block("page", fmt.Sprintf(`{"k":"%d"}`, i), true)
		for range i + 1 {
			h.method(i, "inc", `{}`)
		}
	}
	time.Sleep(3 * time.Second)

	// when
	// ... the process is killed
	syscall.Kill(h.plugin(), syscall.SIGKILL)
	h.settle()

	// then
	// ... another has them as they were
	var got []string
	for i := range 3 {
		got = append(got, h.method(i, "run", `{"code":"return self.options.k .. self.state.n"}`))
	}
	if want := []string{`{"r":"01"}`, `{"r":"12"}`, `{"r":"23"}`}; !slices.Equal(got, want) {
		t.Errorf("the blocks have %v, want %v", got, want)
	}
}

// TestLuaLoopHoldsUpNoOther has a block of one module loop: a block of another
// module, and the server, answer meanwhile.
func TestLuaLoopHoldsUpNoOther(t *testing.T) {
	// given
	// ... a block of a module, and one of another module's
	testHome(t)
	h := newLuaHost(t, gorexCLIBin(t))
	h.put("other.lua", `rex.block_type{name="com.example.other.page", title="T", methods={get=function() return "here" end}}`)
	h.conf(luaProbe + `rex.plugin{ name = "other", module = "other" }`)
	h.ask("server.config_reload", `{}`)
	h.settle()
	h.block("page", `{}`, true)
	other := h.make("session.new_block", `{"session_id":"`+h.session+`","flavor":"com.example.other.page"}`, "block_id")
	second, _ := dialRevision(t, socketIn(h.dir), `{"type":"hello","api_revision":44}`)
	second.call(t, "session.attach", `{"session_id":"`+h.session+`"}`)

	// when
	// ... the first loops, and the other is asked ten times
	looped := make(chan string)
	go func() { looped <- h.method(0, "loop", `{}`) }()
	time.Sleep(100 * time.Millisecond)
	began, answers := time.Now(), ""
	for range 10 {
		res, _ := second.call(t, "block.method", `{"session_id":"`+h.session+`","block_id":"`+other+`","method":"get"}`)
		answers += string(res)
	}
	took := time.Since(began)

	// then
	// ... it answers while the loop runs, which is ended
	if want := strings.Repeat(`"here"`, 10); answers != want || took > 700*time.Millisecond {
		t.Errorf("the other block answered %s in %v", answers, took)
	}
	if got := <-looped; !strings.Contains(got, "methods.loop ran for longer than 1s") {
		t.Errorf("the loop ended with %s", got)
	}
}

// unlike lists the lines only one of two texts has.
func unlike(rex, ours []string) string {
	var out strings.Builder
	for _, l := range rex {
		if !slices.Contains(ours, l) {
			fmt.Fprintf(&out, "Rex:   %s\n", l)
		}
	}
	for _, l := range ours {
		if !slices.Contains(rex, l) {
			fmt.Fprintf(&out, "GoRex: %s\n", l)
		}
	}
	return out.String() + strconv.Itoa(len(rex)) + " lines and " + strconv.Itoa(len(ours))
}
