//go:build darwin || freebsd || linux

package rex

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// luaCase is a case of testdata/luablocks: a module, "$PRE" in it the start of
// a block type com.example.p.a's declaration, and the steps that drive it.
type luaCase struct {
	name     string
	files    map[string]string
	settings string
	steps    []string
}

// luaPre is what "$PRE" stands for.
const luaPre = `rex.block_type{name="com.example.p.a", title="T", description="D", `

func luaCases(t *testing.T, file string) []luaCase {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "$PRE", luaPre)
	var cases []luaCase
	for _, part := range strings.Split("\n"+text, "\n=== ")[1:] {
		name, body, _ := strings.Cut(part, "\n")
		c := luaCase{name: name, files: map[string]string{}}
		module, rest, _ := strings.Cut("\n"+body, "\n--- ")
		c.files["m.lua"] = strings.TrimPrefix(module, "\n")
		for _, section := range strings.Split(rest, "\n--- ") {
			head, body, _ := strings.Cut(section, "\n")
			switch {
			case head == "steps":
				c.steps = strings.Split(strings.TrimSpace(body), "\n")
			case head == "settings":
				c.settings = body
			case strings.HasPrefix(head, "file "):
				c.files[head[len("file "):]] = body
			}
		}
		cases = append(cases, c)
	}
	return cases
}

// luaChild is a process that runs a module, Rex's or GoRex's, driven over the
// plugin protocol without a server.
type luaChild struct {
	t      *testing.T
	dir    string
	in     *os.File
	data   *net.UnixListener
	exited chan struct{}

	mu      sync.Mutex
	arrived *sync.Cond
	eof     bool
	replies map[int]string
	// what the process did, as the transcript has it: its messages, its log
	// and what each block drew.
	messages, log []string
	drawn         map[string][]byte

	requests int
	seq      map[string]int
	uis      map[string]net.Conn
}

func startLua(t *testing.T, bin string, c luaCase) *luaChild {
	t.Helper()
	p := &luaChild{t: t, dir: testDir(t), exited: make(chan struct{}), replies: map[int]string{}, drawn: map[string][]byte{}, seq: map[string]int{}, uis: map[string]net.Conn{}}
	p.arrived = sync.NewCond(&p.mu)
	for _, d := range []string{"c", "state", "scratch", "home"} {
		if err := os.Mkdir(filepath.Join(p.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range c.files {
		writeFile(t, filepath.Join(p.dir, "c", name), text)
	}
	var err error
	if p.data, err = net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(p.dir, "d"), Net: "unix"}); err != nil {
		t.Fatal(err)
	}
	childIn, in, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out, childOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "unix://" + p.dir + "/none"
	cmd := exec.Command(bin, "__internal", "lua-plugin", "--root="+filepath.Join(p.dir, "c"), "--file="+filepath.Join(p.dir, "c", "m.lua"), "--endpoint="+endpoint)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX") && !strings.HasPrefix(kv, "HOME=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+filepath.Join(p.dir, "home"), "REX_PLUGIN_PIPES=3,4", "REX_SERVER="+endpoint)
	cmd.Dir, cmd.ExtraFiles = filepath.Join(p.dir, "state"), []*os.File{childIn, childOut}
	log, logW := io.Pipe()
	cmd.Stdout, cmd.Stderr = logW, logW
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childIn.Close()
	childOut.Close()
	p.in = in
	go p.readLog(log)
	go p.readMessages(out)
	go func() {
		cmd.Wait()
		logW.Close()
		close(p.exited)
	}()
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-p.exited
		in.Close()
		p.data.Close()
		for _, c := range p.uis {
			c.Close()
		}
	})
	hello := map[string]any{"type": "hello", "api_revision": 64, "rex_version": "1.1.0-preview.2", "name": "probe", "state_dir": p.dir + "/state", "scratch_dir": p.dir + "/scratch",
		"host_id": "0b8c2b8e-6a0e-4a0f-9e39-3f6d1c1f0a11", "sessions_saved": true, "data_endpoint": p.dir + "/d"}
	if c.settings != "" {
		hello["settings"] = json.RawMessage(c.settings)
	}
	p.send(hello)
	return p
}

func (p *luaChild) send(m map[string]any) {
	b, err := json.Marshal(m)
	if err != nil {
		p.t.Error(err)
	}
	p.in.Write(append(b, '\n')) // it may have exited
}

// readLog keeps what the process logs, without what varies from run to run.
func (p *luaChild) readLog(r io.Reader) {
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadString('\n')
		if line != "" {
			line = luaVaries.ReplaceAllString(strings.ReplaceAll(line, p.dir, "$D"), "~")
			p.mu.Lock()
			p.log = append(p.log, strings.TrimSpace(line))
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// luaVaries is what varies from run to run: an address, a time, and the last
// digits of what is left of a second.
var luaVaries = regexp.MustCompile(`0x[0-9a-f]+|time=\S+ |0?\.999\d+`)

func (p *luaChild) readMessages(r *os.File) {
	defer r.Close()
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			p.mu.Lock()
			p.eof = true
			p.arrived.Broadcast()
			p.mu.Unlock()
			return
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			p.t.Errorf("the plugin wrote %q: %v", line, err)
			return
		}
		id, _ := m["id"].(float64)
		block, _ := m["block_id"].(string)
		typ := m["type"]
		if typ == "block.action" {
			p.send(map[string]any{"type": "ack", "block_id": block, "seq": m["seq"]})
			// preview.2 has no checkpoints of its own, and their numbers count.
			if a, _ := m["action"].(map[string]any); a["type"] == "checkpoint" {
				continue
			}
		}
		delete(m, "seq")
		delete(m, "version") // the program's own, in its welcome
		delete(m, "id")
		s, _ := json.Marshal(m)
		text := luaVaries.ReplaceAllString(strings.ReplaceAll(string(s), p.dir, "$D"), "~")
		p.mu.Lock()
		if typ == "reply" {
			p.replies[int(id)] = text
		} else if typ != "ack" {
			p.messages = append(p.messages, text)
		}
		p.arrived.Broadcast()
		p.mu.Unlock()
	}
}

// ask sends a request and returns its number.
func (p *luaChild) ask(typ string, fields map[string]any) int {
	p.requests++
	fields["type"], fields["id"] = typ, p.requests
	p.send(fields)
	return p.requests
}

// answer waits for the reply to a request, for 15 seconds at most.
func (p *luaChild) answer(id int) string {
	late := time.AfterFunc(15*time.Second, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if _, ok := p.replies[id]; !ok {
			p.replies[id] = "no answer"
		}
		p.arrived.Broadcast()
	})
	defer late.Stop()
	p.mu.Lock()
	defer p.mu.Unlock()
	for !p.eof && p.replies[id] == "" {
		p.arrived.Wait()
	}
	return p.replies[id]
}

const luaSession = "session:01a2a519-615e-7b12-93c7-6d527f9b3e00"

func luaBlock(n string) string { return fmt.Sprintf("block:01a2a519-615e-7b12-93c7-%012s", n) }

// open opens a block's terminal, and gathers what it draws.
func (p *luaChild) open(n, block string, columns, rows int) string {
	token := bytes.Repeat([]byte{7}, 16)
	id := p.ask("terminal.open", map[string]any{"timeout_ms": 5000, "block_id": block, "stream_id": 1, "token": base64.RawURLEncoding.EncodeToString(token),
		"size": map[string]int{"columns": columns, "rows": rows, "cell_width": 8, "cell_height": 16}, "env": []string{"TERM=xterm-256color", "COLORTERM=truecolor"}})
	reply := p.answer(id)
	if strings.Contains(reply, `"error"`) || reply == "" {
		return reply
	}
	p.data.SetDeadline(time.Now().Add(5 * time.Second))
	c, err := p.data.Accept()
	if err != nil {
		return err.Error()
	}
	got := make([]byte, 17)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got[1:], token) {
		return fmt.Sprintf("the plugin said % x: %v", got, err)
	}
	p.uis[n] = c
	go func() {
		b := make([]byte, 1<<16)
		for {
			n1, err := c.Read(b)
			p.mu.Lock()
			p.drawn[n] = append(p.drawn[n], b[:n1]...)
			if err != nil {
				p.drawn[n] = append(p.drawn[n], "(closed)"...)
			}
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return reply
}

// step does one step, and returns what came back.
func (p *luaChild) step(n int, line string, blocks *int) string {
	word := func(s string) (string, string) {
		a, b, _ := strings.Cut(strings.TrimSpace(s), " ")
		return a, strings.TrimSpace(b)
	}
	raw := func(s, none string) json.RawMessage {
		if s == "" {
			s = none
		}
		return json.RawMessage(s)
	}
	op, rest := word(line)
	first, more := word(rest)
	block := luaBlock(first)
	switch op {
	case "new", "restore":
		*blocks++
		block = luaBlock(fmt.Sprint(*blocks))
		m := map[string]any{"timeout_ms": 30000, "session_id": luaSession, "block_id": block, "creator": "com.example.p", "flavor": first}
		if op == "new" {
			if more != "" {
				m["options"] = raw(more, "")
			}
			return p.answer(p.ask("block.create", m))
		}
		var saved struct {
			Options json.RawMessage
			Files   map[string]string
		}
		json.Unmarshal(raw(more, "{}"), &saved)
		if saved.Options != nil {
			m["options"] = saved.Options
		}
		if saved.Files != nil {
			dir := filepath.Join(p.dir, "scratch", fmt.Sprint("restore-", n))
			os.Mkdir(dir, 0o700)
			for name, text := range saved.Files {
				writeFile(p.t, filepath.Join(dir, name), text)
			}
			m["dir"] = dir
		}
		return p.answer(p.ask("block.restore", m))
	case "snap":
		dir := filepath.Join(p.dir, "scratch", fmt.Sprint("snapshot-", n))
		os.Mkdir(dir, 0o700)
		out := p.answer(p.ask("block.snapshot", map[string]any{"timeout_ms": 10000, "block_id": block, "dir": dir}))
		files, _ := filepath.Glob(dir + "/*")
		for _, f := range files {
			b, _ := os.ReadFile(f)
			out += " " + filepath.Base(f) + ": " + string(b)
		}
		return out
	case "close":
		return p.answer(p.ask("block.close", map[string]any{"timeout_ms": 3000, "block_id": block}))
	case "call":
		method, args := word(more)
		return p.answer(p.ask("block.call", map[string]any{"block_id": block, "method": method, "args": raw(args, "{}")}))
	case "bg": // answered later, as a message
		method, args := word(more)
		p.ask("block.call", map[string]any{"block_id": block, "method": method, "args": raw(args, "{}")})
	case "closebg":
		p.ask("block.close", map[string]any{"timeout_ms": raw(more, ""), "block_id": block})
	case "event", "many":
		times := 1
		if op == "many" {
			var count string
			count, more = word(more)
			fmt.Sscan(count, &times)
		}
		typ, payload := word(more)
		for range times {
			p.seq[block]++
			p.send(map[string]any{"type": "block.event", "block_id": block, "seq": p.seq[block], "event": map[string]any{"type": typ, "payload": raw(payload, "{}")}})
		}
	case "raw":
		p.in.Write([]byte(rest + "\n"))
	case "ping":
		return p.answer(p.ask("ping", map[string]any{"timeout_ms": 10000}))
	case "wait":
		var ms int
		fmt.Sscan(rest, &ms)
		time.Sleep(time.Duration(ms) * time.Millisecond)
	case "alive":
		time.Sleep(100 * time.Millisecond)
		select {
		case <-p.exited:
			return "it exited"
		default:
			return "it runs"
		}
	case "ui", "size":
		var columns, rows int
		fmt.Sscan(more, &columns, &rows)
		if op == "ui" {
			return p.open(first, block, columns, rows)
		}
		b := append([]byte{2}, binary.BigEndian.AppendUint32(nil, 16)...)
		for _, v := range []int{columns, rows, 8, 16} {
			b = binary.BigEndian.AppendUint32(b, uint32(v))
		}
		p.uis[first].Write(b)
	case "type":
		if !strings.HasPrefix(more, `"`) {
			more = `"` + more + `"`
		}
		var keys string
		if err := json.Unmarshal([]byte(more), &keys); err != nil {
			p.t.Errorf("%s: %v", line, err)
		}
		p.uis[first].Write(append(binary.BigEndian.AppendUint32([]byte{1}, uint32(len(keys))), keys...))
	default:
		p.t.Errorf("no step %q", op)
	}
	return ""
}

// luaPreview3 takes out what Rex 1.1.0-preview.3 alone does: it asks a terminal
// for all that kitty's keyboard protocol can tell, releases of keys too, and
// gives one more piece of advice.
var luaPreview3 = strings.NewReplacer(`\x1b[=31;1u`, `\x1b[=1;1u`, `, or put the text after the style, as style, text`, "")

// drawnBytes counts the bytes of a screen, which are compared themselves.
var drawnBytes = regexp.MustCompile(`"count":\d+,`)

// luaRun is what a module's process did in a case, one part for each of what
// comes over a way of its own, which have no order between them.
func luaRun(t *testing.T, bin string, c luaCase) map[string]string {
	p := startLua(t, bin, c)
	p.mu.Lock()
	for !p.eof && len(p.messages) == 0 { // the welcome
		p.arrived.Wait()
	}
	p.mu.Unlock()
	time.Sleep(150 * time.Millisecond)
	blocks := 0
	var steps []string
	for i, s := range c.steps {
		if s == "" { // a case without steps
			break
		}
		steps = append(steps, "> "+s, p.step(i, s, &blocks))
		time.Sleep(150 * time.Millisecond)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]string{"answers": strings.Join(steps, "\n"), "messages": luaPreview3.Replace(drawnBytes.ReplaceAllString(strings.Join(p.messages, "\n"), "")), "log": luaPreview3.Replace(strings.Join(slices.Compact(p.log), "\n"))}
	for n, b := range p.drawn {
		out["screen "+n] = strings.ReplaceAll(luaPreview3.Replace(fmt.Sprintf("%q", b)), `\x1b[?2026h`, "\n")
	}
	return out
}

// TestLuaBlocksMatchRex runs each case of testdata/luablocks in Rex's process
// for a Lua module and in GoRex's, and compares every answer, message, line
// logged and byte drawn. When callbacks run on time, a case is the same each
// time; a computer that is busy may take three goes.
func TestLuaBlocksMatchRex(t *testing.T) {
	rex := rexBinary(t)
	gorex := gorexCLIBin(t)
	files, _ := filepath.Glob("testdata/luablocks/*.txt")
	if len(files) == 0 {
		t.Fatal("no cases")
	}
	for _, file := range files {
		for _, c := range luaCases(t, file) {
			t.Run(strings.TrimSuffix(filepath.Base(file), ".txt")+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				// given
				// ... the module, for Rex's process and for GoRex's

				// when
				// ... both are driven through the same steps
				differ := luaCompare(t, rex, gorex, c)

				// then
				// ... they did the same
				if differ != "" {
					t.Error(differ)
				}
			})
		}
	}
}

// TestLuaModuleOutlivesItsBlocks has blocks do what would end the module's
// process, or hold it up for ever. Rex says other words of some of it, or
// never answers.
func TestLuaModuleOutlivesItsBlocks(t *testing.T) {
	gorex := gorexCLIBin(t)
	for _, tt := range []struct{ name, module, steps, want string }{
		{"a tail call that overflows", `$PRE methods={big=function() local function g(...) local a,b,c,d,e,f,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z,a1,b1,c1,d1,e1,f1,g1,h1,i1,j1,k1,l1,m1,n1,o1,p1,q1,r1,s1,t1,u1,v1,w1,x1,y1,z1 end local function h(...) return g(...) end local t = {} for i = 1, 2540 do t[i] = i end return h(unpack(t)) end, q=function() return 1 end}}`, "call 1 big\ncall 1 q", `"result":1`},
		{"a coroutine made as the file loads", `local spin = coroutine.wrap(function() while true do end end)
$PRE methods={m=function() spin() end}}`, "call 1 m", "methods.m ran for longer than 1s"},
		{"a write to a program that reads nothing", `$PRE methods={m=function() return rex.exec.start({"sleep", "30"}, {stdin=true}):write(("x"):rep(1000000)) end}}`, "call 1 m", "methods.m ran for longer than 1s"},
		{"a prompt open at its close", `$PRE draw=function() end, methods={m=function(self) return self:input{title="A"} end}}`, "ui 1 20 2\nbg 1 m\nwait 200\nclose 1", `> close 1
{"type":"reply"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// given
			// ... a module with a block
			c := luaCase{files: map[string]string{"m.lua": strings.ReplaceAll(tt.module, "$PRE", luaPre)}, steps: strings.Split("new a\n"+tt.steps, "\n")}

			// when
			// ... it takes the steps
			got := luaRun(t, gorex, c)["answers"]

			// then
			// ... the last is answered
			if !strings.Contains(got, tt.want) {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// luaCompare runs a case in both, up to three times, and says how they differed
// each time, "" once they did not.
func luaCompare(t *testing.T, rex, gorex string, c luaCase) (differ string) {
	for range 3 {
		theirs := make(chan map[string]string, 1)
		go func() {
			var ran map[string]string
			defer func() { theirs <- ran }() // t.Fatal ends the goroutine
			ran = luaRun(t, rex, c)
		}()
		ours := luaRun(t, gorex, c)
		if differ = luaDiffer(<-theirs, ours); differ == "" {
			break
		}
	}
	return differ
}

// luaDiffer says where two runs of a case differ, "" for nowhere.
func luaDiffer(rex, ours map[string]string) string {
	var out strings.Builder
	for _, part := range slices.Sorted(maps.Keys(rex)) {
		a, b := strings.Split(rex[part], "\n"), strings.Split(ours[part], "\n")
		if slices.Equal(a, b) {
			continue
		}
		i := 0
		for i < len(a) && i < len(b) && a[i] == b[i] {
			i++
		}
		at := 0 // in the first line that differs
		for i < len(a) && i < len(b) && at < min(len(a[i]), len(b[i])) && a[i][at] == b[i][at] {
			at++
		}
		show := func(l []string) string {
			if i >= len(l) {
				return "nothing more"
			}
			rest := append([]string{l[i][max(0, at-60):]}, l[i+1:min(i+4, len(l))]...)
			return fmt.Sprintf("%.600s", strings.Join(rest, "\n    "))
		}
		fmt.Fprintf(&out, "%s, from line %d:\n  Rex:\n    %s\n  GoRex:\n    %s\n", part, i+1, show(a), show(b))
	}
	if len(rex) != len(ours) {
		fmt.Fprintf(&out, "Rex has %d parts, GoRex %d\n", len(rex), len(ours))
	}
	return out.String()
}
