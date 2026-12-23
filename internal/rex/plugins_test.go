//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"os"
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

// pluginProgram is a block plugin in a shell: its arguments are its name
// and what it does. It adds each process it starts to the file NAME.pids
// beside it.
const pluginProgram = `#!/bin/sh
cwd=$PWD
cd "$(dirname "$0")" || exit 9
echo $$ >> "$1.pids"
say() { printf '%s\n' "$1" >&4; }
case $2 in
exit3) exit 3 ;;
slow) sleep 1 ;;
refuse) say '{"type":"bye","reason":"bad\nsettings"}'; exit 0 ;;
newer) say '{"type":"welcome","api_revision":999,"creators":[]}' ;;
hang) exec sleep 60 ;;
esac
printf '%s' '{"type":"welcome","api_revision":1,"version":"v1\u0007","creators":[
{"name":"com.example.'$1'","title":"T","description":"D.","flavors":[{"name":"page","title":"Page","description":"P."}]},
{"name":"com.superlogical.'$1'","title":"T","description":"D.","flavors":[{"name":"page","title":"Page","description":"P."}]}]}' | tr -d '\n' >&4
say ''
case $2 in
leave) say '{"type":"bye","reason":"done"}'; exit 0 ;;
stay) sleep 0.3; say '{"type":"bye","reason":"done"}'; exec sleep 60 ;;
flood) i=0; while [ $i -lt 20 ]; do say junk; i=$((i + 1)); done ;;
env) env > env; echo "$cwd" > cwd ;;
mute) exec sleep 60 ;;
child) sleep 60 3<&- 4>&- & echo $! >> "$1.pids" ;;
esac
while read -r line <&3; do
	case $line in
	*'"shutdown"'*) say '{"type":"bye","reason":"shutdown"}'; exit 0 ;;
	*'"ping"'*) id=${line#*'"id":'}; say '{"type":"reply","id":'"${id%%[,\}]*}"'}' ;;
	esac
done
`

// pluginServer is a server whose configuration file declares plugins.
type pluginServer struct {
	*Server
	t      *testing.T
	client *Client
	done   chan error
}

// servePlugins starts a server on a configuration file of lua, in which
// plugin(NAME, WHAT, MORE) declares pluginProgram. It waits 10 ms before
// a plugin's first retry.
func servePlugins(t *testing.T, lua string, times func(*pluginTimes)) *pluginServer {
	t.Helper()
	testHome(t)
	dir := testDir(t)
	ps := &pluginServer{t: t}
	started := make(chan *Server, 1)
	serving = func(s *Server) {
		if s.dir == dir {
			s.supervisor.times.backoff = 10 * time.Millisecond
			if times != nil {
				times(&s.supervisor.times)
			}
			started <- s
		}
	}
	t.Cleanup(func() { serving = nil })
	if err := os.WriteFile(filepath.Join(dir, "plugin"), []byte(pluginProgram), 0o700); err != nil {
		t.Fatal(err)
	}
	ps.Server = &Server{dir: dir}
	ps.write(lua)
	ps.client, ps.done = serveAt(t, dir)
	t.Cleanup(func() { ps.shutdown() })
	ps.Server = <-started
	return ps
}

// write writes the configuration file.
func (ps *pluginServer) write(lua string) {
	ps.t.Helper()
	declare := fmt.Sprintf(`local rex_dir = %q
local function plugin(name, what, more)
  local e = { name = name, command = { %q, name, what } }
  for k, v in pairs(more or {}) do e[k] = v end
  rex.plugin(e)
end
`, ps.dir, filepath.Join(ps.dir, "plugin"))
	if err := os.WriteFile(filepath.Join(ps.dir, "init.lua"), []byte(declare+lua), 0o600); err != nil {
		ps.t.Fatal(err)
	}
}

// reload loads the configuration file again with lua in it.
func (ps *pluginServer) reload(lua string) {
	ps.t.Helper()
	ps.write(lua)
	ps.loadConfig()
}

// states are the plugins as server.status lists them, a line of JSON each,
// their times and process IDs as X.
func (ps *pluginServer) states() string {
	plugins, _ := ps.supervisor.list()
	var out []string
	for _, p := range plugins {
		b, _ := json.Marshal(p)
		out = append(out, varying.ReplaceAllString(string(b), `$1"X"`))
	}
	return strings.Join(out, "\n")
}

var varying = regexp.MustCompile(`("(?:at|retry_at|pid)":)("[^"]*"|\d+)`)

// await waits until states are want.
func (ps *pluginServer) await(want ...string) {
	ps.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		got := ps.states()
		if got == strings.Join(want, "\n") {
			return
		}
		if time.Now().After(deadline) {
			ps.t.Fatalf("the plugins are\n%s\nwant\n%s", got, strings.Join(want, "\n"))
		}
	}
}

// alive are the processes a plugin started that still run, of all it did.
func (ps *pluginServer) alive(name string) (alive []int, all int) {
	b, _ := os.ReadFile(filepath.Join(ps.dir, name+".pids"))
	for _, line := range strings.Fields(string(b)) {
		pid, _ := strconv.Atoi(line)
		if all++; syscall.Kill(pid, 0) == nil {
			alive = append(alive, pid)
		}
	}
	return alive, all
}

// awaitAlive waits until n processes of a plugin run.
func (ps *pluginServer) awaitAlive(name string, n int) []int {
	ps.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		alive, _ := ps.alive(name)
		if len(alive) == n {
			return alive
		}
		if time.Now().After(deadline) {
			ps.t.Fatalf("plugin %s has processes %v, want %d", name, alive, n)
		}
	}
}

// up is the state of a running plugin that restarted n times.
func up(name string, restarts int) string {
	n := ""
	if restarts > 0 {
		n = fmt.Sprintf(`"restarts":%d,`, restarts)
	}
	return `{"name":"` + name + `","pid":"X","version":"v1",` + n + `"creators":["com.example.` + name + `"]}`
}

// TestPluginStates checks what server.status says of a plugin for each way
// it can go, in the words recorded from Rex.
func TestPluginStates(t *testing.T) {
	const (
		failed = `"availability":{"state":"unavailable","reason":"plugin_failed","message":"the plugin failed to start"},`
		gaveUp = `, and the server stopped trying after too many failures in a row`
	)
	tests := []struct{ name, lua, want string }{
		{"runs", `plugin("p", "ok")`, up("p", 0)},
		{"crashes", `plugin("p", "exit3")`, `{"name":"p",` + failed + `"restarts":5,"last_error":{"message":"the plugin crashed (exit status 3)` + gaveUp + `","at":"X"}}`},
		{"stops answering", `plugin("p", "mute")`, `{"name":"p",` + failed + `"version":"v1","restarts":5,"last_error":{"message":"the plugin stopped answering, so the server stopped it` + gaveUp + `","at":"X"},"creators":["com.example.p"]}`},
		{"floods", `plugin("p", "flood")`, `{"name":"p",` + failed + `"version":"v1","restarts":5,"last_error":{"message":"the plugin sent more than the server accepts, so the server stopped it` + gaveUp + `","at":"X"},"creators":["com.example.p"]}`},
		{"is missing", `rex.plugin { name = "p", command = { "/no/such/program" } }`, `{"name":"p",` + failed + `"restarts":5,"last_error":{"message":"the plugin's program could not be started, because it is missing` + gaveUp + `","at":"X"}}`},
		{"refuses", `plugin("p", "refuse")`, `{"name":"p",` + failed + `"last_error":{"message":"the plugin refused to start","plugin_message":"bad settings","at":"X"}}`},
		{"is too new", `plugin("p", "newer")`, `{"name":"p",` + failed + `"last_error":{"message":"the plugin asked for an API revision that this server does not support, so the plugin and Rex are probably different versions","at":"X"}}`},
		{"leaves", `plugin("p", "leave")`, `{"name":"p","availability":{"state":"unavailable","reason":"plugin_exited","message":"the plugin exited"},"version":"v1","last_error":{"message":"the plugin exited on its own (exit status 0)","plugin_message":"done","at":"X"},"creators":["com.example.p"]}`},
		{"is disabled", `plugin("p", "ok", { enabled = false })`, `{"name":"p","availability":{"state":"unavailable","reason":"plugin_disabled","message":"the plugin is disabled"}}`},
		{"starts", `plugin("p", "hang")`, `{"name":"p","availability":{"state":"starting","reason":"plugin_starting","message":"the plugin is starting"},"pid":"X"}`},
		{"is before an error", "plugin('p', 'ok')\nerror('stop')", up("p", 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// given
			// ... a server with the plugin
			ps := servePlugins(t, tt.lua, func(pt *pluginTimes) { pt.ping, pt.pong = 500*time.Millisecond, 400*time.Millisecond })

			// when
			// ... the plugin has gone as far as it does
			ps.await(tt.want)

			// then
			// ... it stays there
			time.Sleep(50 * time.Millisecond)
			ps.await(tt.want)
		})
	}
}

// TestPluginReload checks what a new load of the configuration file does
// to plugins that run.
func TestPluginReload(t *testing.T) {
	// given
	// ... a server with two plugins that run
	ps := servePlugins(t, `plugin("a", "ok") plugin("b", "child")`, nil)
	ps.await(up("a", 0), up("b", 0))
	a, b := ps.awaitAlive("a", 1), ps.awaitAlive("b", 2)
	disabled := `{"name":"a","availability":{"state":"unavailable","reason":"plugin_disabled","message":"the plugin is disabled"},"version":"v1","restarts":1,"creators":["com.example.a"]}`

	// when
	// ... the file is loaded again as it is
	due := func() bool {
		ps.supervisor.mu.Lock()
		defer ps.supervisor.mu.Unlock()
		return ps.supervisor.due != nil
	}
	for due() { // what came before
		time.Sleep(5 * time.Millisecond)
	}
	ps.reload(`plugin("a", "ok") plugin("b", "child")`)

	// then
	// ... no client is told of a change, as Rex tells none
	if due() {
		t.Error("a reload that changes nothing is told as a change")
	}

	// when
	// ... the file only orders them anew, then fails, then has a mistake
	// in one's entry
	ps.reload(`plugin("b", "child") plugin("a", "ok")`)
	ps.await(up("b", 0), up("a", 0))
	ps.reload(`plugin("a", "exit3") error("stop")`)
	ps.await(up("b", 0), up("a", 0))
	ps.reload(`plugin("a", "ok") rex.plugin { name = "b", command = 1 }`)
	ps.await(up("a", 0), up("b", 0))

	// then
	// ... the same processes run
	if got, want := fmt.Sprint(ps.awaitAlive("a", 1), ps.awaitAlive("b", 2)), fmt.Sprint(a, b); got != want {
		t.Errorf("processes %s run, want %s", got, want)
	}

	// when
	// ... one's entry changes and the other's goes
	ps.reload(`plugin("a", "ok", { settings = { n = 1 } })`)

	// then
	// ... the one runs anew, and nothing is left of the other
	ps.await(up("a", 1))
	if got := ps.awaitAlive("a", 1); got[0] == a[0] {
		t.Errorf("process %d still runs with the old settings", got[0])
	}
	ps.awaitAlive("b", 0)
	creators := slices.DeleteFunc(slices.Clone(ps.offered()), func(c *blockCreator) bool { return c.plugin == "" })
	if len(creators) != 1 || creators[0].name != "com.example.a" {
		t.Fatalf("the plugins offer %d creators, want com.example.a alone", len(creators))
	}

	// when
	// ... the other's entry disables it, and then enables it
	ps.reload(`plugin("a", "ok", { enabled = false }) plugin("new", "slow", { enabled = false })`)
	ps.await(disabled, `{"name":"new","availability":{"state":"unavailable","reason":"plugin_disabled","message":"the plugin is disabled"}}`)
	ps.awaitAlive("a", 0)
	why := ps.creatorAvailability(creators[0])
	ps.reload(`plugin("a", "ok") plugin("new", "slow") plugin("b", "ok")`)
	first := ps.states()

	// then
	// ... its creators said why meanwhile, it runs again, an entry that is
	// back is a new plugin, and one enabled for the first time starts
	if why == nil || why.Reason != "plugin_disabled" {
		t.Errorf("the disabled plugin's creator is unavailable for %+v", why)
	}
	if !strings.Contains(first, `{"name":"new","availability":{"state":"starting","reason":"plugin_starting"`) {
		t.Errorf("a plugin enabled for the first time is not starting: %s", first)
	}
	ps.await(up("a", 2), up("new", 0), up("b", 0))
}

// TestPluginRestart checks server.plugin_restart: how it fails, and that
// it starts a plugin the server gave up.
func TestPluginRestart(t *testing.T) {
	// given
	// ... a server with a plugin given up, one disabled, and callers on
	// its machine and elsewhere
	ps := servePlugins(t, `plugin("p", "exit3") plugin("off", "ok", { enabled = false })`, nil)
	for ps.awaitAlive("p", 0); !strings.Contains(ps.states(), "stopped trying"); {
		time.Sleep(5 * time.Millisecond)
	}
	// The next start finds a program that works.
	program, _ := os.ReadFile(filepath.Join(ps.dir, "plugin"))
	os.WriteFile(filepath.Join(ps.dir, "plugin"), []byte(strings.Replace(string(program), "exit3) exit 3 ;;", "", 1)), 0o700)
	here, away := &ctrl{principal: examplePrincipal()}, &ctrl{principal: principal{Kind: "anonymous"}}
	call := func(c *ctrl, name string) string {
		out, _, err := ps.call(c, "server.plugin_restart", json.RawMessage(`{"name":"`+name+`"}`), true)
		if err != nil {
			return fmt.Sprintf("%d %s: %s", err.(*APIError).Status, err.(*APIError).Code, err)
		}
		b, _ := json.Marshal(out)
		return string(b)
	}

	// when
	// ... they ask for restarts
	got := []string{call(away, "p"), call(here, ""), call(here, "none"), call(here, "off"), call(here, "p")}

	// then
	// ... only the last does something, and the plugin runs
	want := []string{
		`403 internal: method "server.plugin_restart" requires the local Unix socket`,
		`400 bad_request: name is required: use the plugin's name as server.status lists it`,
		`404 plugin_not_found: there is no block plugin named "none": server.status lists the plugins that the configuration file declares`,
		`409 plugin_disabled: block plugin off is disabled in the configuration file, so it does not run: enable it and reload the file to start it`,
		`{}`,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("restart %d: %s\nwant %s", i, got[i], want[i])
		}
	}
	ps.awaitAlive("p", 1)
}

// TestPluginRestartRaces checks that restarts racing with crashes and
// reloads leave one process of the plugin, the last entry's.
func TestPluginRestartRaces(t *testing.T) {
	// given
	// ... a server with a plugin that crashes, waiting next to nothing
	ps := servePlugins(t, `plugin("p", "exit3")`, func(pt *pluginTimes) { pt.backoff = time.Millisecond })

	// when
	// ... restarts are asked for as the file is loaded again and again
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 20 {
				ps.supervisor.restart("p")
				time.Sleep(3 * time.Millisecond)
			}
		})
	}
	for _, what := range []string{"ok", "exit3", "hang", "child", "exit3", "mute", "ok"} {
		ps.reload(`plugin("p", "` + what + `")`)
		time.Sleep(10 * time.Millisecond)
	}
	wg.Wait()

	// then
	// ... it runs, once
	for deadline := time.Now().Add(20 * time.Second); strings.Contains(ps.states(), "availability") && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := ps.states(); strings.Contains(got, "availability") {
		t.Errorf("the plugin does not run: %s", got)
	}
	ps.awaitAlive("p", 1)
}

// TestPluginNewProgram checks that a plugin starts again once its program
// changes on disk, whatever state it is in, as recorded from Rex.
func TestPluginNewProgram(t *testing.T) {
	// given
	// ... a server that looks at the programs often, with a plugin that
	// runs, one that refused, one that left, one given up, one whose
	// program is missing and one that has yet to answer hello
	ps := servePlugins(t, `for _, what in ipairs { "ok", "refuse", "leave", "exit3", "hang" } do plugin(what, what) end
rex.plugin { name = "missing", command = { rex_dir .. "/missing", "missing", "ok" } }`,
		func(pt *pluginTimes) { pt.programs, pt.backoff = 100*time.Millisecond, time.Millisecond })
	for ps.awaitAlive("hang", 1); strings.Count(ps.states(), "plugin_failed") < 3 || !strings.Contains(ps.states(), "plugin_exited") || !strings.Contains(ps.states(), `{"name":"ok","pid"`); {
		time.Sleep(5 * time.Millisecond)
	}

	// when
	// ... an update puts another file in each program's place
	path := filepath.Join(ps.dir, "plugin")
	fixed := regexp.MustCompile(`(?m)^(refuse|leave|exit3|hang)\) .*\n`).ReplaceAllString(strings.Replace(pluginProgram, "v1", "v2", 1), "")
	os.WriteFile(path+".new", []byte(fixed), 0o700)
	os.Link(path+".new", filepath.Join(ps.dir, "missing"))
	os.Rename(path+".new", path)

	// then
	// ... the new one runs for all of them
	for deadline := time.Now().Add(10 * time.Second); strings.Count(ps.states(), `"version":"v2"`) < 6 || strings.Contains(ps.states(), "availability"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the plugins are\n%s", ps.states())
		}
	}
	for _, name := range []string{"ok", "refuse", "leave", "exit3", "hang", "missing"} {
		ps.awaitAlive(name, 1)
	}
}

// TestPluginEnvironment checks where a plugin runs, and that it inherits
// what a terminal's Rex variables say but not what is meant for the server
// alone, as recorded from Rex.
func TestPluginEnvironment(t *testing.T) {
	// given
	// ... a server started with variables of its own and of a terminal
	t.Setenv("REX_SERVER_LOG_PATH", "/x")
	t.Setenv("REX_TEST_RECONNECT_GRACE", "5s")
	t.Setenv("OSC7577_TOKEN", "secret")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("REX_BIN_DIR", "/y")

	// when
	// ... it runs a plugin whose entry sets one more
	ps := servePlugins(t, `plugin("p", "env", { env = { FOO = "bar" } })`, nil)
	cwd := ""
	for deadline := time.Now().Add(10 * time.Second); cwd == "" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(ps.dir, "cwd"))
		cwd = string(b)
	}

	// then
	// ... the plugin has them but the server's own, and runs in its state
	// directory
	env, _ := os.ReadFile(filepath.Join(ps.dir, "env"))
	for name, want := range map[string]bool{"FOO=bar": true, "REX_BIN_DIR=/y": true, "REX_SERVER=" + Endpoint(socketIn(ps.dir)): true, "REX_PLUGIN_PIPES=3,4": true,
		"REX_SERVER_LOG_PATH=/x": false, "REX_TEST_RECONNECT_GRACE=5s": false, "OSC7577_TOKEN=secret": false, "LISTEN_FDS=1": false} {
		if got := slices.Contains(strings.Split(string(env), "\n"), name); got != want {
			t.Errorf("the plugin has %s: %v, want %v", name, got, want)
		}
	}
	if !strings.HasSuffix(cwd, "/plugins/state/p\n") {
		t.Errorf("the plugin runs in %s", cwd)
	}
}

// TestPluginLeaves checks that a plugin which says goodbye but stays has
// exited for everybody else at once, as recorded from Rex.
func TestPluginLeaves(t *testing.T) {
	// given
	// ... a server with a plugin that says goodbye while a ping waits for
	// its answer
	ps := servePlugins(t, `plugin("p", "stay")`, func(pt *pluginTimes) { pt.ping, pt.pong = 100*time.Millisecond, 600*time.Millisecond })
	exited := `{"name":"p","availability":{"state":"unavailable","reason":"plugin_exited","message":"the plugin exited"},"version":"v1","creators":["com.example.p"]}`
	ps.await(exited)

	// when
	// ... the plugin goes on running past the ping's time
	time.Sleep(time.Second)

	// then
	// ... it is still listed as exited, with no process, and not tried again
	ps.await(exited)
	ps.awaitAlive("p", 1)
}

// TestPluginMakesNoBlocks checks that the creators of a plugin that runs
// say that GoRex can't make their blocks, and that a layout with one is
// refused before anything of it starts.
func TestPluginMakesNoBlocks(t *testing.T) {
	// given
	// ... a session on a server with a plugin that runs
	ps := servePlugins(t, `plugin("p", "ok")`, nil)
	ps.await(up("p", 0))
	c, _ := dialRevision(t, socketIn(ps.dir), `{"type":"hello","api_revision":43}`)
	res, _ := c.call(t, "session.create", `{}`)
	var created struct {
		SessionID string `json:"session_id"`
	}
	json.Unmarshal(res, &created)
	c.call(t, "session.attach", `{"session_id":"`+created.SessionID+`"}`)
	blocks := func() int {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		return len(ps.blocks)
	}
	before := blocks()

	// when
	// ... a client lists the creators, asks for a block of the plugin's,
	// and for a window with a shell beside one
	list, _ := c.call(t, "block_creator.list", `{}`)
	_, blockErr := c.call(t, "session.new_block", `{"session_id":"`+created.SessionID+`","flavor":"com.example.p.page"}`)
	_, windowErr := c.call(t, "session.new_window", `{"session_id":"`+created.SessionID+`","layout":{"split":{"direction":"horizontal","before":{"block":{"flavor":"com.superlogical.terminal.shell"}},"after":{"block":{"flavor":"com.example.p.page"}}}}}`)

	// then
	// ... the list says why not, both are refused for it, and no block came
	// of them
	if !strings.Contains(string(list), `"reason":"plugin_blocks_unsupported","state":"unavailable"`) {
		t.Errorf("the creators are %s", list)
	}
	for _, err := range []*wireError{blockErr, windowErr} {
		if err == nil || err.Code != CodeBlockUnavailable {
			t.Errorf("a block of the plugin's gives %+v, want %s", err, CodeBlockUnavailable)
		}
	}
	if after := blocks(); after != before {
		t.Errorf("%d blocks run, want %d", after, before)
	}
}

// TestPluginsStopSlowly checks that while a plugin takes its time to stop
// with the server, a block that ends stays among the saved ones, and that
// the socket goes only once another server can start.
func TestPluginsStopSlowly(t *testing.T) {
	// given
	// ... a server with a plugin that ignores shutdown, and a session with
	// one program
	ps := servePlugins(t, `plugin("p", "mute")`, func(pt *pluginTimes) { pt.stopGrace = 700 * time.Millisecond })
	ps.await(up("p", 0))
	attachedTo(t, ps.client, "readline")
	ps.mu.Lock()
	var program *block
	for _, b := range ps.blocks {
		program = b
	}
	ps.mu.Unlock()
	state := func() string { b, _ := os.ReadFile(filepath.Join(ps.dir, "state.json")); return string(b) }

	// when
	// ... the server stops, and the program ends meanwhile
	ps.shutdown()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(state(), `"readline"`) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	_, socketErr := os.Stat(socketIn(ps.dir))
	program.input([]byte("\r"))
	for _, err := os.Stat(socketIn(ps.dir)); err == nil; _, err = os.Stat(socketIn(ps.dir)) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the lock goes right after the socket
	lock, err := os.OpenFile(filepath.Join(ps.dir, "server.lock"), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	// then
	// ... the socket was there while the plugin stopped, the lock went with
	// it, and the program's block is saved
	if socketErr != nil {
		t.Errorf("the socket went before the plugin: %v", socketErr)
	}
	if err := LockFile(lock); err != nil {
		t.Errorf("another server cannot start once the socket is gone: %v", err)
	}
	if !strings.Contains(state(), `"readline"`) {
		t.Errorf("the saved sessions lost the block: %s", state())
	}
}

// TestPluginsEndWithTheServer checks that no process of a plugin, and no
// retry, outlives the server, whatever the plugin is at.
func TestPluginsEndWithTheServer(t *testing.T) {
	// given
	// ... a server with a plugin that has a child, one that has not
	// answered hello, one that ignores shutdown, and one to be retried
	ps := servePlugins(t, `plugin("child", "child") plugin("hang", "hang") plugin("mute", "mute") plugin("p", "exit3")`,
		func(pt *pluginTimes) { pt.backoff, pt.stopGrace = 400*time.Millisecond, 200*time.Millisecond })
	ps.awaitAlive("child", 2)
	ps.awaitAlive("hang", 1)
	ps.awaitAlive("mute", 1)
	for ps.awaitAlive("p", 0); !strings.Contains(ps.states(), "plugin_crashed"); {
		time.Sleep(5 * time.Millisecond)
	}

	// when
	// ... the server stops
	ps.shutdown()
	select {
	case err := <-ps.done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server still runs")
	}

	// then
	// ... none of their processes run, and none starts
	_, before := ps.alive("p")
	time.Sleep(time.Second)
	for _, name := range []string{"child", "hang", "mute", "p"} {
		if alive, _ := ps.alive(name); len(alive) > 0 {
			t.Errorf("plugin %s's processes %v outlive the server", name, alive)
		}
	}
	if _, after := ps.alive("p"); after != before {
		t.Errorf("the plugin started %d times after the server stopped", after-before)
	}
	if err := ps.supervisor.restart("p"); err == nil || err.(*APIError).Code != CodePluginsNotRunning {
		t.Errorf("a restart then gives %v, want %s", err, CodePluginsNotRunning)
	}
}

// TestPluginsBeforeRevision44 checks that a connection at the newest
// revision GoRex speaks, 43, sees nothing of the plugins.
func TestPluginsBeforeRevision44(t *testing.T) {
	// given
	// ... a server with a plugin, and such a connection
	ps := servePlugins(t, `plugin("p", "ok")`, nil)
	ps.await(up("p", 0))
	c, _ := dialRevision(t, socketIn(ps.dir), `{"type":"hello","api_revision":43}`)

	// when
	// ... it asks for the status, and for a restart
	status, _ := c.call(t, "server.status", `{}`)
	_, err := c.call(t, "server.plugin_restart", `{"name":"p"}`)

	// then
	// ... the one has no plugins, and the other is not there yet, nor in
	// the server's help
	if slices.ContainsFunc(helpAll(nil).Methods, func(m MethodHelp) bool { return m.Name == "server.plugin_restart" }) {
		t.Error("the help offers a method that no connection can call")
	}
	if strings.Contains(string(status), "plugins") {
		t.Errorf("the status shows plugins: %s", status)
	}
	if err == nil || err.Code != CodeRevisionTooLow {
		t.Errorf("the restart gives %+v, want %s", err, CodeRevisionTooLow)
	}
}

// TestPluginLine checks that text a plugin gives is passed on as one line
// of bounded length.
func TestPluginLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"v1\n2\x07", "v1 2"},
		{"red\x1b[31m\u0085\u2028x", "red [31m \u2028x"},
		{strings.Repeat("x", 255) + " y", strings.Repeat("x", 255)},
		{"a\xffb", "a\uFFFDb"},
		{"x" + strings.Repeat("é", 200), "x" + strings.Repeat("é", 127)},
	}
	for _, tt := range tests {
		// given
		// ... text from a plugin

		// when
		// ... it is made fit to show
		got := pluginLine(tt.in)

		// then
		// ... it holds no control characters, and at most 256 bytes
		if got != tt.want {
			t.Errorf("pluginLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
