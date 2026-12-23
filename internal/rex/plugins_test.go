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
cd "$(dirname "$0")" || exit 9
echo $$ >> "$1.pids"
say() { printf '%s\n' "$1" >&4; }
case $2 in
exit3) exit 3 ;;
refuse) say '{"type":"bye","reason":"bad\nsettings"}'; exit 0 ;;
newer) say '{"type":"welcome","api_revision":999,"creators":[]}' ;;
hang) exec sleep 60 ;;
esac
printf '%s' '{"type":"welcome","api_revision":1,"version":"v1\u0007","creators":[
{"name":"com.example.'$1'","title":"T","description":"D.","flavors":[{"name":"page","title":"Page"}]},
{"name":"com.superlogical.'$1'","title":"T","description":"D.","flavors":[{"name":"page","title":"Page"}]}]}' | tr -d '\n' >&4
say ''
case $2 in
leave) say '{"type":"bye","reason":"done"}'; exit 0 ;;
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
	declare := fmt.Sprintf(`local function plugin(name, what, more)
  local e = { name = name, command = { %q, name, what } }
  for k, v in pairs(more or {}) do e[k] = v end
  rex.plugin(e)
end
`, filepath.Join(ps.dir, "plugin"))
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
	ps.reload(`plugin("a", "ok", { enabled = false })`)
	ps.await(disabled)
	ps.awaitAlive("a", 0)
	why := ps.creatorAvailability(creators[0])
	ps.reload(`plugin("a", "ok") plugin("b", "ok")`)

	// then
	// ... its creators said why meanwhile, it runs again, and an entry
	// that is back is a new plugin
	if why == nil || why.Reason != "plugin_disabled" {
		t.Errorf("the disabled plugin's creator is unavailable for %+v", why)
	}
	ps.await(up("a", 2), up("b", 0))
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

// TestPluginNewProgram checks that a plugin restarts once its program
// changes on disk.
func TestPluginNewProgram(t *testing.T) {
	// given
	// ... a server that looks at the programs often, with a plugin
	ps := servePlugins(t, `plugin("p", "ok")`, func(pt *pluginTimes) { pt.programs = 20 * time.Millisecond })
	ps.await(up("p", 0))

	// when
	// ... an update puts another file in the program's place
	path := filepath.Join(ps.dir, "plugin")
	os.WriteFile(path+".new", []byte(strings.Replace(pluginProgram, "v1", "v2", 1)), 0o700)
	os.Rename(path+".new", path)

	// then
	// ... the new one runs
	ps.await(strings.Replace(up("p", 1), "v1", "v2", 1))
	ps.awaitAlive("p", 1)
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
	// ... the one has no plugins, and the other is not there yet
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
		{"red\x1b[31m\u0085\u2028x", "red [31m  x"},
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
