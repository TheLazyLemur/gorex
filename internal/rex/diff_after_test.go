//go:build darwin || freebsd || linux || windows

package rex

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// afterNotes is the Lua every file below starts with: note appends a line
// to the file out in the server's directory, and loads counts the loads
// the file has been through.
const afterNotes = `
local out = "@DIR@/out"
local function note(s) rex.fs.write(out, (rex.fs.exists(out) and rex.fs.read(out) or "") .. s .. "\n") end
local loads = 1
if rex.fs.exists(out) then loads = select(2, rex.fs.read(out):gsub("load ", "")) + 1 end
note("load " .. loads)
`

// afterTimerLog is the line a timer callback's failure logs, whatever the
// log's own format.
var afterTimerLog = regexp.MustCompile(`rex\.after: a timer callback failed: \S+: \S+ \S+ \S+`)

// afterRun starts a throwaway Rex and a GoRex server on file, which has
// @DIR@ for the server's directory, runs steps on each, and returns what
// each noted, with the timer failures it logged.
func afterRun(t *testing.T, file string, steps func(c *Client, dir string, wait func(time.Duration))) map[string]string {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	got := map[string]string{}
	for _, server := range []string{"Rex", "GoRex"} {
		dir := testDir(t)
		writeFile(t, filepath.Join(dir, "init.lua"), strings.ReplaceAll(file, "@DIR@", filepath.ToSlash(dir)))
		var logged func() string
		var c *Client
		stop := func() { c.Close() }
		if server == "Rex" {
			runRex(t, bin, dir)
			if c, err = dialSocket(socketIn(dir)); err != nil {
				t.Fatal(err)
			}
			logged = func() string { b, _ := os.ReadFile(filepath.Join(dir, "rex.log")); return string(b) }
		} else {
			var buf lockedBuffer
			log.SetOutput(&buf)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })
			var done chan error
			c, done = serveAt(t, dir)
			stop = func() { c.Shutdown(); <-done }
			logged = buf.String
		}
		var text strings.Builder
		wait := func(d time.Duration) {
			time.Sleep(d)
			b, _ := os.ReadFile(filepath.Join(dir, "out"))
			text.WriteString("-- " + d.String() + "\n" + strings.ReplaceAll(string(b), filepath.ToSlash(dir), "DIR"))
		}
		steps(c, dir, wait)
		stop()
		text.WriteString("-- logged\n" + strings.Join(afterTimerLog.FindAllString(logged(), -1), "\n") + "\n")
		got[server] = text.String()
	}
	return got
}

func reloadConfig(t *testing.T, c *Client) {
	t.Helper()
	must(t, c, "server.config_reload", map[string]any{}, nil)
}

// TestDifferentialConfigAfter checks rex.after in the configuration file
// against a throwaway Rex: when its callbacks run, what a reload does to
// them, what a failing one does, and what they may call.
func TestDifferentialConfigAfter(t *testing.T) {
	cases := []struct {
		name  string
		file  string
		steps func(c *Client, dir string, wait func(time.Duration))
	}{
		{"zero seconds runs once per load, after the file has loaded", afterNotes + `
rex.after(0, function(ctx)
  note("fired " .. rex.json.encode(ctx) .. " " .. tostring(rex.after ~= nil) .. " late=" .. tostring(defined_later))
end)
local gone = rex.after(0, function() note("cancelled timer fired") end)
gone:cancel()
note("cancelled active=" .. tostring(gone:active()))
defined_later = true
`, func(c *Client, dir string, wait func(time.Duration)) {
			wait(500 * time.Millisecond)
			reloadConfig(t, c)
			wait(500 * time.Millisecond)
		}},
		{"a reload drops a pending timer", afterNotes + `
rex.after(0.8, function() note("late from " .. loads) end)
`, func(c *Client, dir string, wait func(time.Duration)) {
			wait(200 * time.Millisecond)
			reloadConfig(t, c)
			wait(1200 * time.Millisecond)
		}},
		{"a reload that fails keeps the pending timers of the file it keeps and runs none of its own", afterNotes + `
rex.action{ name = "kept", title = "Kept", run = function() end }
rex.after(0.8, function() note("late from " .. loads) end)
`, func(c *Client, dir string, wait func(time.Duration)) {
			wait(100 * time.Millisecond)
			writeFile(t, filepath.Join(dir, "init.lua"), strings.ReplaceAll(afterNotes+`
rex.after(0, function() note("timer of the failing file") end)
error("the file fails")
`, "@DIR@", filepath.ToSlash(dir)))
			c.Call("server.config_reload", map[string]any{}, nil)
			wait(1200 * time.Millisecond)
		}},
		{"a failing callback is logged and the others still run", afterNotes + `
rex.after(0, function() error("boom in timer") end)
rex.after(0.1, function() note("after the failure") end)
`, func(c *Client, dir string, wait func(time.Duration)) {
			wait(500 * time.Millisecond)
		}},
		{"what a callback may call", afterNotes + `
local function try(name, f, ...)
  local ok, a = pcall(f, ...)
  note(name .. ": " .. tostring(ok) .. " " .. tostring(a))
end
try("negative", rex.after, -1, function() end)
try("string fn", rex.after, 0, "x")
try("no seconds", rex.after)
try("string seconds", rex.after, "1", function() end)
try("every", function() return rex.every end)
rex.after(0, function()
  try("sessions", function() return #rex.call("session.list").sessions end)
  try("view", function() return type(rex.session.view{ session_id = (rex.call("session.list").sessions[1] or {}).session_id }) end)
  try("view without a session", rex.session.view, {})
  try("every", function() return rex.every end)
  try("wait", function() return rex.wait end)
  try("stop", function() return rex.stop end)
  try("action", rex.action, { name = "late", title = "Late", run = function() end })
  try("set", rex.set, "x", 1)
  try("queue", rex.client.queue, "x")
  try("nested", function() return rex.after(0, function() note("nested fired") end):active() end)
end)
`, func(c *Client, dir string, wait func(time.Duration)) {
			wait(300 * time.Millisecond)
			must(t, c, "session.create", map[string]any{"label": "probe"}, nil)
			reloadConfig(t, c)
			wait(500 * time.Millisecond)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// given
			// ... a throwaway Rex and a GoRex server, each started on the file

			// when
			// ... each runs the steps: waits, reloads and a session made
			got := afterRun(t, tc.file, tc.steps)

			// then
			// ... GoRex noted and logged what Rex did
			t.Logf("Rex:\n%s", got["Rex"])
			if got["GoRex"] != got["Rex"] {
				t.Errorf("Rex:\n%s\nGoRex:\n%s", got["Rex"], got["GoRex"])
			}
		})
	}
}
