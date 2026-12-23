//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestDifferentialExecStopsChildren runs, in a configuration file's
// actions on a throwaway Rex and a GoRex server, commands that start a
// program of their own, stops each command the ways a script can, and
// compares what each action gave and whether the command's program
// outlived it.
func TestDifferentialExecStopsChildren(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()

	// when
	// ... on each, the actions run
	rex, ours := stopChildren(t, socketIn(rexDir), rexDir), stopChildren(t, socketIn(ourDir), ourDir)

	// then
	// ... each action went the same way on both
	t.Logf("Rex:\n%s", rex)
	if rex != ours {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, ours)
	}
}

// stopChildren runs, on the server listening on sock whose configuration
// file is init.lua in dir, actions whose command starts a program that
// sleeps and writes its PID to a file, and says for each what the action
// returned, how long it took, and whether that program was still running a
// moment after.
func stopChildren(t *testing.T, sock, dir string) string {
	t.Helper()
	pidFile := filepath.Join(dir, "pid")
	// command starts the program by the step start, and then does steps.
	command := func(start string, steps ...string) string {
		var words []string
		for _, w := range standin(append([]string{start, pidFile, "300"}, steps...)...) {
			words = append(words, strconv.Quote(w))
		}
		return "{" + strings.Join(words, ", ") + "}"
	}
	untilStarted := `while not rex.fs.exists(` + strconv.Quote(pidFile) + `) do h:wait(0.05) end`
	cases := []struct{ name, run string }{
		{"timeout", `return rex.exec(` + command("start", "sleep", "300") + `, { timeout = 1 })`},
		{"kill", `local h = rex.exec.start(` + command("start", "sleep", "300") + `) ` + untilStarted + ` h:kill() return h:wait()`},
		{"end", `local h = rex.exec.start(` + command("start", "sleep", "300") + `) ` + untilStarted + ` return "started"`},
		{"own", `return rex.exec(` + command("start", "print", "hi") + `)`},
		{"leaves", `return rex.exec(` + command("startaway", "sleep", "300") + `, { timeout = 1 })`},
	}
	var lua strings.Builder
	for _, cc := range cases {
		fmt.Fprintf(&lua, "rex.action{ name = %q, title = %q, run = function(ctx, args)\n  %s\nend }\n", cc.name, cc.name, cc.run)
	}
	writeFile(t, filepath.Join(dir, "init.lua"), lua.String())
	app, err := dialSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	must(t, app, "server.config_reload", map[string]any{}, nil)
	var out strings.Builder
	for _, cc := range cases {
		os.Remove(pidFile)
		began := time.Now()
		var res json.RawMessage
		err := app.Call("client.action", map[string]any{"action": cc.name}, &res)
		took := time.Since(began).Round(500 * time.Millisecond)
		alive := false
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil {
				t.Fatalf("%s: the program's PID %q: %v", cc.name, b, err)
			}
			time.Sleep(500 * time.Millisecond)
			alive = processAlive(pid)
			if alive {
				if p, err := os.FindProcess(pid); err == nil {
					p.Kill()
				}
			}
		}
		fmt.Fprintf(&out, "%s: %s %v in %v; program running %v\n", cc.name, res, err, took, alive)
	}
	return out.String()
}
