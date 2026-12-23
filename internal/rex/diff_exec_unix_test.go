//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDifferentialExecStopsChildren runs, in a configuration file's
// actions on a throwaway Rex and a GoRex server, commands whose shell
// starts a program of its own, stops each command the ways a script can,
// and compares what each action gave and whether the shell's program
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
// file is init.lua in dir, actions whose command is a shell that starts
// sleep and writes its PID to a file, and says for each what the action
// returned, how long it took, and whether sleep was still running a
// moment after.
func stopChildren(t *testing.T, sock, dir string) string {
	t.Helper()
	pidFile := filepath.Join(dir, "pid")
	// shell is a command whose shell starts sleep, script, and then waits.
	shell := func(script string) string {
		return fmt.Sprintf(`{"sh", "-c", %s}`, strconv.Quote("sleep 300 & echo $! > "+pidFile+"; "+script))
	}
	cases := []struct{ name, run string }{
		{"timeout", `return rex.exec(` + shell("wait") + `, { timeout = 1 })`},
		{"kill", `local h = rex.exec.start(` + shell("wait") + `) while not rex.fs.exists(` + strconv.Quote(pidFile) + `) do h:wait(0.05) end h:kill() return h:wait()`},
		{"end", `local h = rex.exec.start(` + shell("wait") + `) while not rex.fs.exists(` + strconv.Quote(pidFile) + `) do h:wait(0.05) end return "started"`},
		{"own", `return rex.exec(` + shell("echo hi") + `)`},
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
				t.Fatalf("%s: sleep's PID %q: %v", cc.name, b, err)
			}
			time.Sleep(500 * time.Millisecond)
			alive = syscall.Kill(pid, 0) == nil
			if alive {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		fmt.Fprintf(&out, "%s: %s %v in %v; sleep running %v\n", cc.name, res, err, took, alive)
	}
	return out.String()
}
