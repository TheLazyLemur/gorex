//go:build darwin || freebsd || linux

package rex

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDifferentialReloadEndsAction runs an action that waits for a
// program on a throwaway Rex and a GoRex server, reloads the
// configuration file while it waits, and compares how each went.
func TestDifferentialReloadEndsAction(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()

	// when
	// ... on each, an action starts a program, and the file is reloaded once it runs
	rex, ours := reloadDuringAction(t, filepath.Join(rexDir, "server.sock"), rexDir), reloadDuringAction(t, socketIn(ourDir), ourDir)

	// then
	// ... each reload returned at once and failed the action the same way
	t.Logf("Rex: %s", rex)
	if rex != ours {
		t.Errorf("Rex: %s\nGoRex: %s", rex, ours)
	}
}

// reloadDuringAction runs, on the server listening on sock whose
// configuration file is init.lua in dir, an action that waits 10 seconds
// for a program, reloads the file once the program runs, and says how
// the reload and the action went.
func reloadDuringAction(t *testing.T, sock, dir string) string {
	t.Helper()
	marker := filepath.Join(dir, "started")
	writeFile(t, filepath.Join(dir, "init.lua"), `rex.action{ name = "slow", title = "Slow", run = function(ctx, args)
  rex.exec({ "/bin/sh", "-c", 'touch "$0"; exec sleep 10', args.marker })
  return "done"
end }
`)
	app, err := dialSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	must(t, app, "server.config_reload", map[string]any{}, nil)
	acted := make(chan error, 1)
	go func() {
		acted <- app.Call("client.action", map[string]any{"action": "slow", "args": map[string]any{"marker": marker}}, nil)
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the action's program never started")
		}
	}
	began := time.Now()
	reload := app.Call("server.config_reload", map[string]any{}, nil)
	quick := time.Since(began) < 5*time.Second
	var action error
	select {
	case action = <-acted:
	case <-time.After(15 * time.Second):
		t.Fatal("the action never ended")
	}
	return fmt.Sprintf("reload %v, at once %v; action %#v", reload, quick, action)
}
