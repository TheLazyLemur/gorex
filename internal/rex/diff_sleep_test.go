//go:build darwin || freebsd || linux

package rex

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// sleepCase is an action of testdata/config/sleep.lua that a CLI
// connection runs and, with during, another action a second connection
// runs 0.3 s later, while the first may still pause.
type sleepCase struct {
	name, action, during string
}

var sleepCases = []sleepCase{
	{"a sleeping action lets another run", "sleeper", "quick"},
	{"an action waiting for rex.exec lets another run", "slowexec", "quick"},
	{"a lock and a program last through a sleep", "kept", "try"},
	{"what rex.sleep and rex.time_left give", "paused", ""},
	{"rex.exec in a metamethod or an iterator", "execwithin", ""},
	{"rex.sleep in a metamethod", "sleepindex", ""},
	{"rex.sleep in an iterator", "sleepiterator", ""},
}

// TestDifferentialSleep runs each sleep case against a throwaway Rex and
// a GoRex server, and compares what each action returned, in the order
// the actions ended.
func TestDifferentialSleep(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server whose configuration file
	// ... defines actions that pause
	text, err := os.ReadFile(fixture("sleep.lua"))
	if err != nil {
		t.Fatal(err)
	}
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()
	socks := map[string]string{"Rex": socketIn(rexDir), "GoRex": socketIn(ourDir)}
	for name, dir := range map[string]string{"Rex": rexDir, "GoRex": ourDir} {
		writeFile(t, filepath.Join(dir, "init.lua"), string(text))
		var reload map[string]any
		app, err := dialSocket(socks[name])
		if err != nil {
			t.Fatal(err)
		}
		must(t, app, "server.config_reload", map[string]any{}, &reload)
		app.Close()
		if d := reload["diagnostics"].([]any); len(d) != 0 {
			t.Fatalf("%s found the configuration wrong: %v", name, d)
		}
	}

	// when
	// ... each case runs on each server, the servers side by side
	heard := map[string][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, sock := range socks {
		wg.Go(func() {
			var out []string
			for _, sc := range sleepCases {
				out = append(out, runSleep(t, sock, sc))
			}
			mu.Lock()
			heard[name] = out
			mu.Unlock()
		})
	}
	wg.Wait()

	// then
	// ... each case went the same way on each
	for i, sc := range sleepCases {
		t.Logf("%s\n  Rex:   %s", sc.name, heard["Rex"][i])
		if heard["Rex"][i] != heard["GoRex"][i] {
			t.Errorf("case %q differs:\n  Rex:   %s\n  GoRex: %s", sc.name, heard["Rex"][i], heard["GoRex"][i])
		}
	}
}

// runSleep runs a sleep case against the server listening on sock, and
// returns what each action returned, in the order they ended, its
// result's object keys sorted.
func runSleep(t *testing.T, sock string, sc sleepCase) string {
	t.Helper()
	var mu sync.Mutex
	var ended []string
	run := func(action string) {
		cli, err := DialCLI(context.Background(), sock)
		if err != nil {
			t.Error(err)
			return
		}
		defer cli.Close()
		var res actionOut
		err = cli.Call("client.action", map[string]any{"action": action}, &res)
		var v any
		json.Unmarshal(res.Result, &v)
		sorted, _ := json.Marshal(v)
		mu.Lock()
		ended = append(ended, fmt.Sprintf("%s: %v %s", action, err, sorted))
		mu.Unlock()
	}
	var wg sync.WaitGroup
	wg.Go(func() { run(sc.action) })
	if sc.during != "" {
		time.Sleep(300 * time.Millisecond)
		run(sc.during)
	}
	wg.Wait()
	return strings.Join(ended, " | ")
}
