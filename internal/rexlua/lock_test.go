package rexlua

import (
	gocontext "context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// askHost is a benchHost whose Prompt says it was asked, then waits to be
// released.
type askHost struct {
	benchHost
	asked, release chan struct{}
}

func (h askHost) Prompt(gocontext.Context, string, Prompt, time.Duration) Answer {
	h.asked <- struct{}{}
	<-h.release
	return Answer{}
}

// A key function that runs while an action waits for an answer
// ends with its own locks, not the waiting action's.
func TestLockOfAnActionWaitingSurvivesAKeyFunction(t *testing.T) {
	// given
	// ... an action that takes a lock, asks, then tries the lock again, and
	// ... a key function that takes the same lock
	path := filepath.Join(t.TempDir(), "init.lua")
	src := `rex.action{ name = "a", title = "A", run = function()
  local lock = rex.lock("L")
  rex.ui.input{ title = "T" }
  return type(rex.lock("L"))
end }
rex.bind("ctrl+k", function() rex.lock("L") end)`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c := LoadConfig(path, nil, nil)
	defer c.Close()
	if len(c.Diagnostics) != 0 {
		t.Fatalf("the file is wrong: %+v", c.Diagnostics)
	}
	host := askHost{asked: make(chan struct{}), release: make(chan struct{})}
	type result struct {
		res []byte
		err error
	}
	done := make(chan result)
	go func() {
		res, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "a", nil, Scope{}, "test", host)
		done <- result{res, err}
	}()
	<-host.asked

	// when
	// ... the key function runs while the action waits, and the action goes on
	if _, err := c.Lua.Press(gocontext.Background(), [][]string{{"ctrl+k"}}, nil, nil, host, Scope{}); err != nil {
		t.Fatal(err)
	}
	close(host.release)
	got := <-done

	// then
	// ... the action still held its lock: it found the name busy
	if got.err != nil || string(got.res) != `"nil"` {
		t.Fatalf("the action returned %s, %v; want \"nil\"", got.res, got.err)
	}
}

// A key function that runs while an action waits for an answer
// leaves the waiting action's programs running.
func TestProgramOfAnActionWaitingSurvivesAKeyFunction(t *testing.T) {
	// given
	// ... an action that starts a short program, asks, then reports how
	// ... the program ended, and a key function
	path := filepath.Join(t.TempDir(), "init.lua")
	src := `rex.action{ name = "a", title = "A", run = function()
  local h = rex.exec.start{ "sleep", "0.2" }
  rex.ui.input{ title = "T" }
  return tostring(h:wait().ok)
end }
rex.bind("ctrl+k", function() end)`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c := LoadConfig(path, nil, nil)
	defer c.Close()
	if len(c.Diagnostics) != 0 {
		t.Fatalf("the file is wrong: %+v", c.Diagnostics)
	}
	host := askHost{asked: make(chan struct{}), release: make(chan struct{})}
	type result struct {
		res []byte
		err error
	}
	done := make(chan result)
	go func() {
		res, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "a", nil, Scope{}, "test", host)
		done <- result{res, err}
	}()
	<-host.asked

	// when
	// ... the key function runs while the action waits, and the action goes on
	if _, err := c.Lua.Press(gocontext.Background(), [][]string{{"ctrl+k"}}, nil, nil, host, Scope{}); err != nil {
		t.Fatal(err)
	}
	close(host.release)
	got := <-done

	// then
	// ... the program ran to its end, not stopped
	if got.err != nil || string(got.res) != `"true"` {
		t.Fatalf("the action returned %s, %v; want \"true\"", got.res, got.err)
	}
}
