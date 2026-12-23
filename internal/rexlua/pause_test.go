package rexlua

import (
	gocontext "context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// loadPausing loads a configuration file of src for a test.
func loadPausing(t *testing.T, src string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "init.lua")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	c := LoadConfig(path, nil, nil)
	t.Cleanup(c.Close)
	if len(c.Diagnostics) != 0 {
		t.Fatalf("the file is wrong: %+v", c.Diagnostics)
	}
	return c
}

// A key function runs while an action waits for a program that hangs.
func TestKeyFunctionRunsWhileAnActionWaitsForAProgram(t *testing.T) {
	// given
	// ... an action waiting for a program that runs for a minute
	c := loadPausing(t, `rex.action{ name = "hung", title = "Hung", run = function() rex.exec{ "sleep", "60" } end }
rex.bind("ctrl+k", function() return true end)`)
	ctx, cancel := gocontext.WithCancel(gocontext.Background())
	done := make(chan error)
	go func() {
		_, _, err := c.Lua.Act(ctx, time.Minute, "hung", nil, Scope{}, "test", benchHost{})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)

	// when
	// ... a key bound to a function is pressed
	pressed := make(chan bool)
	go func() {
		took, _ := c.Lua.Press(gocontext.Background(), [][]string{{"ctrl+k"}}, nil, nil, benchHost{}, Scope{})
		pressed <- took
	}()

	// then
	// ... its function runs at once, and the action ends as its caller goes
	select {
	case took := <-pressed:
		if !took {
			t.Fatal("the key function did not take the key")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the key function waited for the action's program")
	}
	cancel()
	if err := <-done; !errors.Is(err, gocontext.Canceled) {
		t.Fatalf("the action ended with %v; want it cancelled", err)
	}
}

// The time an action sleeps counts against its time limit.
func TestSleepCountsAgainstTheActionsLimit(t *testing.T) {
	// given
	// ... an action that sleeps a minute
	c := loadPausing(t, `rex.action{ name = "long", title = "Long", run = function() rex.sleep(60) end }`)

	// when
	// ... it runs with a limit of 100 ms
	began := time.Now()
	_, _, err := c.Lua.Act(gocontext.Background(), 100*time.Millisecond, "long", nil, Scope{}, "test", benchHost{})

	// then
	// ... it fails with the deadline, once the limit is past
	if !errors.Is(err, gocontext.DeadlineExceeded) || time.Since(began) > 5*time.Second {
		t.Fatalf("the action ended with %v after %v; want the deadline after 100 ms", err, time.Since(began))
	}
}

// An action that returns rex.exec's result, a tail call that pauses,
// returns it once the program ends.
func TestActionReturnsWhatItPausedFor(t *testing.T) {
	// given
	// ... an action whose last call waits for a program
	c := loadPausing(t, `rex.action{ name = "echo", title = "Echo", run = function() return rex.exec{ "echo", "hi" } end }`)

	// when
	// ... it runs
	res, _, err := c.Lua.Act(gocontext.Background(), time.Minute, "echo", nil, Scope{}, "test", benchHost{})

	// then
	// ... its result is the program's
	if err != nil || !strings.Contains(string(res), `"stdout":"hi\n"`) {
		t.Fatalf("the action returned %s, %v; want the program's output", res, err)
	}
}
