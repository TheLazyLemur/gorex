package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// TestNoConsoleWindows checks that the programs a detached server starts
// for itself, rex.exec's and the probe of a nushell, have no console
// window. The test binary is the test and, with GOREX_TEST_DETACHED, the
// server.
func TestNoConsoleWindows(t *testing.T) {
	if os.Getenv("GOREX_TEST_DETACHED") != "" {
		windowlessServer(t)
		return
	}

	// given
	// ... the test binary started as the server is, detached
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoConsoleWindows$", "-test.v")
	cmd.Env = append(os.Environ(), "GOREX_TEST_DETACHED=1")
	cmd.SysProcAttr = detached()

	// when
	// ... it starts programs that note whether they have a console window
	out, err := cmd.CombinedOutput()

	// then
	// ... those the server starts have none
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// windowlessServer serves an action that runs a console program, runs it
// and the nushell probe, and checks that neither program had a window,
// which one started with no flags has.
func windowlessServer(t *testing.T) {
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	noted := func(name string) string { return filepath.Join(dir, name) }
	writeFile(t, noted("init.lua"), `rex.action{ name = "exec", title = "exec", run = function()
  return rex.exec({`+strconv.Quote(standinBin)+`, "window", `+strconv.Quote(noted("exec"))+`})
end }`)
	must(t, c, "server.config_reload", map[string]any{}, nil)

	must(t, c, "client.action", map[string]any{"action": "exec"}, nil)
	t.Setenv("STANDIN_STEPS", "window "+noted("nushell"))
	nuRunsJobs(standinBin)
	t.Setenv("STANDIN_STEPS", "window "+noted("unflagged"))
	if err := exec.Command(standinBin).Run(); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]string{"exec": "none", "nushell": "none", "unflagged": "window"} {
		got, err := os.ReadFile(noted(name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s's program's console window: %s, want %s", name, got, want)
		}
	}
}

// TestTemporaryPing is #444's own command, for one run.
func TestTemporaryPing(t *testing.T) {
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	writeFile(t, filepath.Join(dir, "init.lua"), `rex.action{ name = "ping", title = "ping", run = function()
  return rex.exec({"cmd", "/c", "start /b ping -t 127.0.0.1 & ping -n 30 127.0.0.1"}, { timeout = 1 })
end }`)
	must(t, c, "server.config_reload", map[string]any{}, nil)
	var res map[string]any
	must(t, c, "client.action", map[string]any{"action": "ping"}, &res)
	out, err := exec.Command("tasklist", "/fi", "imagename eq ping.exe").CombinedOutput()
	t.Logf("%v\n%v\n%s", res, err, out)
	if exec.Command("taskkill", "/f", "/im", "ping.exe").Run() == nil {
		t.Error("ping was left running")
	}
}
