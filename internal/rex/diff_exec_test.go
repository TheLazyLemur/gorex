//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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

// TestDifferentialExecFindsInGivenPath runs, in actions on a throwaway
// Rex and a GoRex server that run in standin's directory, standin by its
// bare name with each PATH in env, which the servers' own PATH lacks.
// Neither looks in an entry that is relative or empty.
func TestDifferentialExecFindsInGivenPath(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server in standin's directory, and an
	// ... action for each PATH
	testHome(t)
	dir := filepath.Dir(standinBin)
	t.Chdir(dir)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()
	sep := string(filepath.ListSeparator)
	paths := []string{dir, "." + sep + dir, sep + dir, ".", sep, "", filepath.Join("..", filepath.Base(dir))}
	var init string
	for i, path := range paths {
		init += fmt.Sprintf(`rex.action{ name = "path%d", title = "path", run = function()
  local r, err = rex.exec({ "standin", "print", "hi" }, { env = { PATH = %s } })
  return { r, err }
end }
`, i, strconv.Quote(path))
	}

	// when
	// ... each runs them
	run := func(dir string) string {
		writeFile(t, filepath.Join(dir, "init.lua"), init)
		app, err := dialSocket(socketIn(dir))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		must(t, app, "server.config_reload", map[string]any{}, nil)
		var out strings.Builder
		for i, path := range paths {
			var res json.RawMessage
			must(t, app, "client.action", map[string]any{"action": fmt.Sprintf("path%d", i)}, &res)
			fmt.Fprintf(&out, "%q: %s\n", path, res)
		}
		return out.String()
	}
	rex, ours := run(rexDir), run(ourDir)

	// then
	// ... each found standin with the same ones
	t.Logf("Rex:\n%s", rex)
	if rex != ours {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, ours)
	}
}

// TestDifferentialDoStopsChildren runs the same commands from rex do, in
// Rex's CLI and GoRex's, and compares what each script gave and whether
// the command's program outlived it.
func TestDifferentialDoStopsChildren(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... a throwaway Rex server, which both CLIs reach
	dir := startRex(t)
	pidFile := filepath.Join(dir, "pid")

	// when
	// ... each CLI runs each script
	run := func(bin string) string {
		var out strings.Builder
		for _, sc := range stopCases(t, pidFile) {
			os.Remove(pidFile)
			args := []string{"do", "-e", sc.run}
			cmd := guardedCmd(t, bin, socketIn(dir), nil, args...)
			// In a group of its own, as a script's kill may reach the whole group.
			interruptible(cmd)
			var text bytes.Buffer
			cmd.Stdout, cmd.Stderr = &text, &text
			err := finish(t, cmd, args, nil)
			fmt.Fprintf(&out, "%s: %s %v; program running %v\n", sc.name, text.String(), err, outlived(t, pidFile))
			t.Logf("%s so far:\n%s", bin, out.String())
		}
		return out.String()
	}
	rex, ours := run(bin), run(gorexCLIBin(t))

	// then
	// ... each script went the same way in both
	t.Logf("Rex:\n%s", rex)
	if rex != ours {
		t.Errorf("Rex:\n%s\nGoRex:\n%s", rex, ours)
	}
}

// stopCase is Lua that starts a command and stops it in a way of its own.
type stopCase struct{ name, run string }

// stopCases are the ways a script can stop a command that starts a
// program that sleeps and writes its PID to pidFile.
func stopCases(t *testing.T, pidFile string) []stopCase {
	t.Helper()
	// A program's first start is slow on macOS, and would use up a timeout.
	if err := exec.Command(standinBin).Run(); err != nil {
		t.Fatal(err)
	}
	command := func(steps ...string) string {
		var words []string
		for _, w := range standin(steps...) {
			words = append(words, strconv.Quote(w))
		}
		return "{" + strings.Join(words, ", ") + "}"
	}
	started := func(cmd, opts string) string {
		return `local h = rex.exec.start(` + cmd + `, {` + opts + `}) while not rex.fs.exists(` + strconv.Quote(pidFile) + `) do h:wait(0.05) end `
	}
	waits := command("start", pidFile, "300", "sleep", "300")
	// brief ends by itself, for when nothing stops it.
	brief := command("start", pidFile, "300", "sleep", "3")
	// leaves ends at once, and its program still holds its output open.
	leaves := command("start", pidFile, "300")
	const kill = `local ok, err = h:kill() return { ok = ok, err = err }`
	cases := []stopCase{
		{"timeout", `return rex.exec(` + waits + `, { timeout = 2 })`},
		{"kill", started(waits, "") + `h:kill() return h:wait()`},
		{"kill_hup", started(waits, "") + `h:kill("SIGHUP") return h:wait()`},
		{"end", started(brief, "") + `return "started"`},
		{"end_detached", started(brief, "detach = true") + `return "started"`},
		{"own", `return rex.exec(` + command("start", pidFile, "300", "print", "hi") + `)`},
		// Stopped twice, and once it has ended. What the second h:kill gives
		// is not compared: Rex's fails on Windows if the first is not done.
		{"kill_twice", started(waits, "") + `h:kill() h:kill() return h:wait()`},
		{"kill_ended", started(leaves, "") + `h:wait() ` + kill},
		// A program its program starts, and one that leaves its group or job.
		{"timeout_deep", `return rex.exec(` + command("run", standinBin, "start", pidFile, "300", "sleep", "3") + `, { timeout = 2 })`},
		{"timeout_left", `return rex.exec(` + command("startaway", pidFile, "300", "sleep", "300") + `, { timeout = 2 })`},
	}
	// Stopped once it has ended by itself, while the program it left still
	// holds its output open.
	cases = append(cases,
		stopCase{"kill_leaving", started(leaves, "") + `rex.sleep(0.4) ` + kill},
		stopCase{"end_leaving", started(leaves, "") + `rex.sleep(0.4) return "started"`},
		stopCase{"timeout_leaving", `return rex.exec(` + leaves + `, { timeout = 0.7 })`},
		// The same of one that ended by a signal, stopped twice.
		stopCase{"kill_signalled_leaving", started(command("start", pidFile, "300", "kill"), "") + `rex.sleep(0.4) h:kill() h:kill("SIGKILL") return h:wait()`})
	return cases
}

// outlived says whether the program whose PID pidFile holds still runs a
// moment later, and ends it.
func outlived(t *testing.T, pidFile string) bool {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(b))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(pid) {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	p.Kill()
	return true
}

// stopChildren runs, on the server listening on sock whose configuration
// file is init.lua in dir, an action for each of stopCases, and says for
// each what the action returned, whether it did so long before the
// command's program would end by itself, and whether that program outlived
// it.
func stopChildren(t *testing.T, sock, dir string) string {
	t.Helper()
	pidFile := filepath.Join(dir, "pid")
	cases := stopCases(t, pidFile)
	var lua strings.Builder
	for _, sc := range cases {
		fmt.Fprintf(&lua, "rex.action{ name = %q, title = %q, run = function(ctx, args)\n  %s\nend }\n", sc.name, sc.name, sc.run)
	}
	writeFile(t, filepath.Join(dir, "init.lua"), lua.String())
	app, err := dialSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	must(t, app, "server.config_reload", map[string]any{}, nil)
	var out strings.Builder
	for _, sc := range cases {
		os.Remove(pidFile)
		began := time.Now()
		var res json.RawMessage
		err := app.Call("client.action", map[string]any{"action": sc.name}, &res)
		took := time.Since(began)
		t.Logf("%s took %v", sc.name, took)
		fmt.Fprintf(&out, "%s: %s %v soon %v; program running %v\n", sc.name, res, err, took < 10*time.Second, outlived(t, pidFile))
	}
	return out.String()
}
