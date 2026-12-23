package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestDifferentialConsoleWindows compares which of the programs a throwaway
// Rex and a GoRex start have a console window: rex.exec's, in an action and
// in rex do, each without a console, as rex server start starts a server,
// and with one; a terminal's own; and the probe of a nushell that is to run
// a program again after a restart. Rex 1.1.0-preview.3 opens a window for
// the probe, and GoRex none.
func TestDifferentialConsoleWindows(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... a program started with no flags by one without a console, which
	// ... has a window
	resumeShells(t)
	noted := filepath.Join(testDir(t), "unflagged")
	plain := exec.Command(standinBin, "run", standinBin, "window", noted)
	plain.SysProcAttr = detached()
	if err := plain.Run(); err != nil {
		t.Fatal(err)
	}
	if got := noteIn(noted); got != "window" {
		t.Fatalf("a program started with no flags has %s", got)
	}

	// when
	// ... each server starts its programs
	rex, ours := consoleWindows(t, bin), consoleWindows(t, gorexCLIBin(t))

	// then
	// ... the same ones have a window on both, but Rex's probe
	t.Logf("Rex: %+v", rex)
	if rex.probe != "window" || ours.probe != "none" {
		t.Errorf("the probe had: Rex %s, want window; GoRex %s, want none", rex.probe, ours.probe)
	}
	rex.probe, ours.probe = "", ""
	if rex != ours {
		t.Errorf("Rex:   %+v\nGoRex: %+v", rex, ours)
	}
}

// consoleNotes says, of each program a server started, whether it had a
// console window, and what the nushell probe's first argument was.
type consoleNotes struct{ exec, execConsole, do, doConsole, terminal, probe, probeArg string }

// consoleWindows starts the rex CLI bin's server detached, runs an action
// that runs a program, and a stand-in nushell whose program a trust rule
// starts again, restarts the server, then starts it with a console, and
// says what had a window.
func consoleWindows(t *testing.T, bin string) consoleNotes {
	t.Helper()
	dir, wrap := testDir(t), testDir(t)
	note := func(name string) string { return filepath.Join(wrap, name) }
	b, err := os.ReadFile(standinBin)
	if err != nil {
		t.Fatal(err)
	}
	nu := filepath.Join(wrap, "nu.exe")
	if err := os.WriteFile(nu, b, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "init.lua"), `rex.action{ name = "exec", title = "exec", run = function()
  return rex.exec({`+strconv.Quote(standinBin)+`, "window", `+strconv.Quote(note("exec"))+`}, { env = { STANDIN_STEPS = false } })
end }`)
	c, stop := startWith(t, bin, dir, detached(), "STANDIN_STEPS=window "+note("probe")+" args "+note("args"))
	must(t, c, "client.action", map[string]any{"action": "exec"}, nil)
	do := func(file string, attr *syscall.SysProcAttr) string {
		cmd := guardedCmd(t, bin, socketIn(dir), nil, "do", "-e", `return rex.exec({`+strconv.Quote(standinBin)+`, "window", `+strconv.Quote(file)+`})`)
		cmd.SysProcAttr = attr
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s do: %v\n%s", bin, err, out)
		}
		return noteIn(file)
	}
	without := do(note("do"), detached())
	console := &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
	with := do(note("doconsole"), console)
	steps := "window " + note("terminal") + " run " + filepath.Join(resumer(t), "claude.exe") + " --resume " + resumeSession
	report := "claude|--resume|" + resumeSession
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: nu, Login: new(bool), Env: EnvVars{
		"STANDIN_STEPS": &steps, "REPORT_ARGV": &report}}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	resumeRecords(t, c, sid, blocks[0], trustedOne)
	stop()
	c, stop = startWith(t, bin, dir, detached(), "STANDIN_STEPS=window "+note("probe")+" args "+note("args"))
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	arg, _, _ := strings.Cut(noteIn(note("args")), "\n")
	probe, terminal, detachedExec := noteIn(note("probe")), noteIn(note("terminal")), noteIn(note("exec"))
	stop()
	if err := os.Remove(note("exec")); err != nil {
		t.Fatal(err)
	}
	c, stop = startWith(t, bin, dir, console, "STANDIN_STEPS=")
	defer stop()
	must(t, c, "client.action", map[string]any{"action": "exec"}, nil)
	return consoleNotes{detachedExec, noteIn(note("exec")), without, with, terminal, probe, arg}
}

// noteIn is what a program wrote to file, once it has, or that it wrote
// none within a while.
func noteIn(file string) string {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(file); err == nil {
			return string(b)
		}
	}
	return "wrote nothing"
}

// startWith starts the server of the rex CLI bin in dir with attr, and env
// added to its environment, and returns a client of it and what stops it,
// its sessions saved.
func startWith(t *testing.T, bin, dir string, attr *syscall.SysProcAttr, env string) (*Client, func()) {
	t.Helper()
	cmd := rexServer(bin, dir, "--restore=true")
	cmd.Env = append(cmd.Env, env)
	cmd.SysProcAttr = attr
	log, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		log.Close()
		close(exited)
	}()
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-exited
	})
	c, err := dialSocket(socketIn(dir))
	for i := 0; err != nil && i < 250; i++ {
		time.Sleep(20 * time.Millisecond)
		c, err = dialSocket(socketIn(dir))
	}
	if err != nil {
		b, _ := os.ReadFile(log.Name())
		t.Fatalf("%s did not start: %v\n%s", bin, err, b)
	}
	return c, func() {
		rexSaved(dir, time.Now())
		c.Shutdown()
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			t.Errorf("%s still runs after it was asked to stop", bin)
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
