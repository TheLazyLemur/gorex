//go:build unix

package rex

import (
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// loginPathInit gives rex.exec.login_path's answer as two actions: lp asks
// from the body of the action, where the call waits for the shell, and
// protected asks through pcall, which cannot wait.
const loginPathInit = `
local function answer(v, err) return { path = v, err = err } end
rex.action{ name = "lp", title = "lp", run = function() return answer(rex.exec.login_path()) end }
rex.action{ name = "protected", title = "protected", run = function() return answer(select(2, pcall(rex.exec.login_path))) end }
`

// loginPathLoadInit asks as the file loads, first through pcall, and gives
// both answers as actions.
const loginPathLoadInit = `
local _, protected_path, protected_err = pcall(rex.exec.login_path)
local at_load, load_err = rex.exec.login_path()
rex.action{ name = "loaded", title = "loaded", run = function() return { path = at_load, err = load_err } end }
rex.action{ name = "protected_at_load", title = "protected", run = function() return { path = protected_path, err = protected_err } end }
`

// loginPathHome makes the startup files of the shells a throwaway account
// reads, each of which puts /rexprobe/... on its PATH, and then does what
// probe-mode in the home says: fail, hang or empty the PATH.
func loginPathHome(t *testing.T, home string) {
	t.Helper()
	// zsh reads .zshenv and then .zprofile; bash reads .bash_profile.
	writeFile(t, filepath.Join(home, ".zshenv"), "PATH=\"/rexprobe/env:$PATH\"; export PATH\n")
	login := `case $(cat "$HOME/probe-mode" 2>/dev/null) in
fail) exit 3;;
hang) sleep 100;;
empty) PATH=; export PATH;;
*) PATH="/rexprobe/login:$PATH"; export PATH;;
esac
echo "startup file noise"
`
	writeFile(t, filepath.Join(home, ".zprofile"), login)
	writeFile(t, filepath.Join(home, ".bash_profile"), login)
	writeFile(t, filepath.Join(home, "probe-mode"), "ok")
}

// differLoginPath runs the cases through Rex's CLI against a Rex server,
// and then through GoRex's against a GoRex server, one after the other,
// as both servers' shells read the startup files of the same home, and
// reports each that ends differently. Each server loads init as its
// configuration file, with the startup files in mode.
func differLoginPath(t *testing.T, home, init, mode string, cases []cliCase) {
	t.Helper()
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	var rex, gorex cliLane
	start := func(dir string) {
		loginPathHome(t, home)
		writeFile(t, filepath.Join(home, "probe-mode"), mode)
		writeFile(t, filepath.Join(dir, "init.lua"), init)
	}
	{
		dir := testDir(t)
		start(dir)
		stop := runRex(t, rexBin, dir)
		c, err := dialSocket(socketIn(dir))
		if err != nil {
			t.Fatal(err)
		}
		rex = runLane(t, socketIn(dir), c, cases, rexBin)
		c.Close()
		stop()
	}
	{
		dir := testDir(t)
		start(dir)
		c, _ := serveAt(t, dir)
		gorex = runLane(t, socketIn(dir), c, cases, gorexCLIBin(t))
		c.Shutdown()
	}
	if len(rex.outcomes) != len(cases) || len(gorex.outcomes) != len(cases) {
		t.Fatalf("of %d cases, Rex's CLI ran %d, GoRex's %d", len(cases), len(rex.outcomes), len(gorex.outcomes))
	}
	for i, cc := range cases {
		if rex.outcomes[i] != gorex.outcomes[i] {
			t.Errorf("rex %q differs:\nRex's CLI:   %+v\nGoRex's CLI: %+v\nstderr: %q\nand %q", cc.args, rex.outcomes[i], gorex.outcomes[i], rex.stderr[i], gorex.stderr[i])
		}
	}
}

// TestLoginPathDifferential is rex.exec.login_path (#332) against Rex's, in
// a home whose startup files add to PATH: the lookup, which the first ask
// starts and the next finds, the PATH kept, what a shell that fails, hangs
// or reports no PATH gives, and where it works.
func TestLoginPathDifferential(t *testing.T) {
	home := testHome(t)
	// given
	// ... a case that sets what the startup files do, after a wait
	probe := func(action, mode string, wait time.Duration) cliCase {
		return cliCase{args: []string{"do", action}, before: func(t *testing.T, _ *Client) {
			time.Sleep(wait)
			writeFile(t, filepath.Join(home, "probe-mode"), mode)
		}}
	}
	// ... Rex's CLI and GoRex's run it as a script, with no shell
	script := []cliCase{
		e("return rex.exec.login_path()"),
		{args: []string{"do", "-e", "return rex.exec.login_path()"}, env: func() []string { return []string{"PATH="} }},
		e("return rex.exec.login_path(1, {})"),
		e("return type(rex.exec.login_path)"),
	}

	t.Run("a shell that answers", func(t *testing.T) {
		// when
		// ... a call that cannot wait finds the lookup not ready, and the next, once the shell has run, the PATH, which a later change of the files does not change, nor a reload
		// then
		// ... each says what Rex's does
		differLoginPath(t, home, loginPathInit, "ok", []cliCase{
			probe("protected", "ok", 0),
			probe("protected", "fail", time.Second),
			probe("lp", "fail", 0),
			{args: []string{"config", "reload"}},
			probe("lp", "fail", 0),
		})
	})
	t.Run("an action that waits", func(t *testing.T) {
		differLoginPath(t, home, loginPathInit, "ok", []cliCase{probe("lp", "ok", 0), probe("protected", "ok", 0)})
	})
	t.Run("run as a script", func(t *testing.T) {
		differLoginPath(t, home, loginPathInit, "ok", script)
	})
	t.Run("a shell that reports no PATH", func(t *testing.T) {
		differLoginPath(t, home, loginPathInit, "empty", []cliCase{probe("lp", "empty", 0), probe("lp", "ok", 0)})
	})
	t.Run("a shell that fails", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for the lookup to be tried again")
		}
		// when
		// ... the shell fails, is mended, and is asked again after the wait
		differLoginPath(t, home, loginPathInit, "fail", []cliCase{
			probe("lp", "fail", 0),
			probe("protected", "ok", time.Second),
			probe("lp", "ok", 0),
			probe("protected", "ok", 31*time.Second),
			probe("protected", "ok", time.Second),
		})
	})
	t.Run("a shell that hangs", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for the shell to time out")
		}
		differLoginPath(t, home, loginPathInit, "hang", []cliCase{probe("lp", "hang", 0), probe("lp", "hang", 0)})
	})
	t.Run("asked as the file loads", func(t *testing.T) {
		// given
		// ... a home whose shell answers at once
		// when
		// ... the file asks as it loads, waiting for the answer
		// then
		// ... the action it defines gives that answer
		differLoginPath(t, home, loginPathLoadInit, "ok", []cliCase{{args: []string{"do", "loaded"}}, {args: []string{"do", "protected_at_load"}}})
	})
	t.Run("hang as the file loads", func(t *testing.T) {
		if testing.Short() {
			t.Skip("waits for the shell to time out")
		}
		differLoginPath(t, home, loginPathLoadInit, "hang", []cliCase{{args: []string{"do", "loaded"}}, {args: []string{"do", "protected_at_load"}}})
	})
}
