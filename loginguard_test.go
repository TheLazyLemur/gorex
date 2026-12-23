package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gorex/internal/fakessh"
	"gorex/internal/rex"
)

// The app's tests never start a login program that reads the account's
// own startup files. A throwaway Rex starts one through /usr/bin/login,
// which takes the account's home whatever HOME the test gives, so a
// terminal made there says "login": false. The test's own GoRex server
// starts the app's shells as login programs with the test's environment,
// which serverDir points at startup files of the test's.

// TestMain has every request the tests send checked by refuseLoginBlocks.
func TestMain(m *testing.M) {
	// Run as fakessh's ssh, the test binary is that ssh alone.
	if code, ok := fakessh.Run(); ok {
		os.Exit(code)
	}
	rex.CheckCall = refuseLoginBlocks
	// No server a test runs lends this account's SSH agent.
	os.Unsetenv("SSH_AUTH_SOCK")
	os.Setenv(escVar, "\033")
	dir, err := os.MkdirTemp("", "gorex-standin")
	if err != nil {
		panic(err)
	}
	standinBin = filepath.Join(dir, map[bool]string{false: "standin", true: "standin.exe"}[runtime.GOOS == "windows"])
	if out, err := exec.Command("go", "build", "-o", standinBin, "gorex/internal/rex/testdata/standin").CombinedOutput(); err != nil {
		panic(fmt.Sprintf("building standin: %v\n%s", err, out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	for _, fn := range afterTests {
		fn()
	}
	stopped := make(chan struct{})
	go func() {
		servers.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		fmt.Fprintln(os.Stderr, "FAIL: the tests left servers running")
		code = 1
	}
	if left := fakessh.Leaked(); len(left) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: the tests left ssh forwards running:\n%s\n", strings.Join(left, "\n"))
		code = 1
	}
	os.Exit(code)
}

// afterTests run once every test ran, as what the process made goes.
var afterTests []func()

// refuseLoginBlocks fails a request that makes a terminal starting a
// login program, but on a GoRex server of this process with ownStartup
// passing the terminal's environment.
func refuseLoginBlocks(_ *rex.Client, _ string, params json.RawMessage) error {
	var v any
	json.Unmarshal(params, &v)
	for _, o := range terminalOptions(v) {
		if login, ok := o["login"].(bool); ok && !login {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		g, err := rex.DialCLIForApp(ctx, rex.SocketPath())
		cancel()
		if err != nil {
			return err
		}
		var status struct {
			PID int `json:"pid"`
		}
		err = g.Call("server.status", map[string]any{}, &status)
		g.Close()
		if err != nil {
			return err
		}
		env, _ := o["env"].(map[string]any)
		if status.PID != os.Getpid() {
			err = errors.New(`it says no "login": false`)
		} else {
			err = ownStartup(env)
		}
		if err != nil {
			return fmt.Errorf("refusing to start a login program, %v: %w", o["command"], err)
		}
	}
	return nil
}

// terminalOptions are the options of each terminal v makes: an object
// with the shell flavor, as a layout's block or session.new_block's
// arguments.
func terminalOptions(v any) []map[string]any {
	var out []map[string]any
	switch v := v.(type) {
	case map[string]any:
		if v["flavor"] == rex.ShellFlavor {
			o, _ := v["options"].(map[string]any)
			out = append(out, o)
		}
		for _, e := range v {
			out = append(out, terminalOptions(e)...)
		}
	case []any:
		for _, e := range v {
			out = append(out, terminalOptions(e)...)
		}
	}
	return out
}

// ownStartup fails unless a program started with this process's
// environment, env's variables over it (a null removing one), finds only
// startup files of the test's: HOME is a temporary directory, and the
// other variables naming startup files are unset or one too.
func ownStartup(env map[string]any) error {
	for _, name := range []string{"HOME", "ZDOTDIR", "ENV", "BASH_ENV", "XDG_CONFIG_HOME"} {
		value := os.Getenv(name)
		if v, ok := env[name]; ok {
			value, _ = v.(string)
		}
		if (name == "HOME" || value != "") && !temporary(value) {
			return fmt.Errorf("%s is %q, not a directory the test made", name, value)
		}
	}
	return nil
}

// temporary reports whether path is in /tmp or the system's temporary
// directory, where testDir and t.TempDir make the tests' directories.
func temporary(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) {
		return false
	}
	for _, base := range []string{"/tmp", os.TempDir()} {
		b, err := filepath.EvalSymlinks(base)
		if err == nil && strings.HasPrefix(resolved, b+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
