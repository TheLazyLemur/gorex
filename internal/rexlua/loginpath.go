package rexlua

import (
	"errors"
	"os"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// rex.exec.login_path returns the PATH of the account's login shell, which
// rex.exec does not use by itself: a script passes it as env = { PATH = ... }.

func init() {
	bodies["rex.exec.login_path"] = (*run).execLoginPath
}

// LoginPath finds the PATH of the account's login shell, waiting at most
// wait for a lookup that is under way.
type LoginPath func(wait time.Duration) (string, error)

// How long a call waits for the lookup: the configuration file, as it
// loads, for two seconds; the body of an action, which can yield, until
// the lookup ends, which it does within seconds itself. Any other call
// does not wait: the lookup is not ready.
const (
	loginPathLoadWait   = 2 * time.Second
	loginPathActionWait = time.Minute
)

// execLoginPath is rex.exec.login_path(): the PATH, or nil and why there
// is none.
func (r *run) execLoginPath(L *lua.LState) int {
	defer L.PauseProfile()()
	var path string
	var err error
	switch {
	case r.login == nil || r.ctx == scriptLoad || r.ctx == scriptLater:
		// A script runs in the CLI, which a shell started, so its PATH is that shell's.
		if path = os.Getenv("PATH"); path == "" {
			err = errors.New("rex.exec.login_path: PATH is not set")
		}
	case r.ctx == configLoad:
		path, err = r.login(loginPathLoadWait)
	case r.inActionBody(L):
		path, err = r.login(loginPathActionWait)
	default:
		path, err = r.login(0)
	}
	if err != nil {
		return failed(L, err.Error())
	}
	L.Push(lua.LString(path))
	return 1
}
