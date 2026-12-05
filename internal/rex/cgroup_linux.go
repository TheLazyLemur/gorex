package rex

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// cgroupRoot is the delegated cgroup whose terminal-<id> cgroups the
// server's terminals run in, as Rex's do, "" when the server manages none;
// setupCgroups sets it once for the process.
var (
	cgroupOnce sync.Once
	cgroupRoot string
)

// setupCgroups takes the server's cgroup, as Rex's server does when
// systemd delegated it (Delegate=yes), which REX_CGROUP_DELEGATED=1 says:
// the server moves into server/ in it unless systemd started it there,
// the cgroup's controllers are passed down, so each terminal's memory and
// CPU are counted apart, and the empty cgroups a server left go. The
// variable leaves the server's environment, so terminals never see it.
// Whatever stops it is logged once, and terminals stay in the server's
// cgroup.
func setupCgroups() {
	cgroupOnce.Do(func() {
		on := os.Getenv("REX_CGROUP_DELEGATED") == "1"
		os.Unsetenv("REX_CGROUP_DELEGATED")
		if !on {
			return
		}
		root, swept, err := takeCgroup()
		if err != nil {
			log.Printf("rex: terminals share the server's cgroup, as it cannot manage it: %v", err)
			return
		}
		cgroupRoot = root
		log.Printf("rex: terminals get cgroups of their own in %s (%d left empty removed)", root, swept)
	})
}

func takeCgroup() (root string, swept int, err error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", 0, err
	}
	own, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "0::")
	if !ok {
		return "", 0, errors.New("the server needs cgroup v2")
	}
	root = filepath.Join("/sys/fs/cgroup", own)
	if filepath.Base(root) == "server" {
		// systemd's DelegateSubgroup=server started it there.
		root = filepath.Dir(root)
	} else {
		server := filepath.Join(root, "server")
		if err := os.Mkdir(server, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", 0, notDelegated(server, err)
		}
		if err := writeCgroup(filepath.Join(server, "cgroup.procs"), strconv.Itoa(os.Getpid())); err != nil {
			return "", 0, err
		}
	}
	ctrl, err := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return "", 0, err
	}
	var enable []string
	for _, c := range strings.Fields(string(ctrl)) {
		enable = append(enable, "+"+c)
	}
	if len(enable) > 0 {
		if err := writeCgroup(filepath.Join(root, "cgroup.subtree_control"), strings.Join(enable, " ")); err != nil {
			return "", 0, err
		}
	}
	// As Rex's: every empty one, whoever made it; a busy one stays.
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if e.IsDir() && e.Name() != "server" && os.Remove(filepath.Join(root, e.Name())) == nil {
			swept++
		}
	}
	return root, swept, nil
}

func writeCgroup(path, v string) error {
	if err := os.WriteFile(path, []byte(v), 0); err != nil {
		return notDelegated(path, err)
	}
	return nil
}

func notDelegated(path string, err error) error {
	return fmt.Errorf("%s is not the server's to change, so systemd seems not to have delegated the cgroup (Delegate=yes): %w", path, err)
}

// inCgroup has the program a terminal starts begin in a cgroup of its
// own, terminal-<the block's UUID> below the server's, when the server
// manages one. It returns the cgroup's directory, "" for none, and what
// to call once the program started.
func inCgroup(id string, attr *syscall.SysProcAttr) (string, func()) {
	if cgroupRoot == "" {
		return "", func() {}
	}
	dir := filepath.Join(cgroupRoot, "terminal-"+strings.TrimPrefix(id, "block:"))
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		log.Printf("rex: block %s shares the server's cgroup: %v", id, err)
		return "", func() {}
	}
	f, err := os.Open(dir)
	if err != nil {
		os.Remove(dir)
		return "", func() {}
	}
	attr.UseCgroupFD, attr.CgroupFD = true, int(f.Fd())
	return dir, func() { f.Close() }
}
