package rex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// writeRuntime writes the file by which Rex's CLI finds the local server
// at an endpoint, as Rex's server does: rex server stop sends SIGTERM to
// the pid in it, which start_id, the process's start time, keeps from
// naming a later process. It returns a function that removes the file.
func writeRuntime(sock, instance string) (remove func()) {
	base, err := os.UserConfigDir()
	if err != nil {
		return func() {}
	}
	ep := endpoint(sock)
	dir := filepath.Join(base, "rex", "servers", fmt.Sprintf("%x", sha256.Sum256([]byte(ep))))
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
	if err != nil {
		return func() {}
	}
	b, _ := json.Marshal(map[string]any{"endpoint": ep, "pid": os.Getpid(), "instance_id": instance,
		"start_id": fmt.Sprintf("%d.%06d", kp.Proc.P_starttime.Sec, kp.Proc.P_starttime.Usec)})
	path := filepath.Join(dir, "runtime.json")
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(path, b, 0o600) != nil {
		return func() {}
	}
	return func() {
		os.Remove(path)
		os.Remove(dir)
	}
}
