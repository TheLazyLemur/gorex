//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// localTransport is how a client of the server's socket reaches it.
const localTransport = "unix"

// listenLocal listens on the server's Unix socket, which only its user may
// open.
func listenLocal(sock string) (net.Listener, error) {
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	return ln, os.Chmod(sock, 0o600)
}

// systemdListener is the socket systemd passed the server, as
// gorex.socket does, when it is sock; nil when systemd passed none. The
// variables leave the server's environment, so terminals never see them.
func systemdListener(sock string) (net.Listener, error) {
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	mine := os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid())
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		os.Unsetenv(v)
	}
	if !mine {
		return nil, nil
	}
	var found net.Listener
	for i := range n {
		fd := 3 + i
		f := os.NewFile(uintptr(fd), "")
		ln, err := net.FileListener(f) // a copy, closed on exec
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("systemd passed descriptor %d, which is not a socket the server can listen on: %w", fd, err)
		}
		if ln.Addr().String() != sock {
			name := ""
			if i < len(names) {
				name = names[i]
			}
			ln.Close()
			return nil, fmt.Errorf("systemd passed unix socket %s (descriptor %d, name %q), but no endpoint is configured to listen there", ln.Addr(), fd, name)
		}
		found = ln
	}
	return found, nil
}

// notifyReady tells systemd, when it waits to hear (Type=notify), that the
// server takes clients now.
func notifyReady() {
	addr := os.Getenv("NOTIFY_SOCKET")
	os.Unsetenv("NOTIFY_SOCKET")
	if addr == "" {
		return
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		log.Printf("rex: could not tell systemd the server is ready: %v", err)
		return
	}
	defer c.Close()
	if _, err := c.Write([]byte("READY=1")); err != nil {
		log.Printf("rex: could not tell systemd the server is ready: %v", err)
	}
}

// chmodSocket sets the socket's permissions.
func chmodSocket(sock string, mode os.FileMode) error { return os.Chmod(sock, mode) }

// LockFile locks f for this process, failing at once when another
// holds it.
func LockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// detached gives a process a session of its own, which outlives the
// app's.
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// dropAdminRights does nothing: administrator rights are Windows's.
func dropAdminRights(*syscall.SysProcAttr) error { return nil }

// hostInfo describes this machine, which may take a second; what cannot
// be read stays empty.
func hostInfo() HostInfo {
	var h HostInfo
	if u, err := user.Current(); err == nil {
		h.User, h.Home = u.Username, u.HomeDir
	}
	run := func(name string, args ...string) string {
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	if runtime.GOOS == "darwin" {
		h.Name = run("scutil", "--get", "ComputerName")
		h.OS = "macOS " + run("sw_vers", "-productVersion")
		h.Chip = sysctlString("machdep.cpu.brand_string")
		h.Memory = sysctlUint64("hw.memsize")
		var hw struct {
			SPHardwareDataType []struct {
				MachineName string `json:"machine_name"`
				ChipType    string `json:"chip_type"`
			}
		}
		if json.Unmarshal([]byte(run("system_profiler", "SPHardwareDataType", "-json", "-detailLevel", "mini")), &hw) == nil && len(hw.SPHardwareDataType) > 0 {
			first := hw.SPHardwareDataType[0]
			h.Model = first.MachineName
			if first.ChipType != "" {
				h.Chip = first.ChipType
			}
		}
		if h.Model == "" {
			h.Model = sysctlString("hw.model")
		}
	} else {
		h.Name, _ = os.Hostname()
		h.OS = runtime.GOOS
		if b, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
					h.OS, _ = strconv.Unquote(v)
				}
			}
		}
		h.Model = map[string]string{"linux": "Linux", "freebsd": "FreeBSD"}[runtime.GOOS]
	}
	if h.Name == "" {
		name, _ := os.Hostname()
		h.Name = strings.TrimSuffix(name, ".local")
	}
	return h
}

// freeBytes is the space on the disk that holds path that the server
// may write to.
func freeBytes(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// socketOwner is the user who owns the socket at path: tailscaled's,
// for its LocalAPI's.
func socketOwner(path string) (int, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return int(st.Uid), nil
}
