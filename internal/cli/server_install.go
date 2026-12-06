package cli

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"

	"gorex/internal/rex"
)

// rex server install with no ssh:// endpoint writes gorex.service and
// gorex.socket as systemd user units, as Rex's writes rex.service and
// rex.socket, enables the socket and turns lingering on, so that the
// server starts at boot. GoRex's units are named apart from Rex's, as a
// machine may run both.

// unitHeader starts each unit install writes; uninstall removes no unit
// without it.
const unitHeader = "# GoRex's rex server install wrote this file to run\n"

const serviceUnit = `#
# rex server uninstall removes it, and rex server install writes it again,
# for example after you move rex. Change the server's options in a drop-in
# file, made with "systemctl --user edit gorex.service", since install may
# replace this one.

[Unit]
Description=GoRex Personal Server

[Service]
# The server tells systemd when it takes clients.
Type=notify
NotifyAccess=main
# Go refuses to start when GODEBUG asks for a behaviour it has removed, and
# some systems set one for every session.
Environment=GODEBUG=
ExecStart=%s server run --log-format text
Restart=on-failure
RestartSec=5s
# SIGTERM to the server alone, which saves every session before it closes
# its terminals; systemd kills what is left once it has gone.
KillMode=mixed
# The OOM killer's victim is one program, not every terminal.
OOMPolicy=continue
OOMScoreAdjust=0
# The server gives each terminal a cgroup of its own in this unit's.
# REX_CGROUP_DELEGATED=1 must never appear without Delegate=yes.
Delegate=yes
DelegateSubgroup=server
Environment=REX_CGROUP_DELEGATED=1

[Install]
WantedBy=default.target
`

const socketUnit = `#
# systemd listens on GoRex's socket and starts gorex.service at the first
# connection, so a rex command never starts a server of its own.

[Unit]
Description=GoRex Personal Server Socket

[Socket]
ListenStream=%s
# The server refuses a socket that other accounts may open.
SocketMode=0600
DirectoryMode=0700
# The server never removes a socket systemd made.
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`

// unitInstall is what install did, as --json prints it, and over ssh what
// the host's install said.
type unitInstall struct {
	Units        string   `json:"units"`
	UnitDir      string   `json:"unit_dir"`
	Executable   string   `json:"executable"`
	Written      []string `json:"written,omitempty"`
	Socket       string   `json:"socket"`
	Linger       string   `json:"linger"`
	LingerReason string   `json:"linger_reason,omitempty"`
}

// print says what install did, as Rex's does: its lines on o, a warning
// on w.
func (u unitInstall) print(o, w io.Writer, account string) {
	if len(u.Written) > 0 {
		fmt.Fprintf(o, "Wrote gorex.service and gorex.socket to %s, to run %s.\n", u.UnitDir, u.Executable)
	} else {
		fmt.Fprintf(o, "The units in %s already run %s.\n", u.UnitDir, u.Executable)
	}
	fmt.Fprintln(o, "gorex.socket is listening. Your server starts the first time a rex command connects.")
	switch u.Linger {
	case "enabled", "already_on":
		fmt.Fprintln(o, "Lingering is on for your account, so the server starts at boot and keeps running while you are logged out.")
	case "skipped":
		fmt.Fprintln(o, "The server stops when you log out, and starts again the next time you log in.")
	case "refused":
		fmt.Fprintf(w, "warning: lingering could not be turned on for your account (%s). The server runs while you are logged in and stops when you log out. An administrator can turn lingering on with: sudo loginctl enable-linger %s\n", u.LingerReason, account)
	}
}

// unitDir is where systemd's user manager reads this account's own units.
func unitDir() (string, error) {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "systemd", "user"), nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user"), err
}

// unitQuoted is s as one word of a unit's command line.
func unitQuoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(s) + `"`
}

// step shows a command and runs it, failing with what it said.
func step(w io.Writer, name string, args ...string) error {
	fmt.Fprintln(w, "+", strings.Join(append([]string{name}, args...), " "))
	_, err := quietly(name, args...)
	return err
}

// quietly runs a command, its failure what it wrote to stderr.
func quietly(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New(cmp.Or(strings.TrimSpace(errOut.String()), err.Error()))
	}
	return string(out), nil
}

// lingering tells whether systemd keeps the account's user manager
// running while it is logged out.
func lingering(account string) bool {
	_, err := os.Stat(filepath.Join("/var/lib/systemd/linger", account))
	return err == nil
}

// reachUserManager fails, as Rex's install does, when systemd's user
// manager for the account cannot be reached.
func reachUserManager() error {
	if _, err := exec.LookPath("systemctl"); err != nil && runtime.GOOS != "linux" {
		return fail(exitFailed, "rex server install, which starts one at boot, is not supported on %s yet. Run \"rex server start\" for a server that runs until the machine restarts", runtime.GOOS)
	}
	if _, err := quietly("systemctl", "--user", "show", "--property=Version"); err != nil {
		return fail(exitFailed, "rex server install needs systemd's user manager for your account, but it could not be reached (%v). That happens in a container without systemd, and in a shell started with su or sudo instead of a login. Run \"rex server start\" instead, for a server that runs until the machine restarts", err)
	}
	return nil
}

// installUnits writes and enables the units, and turns lingering on
// unless userOnly, showing each change on w.
func installUnits(w io.Writer, userOnly bool, account *user.User) (unitInstall, error) {
	if err := reachUserManager(); err != nil {
		return unitInstall{}, err
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return unitInstall{}, err
	}
	dir, err := unitDir()
	if err != nil {
		return unitInstall{}, err
	}
	u := unitInstall{Units: "written", UnitDir: dir, Executable: exe, Socket: "started"}
	head := unitHeader + "# " + exe + "\n"
	for _, unit := range [][2]string{
		{"gorex.service", fmt.Sprintf(serviceUnit, unitQuoted(exe))},
		{"gorex.socket", fmt.Sprintf(socketUnit, strings.ReplaceAll(rex.SocketPath(), "%", "%%"))},
	} {
		path, text := filepath.Join(dir, unit[0]), head+unit[1]
		if old, err := os.ReadFile(path); err == nil && string(old) == text {
			continue
		}
		fmt.Fprintln(w, "+ write", path)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return u, err
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return u, err
		}
		u.Written = append(u.Written, path)
	}
	if len(u.Written) > 0 {
		if err := step(w, "systemctl", "--user", "daemon-reload"); err != nil {
			return u, fail(exitFailed, "%v", err)
		}
	}
	if err := step(w, "systemctl", "--user", "enable", "--now", "gorex.socket"); err != nil {
		return u, fail(exitFailed, "%v", err)
	}
	switch {
	case lingering(account.Username):
		u.Linger = "already_on"
	case userOnly:
		u.Linger = "skipped"
	default:
		u.Linger = "enabled"
		if err := step(w, "loginctl", "enable-linger", account.Uid); err != nil {
			u.Linger, u.LingerReason = "refused", err.Error()
		}
	}
	return u, nil
}

// uninstallUnits disables and removes the units install wrote, showing
// each change on w, and returns them; none when install wrote none.
func uninstallUnits(w io.Writer) ([]string, error) {
	dir, err := unitDir()
	if err != nil {
		return nil, err
	}
	var ours []string
	for _, name := range []string{"gorex.service", "gorex.socket"} {
		path := filepath.Join(dir, name)
		if b, err := os.ReadFile(path); err == nil && bytes.HasPrefix(b, []byte(unitHeader)) {
			ours = append(ours, path)
		}
	}
	if len(ours) == 0 {
		return nil, nil
	}
	if err := step(w, "systemctl", "--user", "disable", "--now", "gorex.socket", "gorex.service"); err != nil {
		return nil, fail(exitFailed, "%v", err)
	}
	for _, path := range ours {
		fmt.Fprintln(w, "+ rm", path)
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	if err := step(w, "systemctl", "--user", "daemon-reload"); err != nil {
		return nil, fail(exitFailed, "%v", err)
	}
	return ours, nil
}
