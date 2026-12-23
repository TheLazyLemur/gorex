//go:build darwin || freebsd || linux

package rex

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// pty is a pseudo-terminal's master side, the process it runs, and the
// cgroup directory the process started in ("" for none; Linux alone).
type pty struct {
	master *os.File
	cmd    *exec.Cmd
	cgroup string
}

// startPTY runs path with argv (argv[0] being what the program sees) in
// dir on a new pseudo-terminal of cols × rows.
func startPTY(id, path string, argv []string, dir string, env []string, cols, rows int) (*pty, error) {
	master, name, err := openMaster()
	if err != nil {
		return nil, err
	}
	slave, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, fmt.Errorf("pty: opening %s: %w", name, err)
	}
	// The child has its own copy; the server keeps only the master.
	defer slave.Close()
	if err := setSize(master, cols, rows); err != nil {
		master.Close()
		return nil, err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir, _ = os.UserHomeDir()
	}
	command := func() *exec.Cmd {
		return &exec.Cmd{
			Path: path, Args: argv, Dir: dir, Env: env,
			Stdin: slave, Stdout: slave, Stderr: slave,
			// A session of its own whose controlling terminal is the slave
			// (the child's fd 0), so that the terminal's signals reach its
			// foreground process group.
			SysProcAttr: &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0},
		}
	}
	cmd := command()
	cgroup, started := inCgroup(id, cmd.SysProcAttr)
	err = cmd.Start()
	started()
	if err != nil && cgroup != "" {
		// Kernels before 5.7 cannot start a process in a cgroup, and an
		// exec.Cmd cannot be started twice.
		log.Printf("rex: block %s shares the server's cgroup: %v", id, err)
		os.Remove(cgroup)
		cgroup = ""
		cmd = command()
		err = cmd.Start()
	}
	if err != nil {
		master.Close()
		return nil, err
	}
	return &pty{master: master, cmd: cmd, cgroup: cgroup}, nil
}

func (p *pty) read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *pty) write(b []byte) (int, error) { return p.master.Write(b) }

// close closes the master, which ends the reader once it has read what
// is buffered, and removes the cgroup; that fails, and the cgroup stays,
// while a program that left the terminal still runs in it, as in Rex.
func (p *pty) close() error {
	if p.cgroup != "" {
		os.Remove(p.cgroup)
	}
	return p.master.Close()
}

func (p *pty) resize(cols, rows int) error { return setSize(p.master, cols, rows) }

// pid is the started process's, 0 when there is none.
func (p *pty) pid() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// kill kills the program's process group.
func (p *pty) kill() {
	if pid := p.pid(); pid > 0 {
		syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// noWindow does nothing: only Windows gives a program a console window.
func noWindow(*exec.Cmd) {}

// ownGroup starts cmd in a process group of its own, which cancelling
// cmd kills whole, the programs the shell started with it.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// setSize sets the terminal's size in cells.
func setSize(f *os.File, cols, rows int) error {
	ws := &unix.Winsize{Col: uint16(clamp(cols)), Row: uint16(clamp(rows))}
	return onFD(f, func(fd int) error { return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, ws) })
}

// onFD runs fn on f's descriptor without f.Fd(), which races with a read
// in progress and leaves f blocking; the descriptor stays open meanwhile.
func onFD(f *os.File, fn func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// canEnter reports whether the server may make dir a program's working
// directory.
func canEnter(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.IsDir() && unix.Access(dir, unix.X_OK) == nil
}

func clamp(v int) int { return min(max(v, 1), 0xFFFF) }

// foreground is the terminal's foreground process group, 0 when it
// cannot be read, as once the master is closed.
func (p *pty) foreground() int {
	var pgrp int
	err := onFD(p.master, func(fd int) (err error) { pgrp, err = unix.IoctlGetInt(fd, unix.TIOCGPGRP); return })
	if err != nil {
		return 0
	}
	return pgrp
}

// inputMode reports whether the terminal echoes what is typed, reads it
// a line at a time, and turns keys into signals.
func (p *pty) inputMode() (echo, canonical, signals bool, err error) {
	var t *unix.Termios
	err = onFD(p.master, func(fd int) (err error) { t, err = unix.IoctlGetTermios(fd, ioctlGetTermios); return })
	if err != nil {
		return false, false, false, err
	}
	return t.Lflag&unix.ECHO != 0, t.Lflag&unix.ICANON != 0, t.Lflag&unix.ISIG != 0, nil
}

// wait waits for the program and returns its exit code, -1 for one a
// signal ended (as Rex's API reports it), and why it failed.
func (p *pty) wait() (code int, why string) {
	err := p.cmd.Wait()
	if err == nil {
		return 0, ""
	}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			return -1, ee.Error()
		}
		return ee.ExitCode(), ee.Error()
	}
	return -1, err.Error()
}

// hangup ends the session as a terminal window closing does: SIGHUP to
// the program's process group and the foreground's, and the master
// closed. It returns once the groups are gone, killing what still runs a
// second on, as programs that ignore SIGHUP do.
func (p *pty) hangup() {
	pid := p.pid()
	if pid <= 0 {
		p.close()
		return
	}
	groups := []int{pid}
	if fg := p.foreground(); fg > 0 && fg != pid {
		groups = append(groups, fg)
	}
	for _, g := range groups {
		syscall.Kill(-g, syscall.SIGHUP)
	}
	p.close()
	deadline := time.Now().Add(time.Second)
	for {
		groups = slices.DeleteFunc(groups, func(g int) bool { return syscall.Kill(-g, 0) != nil })
		if len(groups) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, g := range groups {
				syscall.Kill(-g, syscall.SIGKILL)
			}
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// shellCommand returns the program cmd runs, found on PATH; none runs the
// account's login shell as a login shell (-zsh, say), as terminal apps
// start it.
func shellCommand(cmd []string) (path string, argv []string, name string, err error) {
	if len(cmd) == 0 {
		sh := loginShell()
		return sh, []string{"-" + filepath.Base(sh)}, filepath.Base(sh), nil
	}
	path, err = exec.LookPath(cmd[0])
	if err != nil {
		return "", nil, "", err
	}
	return path, cmd, filepath.Base(cmd[0]), nil
}

// loginShell returns the shell a terminal starts when none is named: the
// account's login shell as the account database holds it now, so that a
// chsh since the server started counts, as in Rex; else $SHELL, else the
// system's.
func loginShell() string {
	for _, sh := range []string{accountShell(), os.Getenv("SHELL")} {
		if sh != "" {
			return sh
		}
	}
	return defaultShell
}

// processAlive reports whether a process runs, another account's too.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
