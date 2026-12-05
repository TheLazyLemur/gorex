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

// pty is a pseudo-terminal and the process it runs, in cgroup when the
// server gave it one.
type pty struct {
	master *os.File
	cmd    *exec.Cmd
	cgroup string
}

// startPTY runs argv (argv[0] as the program sees it, path the file) in a
// new pseudo-terminal of cols×rows, for the block id.
func startPTY(id, path string, argv []string, dir string, env []string, cols, rows int) (*pty, error) {
	master, slaveName, err := openMaster()
	if err != nil {
		return nil, err
	}
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, fmt.Errorf("pty: opening %s: %w", slaveName, err)
	}
	defer slave.Close()
	if err := setSize(master, cols, rows); err != nil {
		master.Close()
		return nil, err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir, _ = os.UserHomeDir()
	}
	command := func() *exec.Cmd {
		cmd := &exec.Cmd{Path: path, Args: argv, Dir: dir, Env: env, Stdin: slave, Stdout: slave, Stderr: slave}
		// A session of its own whose controlling terminal is the slave, so
		// that the terminal's signals reach the process group in the
		// foreground.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		return cmd
	}
	cmd := command()
	cgroup, started := inCgroup(id, cmd.SysProcAttr)
	err = cmd.Start()
	started()
	if err != nil && cgroup != "" {
		// A kernel before 5.7 cannot start a program in a cgroup.
		log.Printf("rex: block %s shares the server's cgroup: %v", id, err)
		os.Remove(cgroup)
		cgroup, cmd = "", command()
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

// close closes the terminal's master: read ends, once it read what the
// terminal had. Its cgroup goes too, unless a program that left the
// terminal still runs in it, as Rex leaves it.
func (p *pty) close() error {
	if p.cgroup != "" {
		os.Remove(p.cgroup)
	}
	return p.master.Close()
}

func (p *pty) resize(cols, rows int) error { return setSize(p.master, cols, rows) }

func (p *pty) pid() int {
	if p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// kill kills the process group of the session's process.
func (p *pty) kill() {
	if pid := p.pid(); pid > 0 {
		syscall.Kill(-pid, syscall.SIGKILL)
	}
}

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

func clamp(v int) int { return max(1, min(v, 0xFFFF)) }

// foreground returns the process group in the foreground of the terminal.
func (p *pty) foreground() int {
	var pg int
	err := onFD(p.master, func(fd int) (err error) { pg, err = unix.IoctlGetInt(fd, unix.TIOCGPGRP); return })
	if err != nil {
		return 0
	}
	return pg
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

// wait waits for the process and returns its exit code, 128 plus the
// signal's number for a process a signal ended.
func (p *pty) wait() (code int, why string) {
	err := p.cmd.Wait()
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		if ws, ok := e.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return -1, e.Error()
		}
		return e.ExitCode(), e.Error()
	}
	if err != nil {
		return -1, err.Error()
	}
	return 0, ""
}

// hangup ends the session as Rex does: the program's process group and
// the terminal's foreground group get SIGHUP, as when a terminal window
// closes, and what is left of them a second later, programs that ignore
// it, SIGKILL. It returns once both groups are gone.
func (p *pty) hangup() {
	var groups []int
	if pid := p.pid(); pid > 0 {
		groups = append(groups, pid)
		if pg := p.foreground(); pg > 0 && pg != pid {
			groups = append(groups, pg)
		}
	}
	for _, g := range groups {
		syscall.Kill(-g, syscall.SIGHUP)
	}
	p.master.Close()
	for deadline := time.Now().Add(time.Second); len(groups) > 0; time.Sleep(2 * time.Millisecond) {
		groups = slices.DeleteFunc(groups, func(g int) bool { return syscall.Kill(-g, 0) != nil })
		if time.Now().After(deadline) {
			for _, g := range groups {
				syscall.Kill(-g, syscall.SIGKILL)
			}
			return
		}
	}
}

// shellCommand returns the program, its arguments and the shell's name
// for a session: the user's login shell when cmd is empty.
func shellCommand(cmd []string) (path string, argv []string, name string, err error) {
	if len(cmd) == 0 {
		sh := loginShell()
		// A login shell, as terminal apps start it: "-zsh".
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
