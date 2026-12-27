// Package fakessh is an ssh for tests: a test binary that finds HomeEnv
// set runs as it, reaching at any ssh:// address a "host" that is this
// machine with a home of the test's own, so that no test ever runs the
// account's ssh.
package fakessh

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// HomeEnv is set, to the remote home, when the test binary runs as the
// fake ssh.
const HomeEnv = "GOREX_FAKE_SSH_HOME"

const logEnv = "GOREX_FAKE_SSH_LOG"

const forwardsEnv = "GOREX_FAKE_SSH_FORWARDS"

// forwards is the directory, one per test process, where each forward a
// fake ssh Script made runs keeps a file while it runs: forward-PID,
// holding its log and its arguments, or leaked-PID once left running.
var forwards struct {
	once sync.Once
	dir  string
	err  error
}

// Script is the ssh program to put first on a PATH: the running test
// binary, as an ssh reaching the home remote, logging each call to log.
func Script(remote, log string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	forwards.once.Do(func() { forwards.dir, forwards.err = os.MkdirTemp("", "gorex-fakessh") })
	if forwards.err != nil {
		return "", forwards.err
	}
	return fmt.Sprintf("#!/bin/sh\nexport %s='%s' %s='%s' %s='%s'\nexec '%s' -- \"$@\"\n", HomeEnv, remote, logEnv, log, forwardsEnv, forwards.dir, exe), nil
}

// Run runs the test binary as the fake ssh when Script started it, for
// TestMain to exit with its status; ok is false otherwise.
func Run() (code int, ok bool) {
	remote := os.Getenv(HomeEnv)
	if remote == "" {
		return 0, false
	}
	flag.Parse()
	return Main(remote, os.Getenv(logEnv), flag.Args()), true
}

// Main is ssh for a host on this machine: it logs its arguments,
// runs a command with sh in the remote home, its /Applications there too, without this one's Rex and
// GoRex variables, forwards -L between sockets, and answers -O at once.
// Some hosts fail as a real one would: refused refuses every login,
// noforward refuses forwarded connections, asker asks its passphrase
// through SSH_ASKPASS first, as ssh does with SSH_ASKPASS_REQUIRE=force,
// stranger asks once whether to trust its host key, as ssh asks of a
// host it does not know,
// slow never finishes logging in, and flaky's first forward ends after
// its first connection, saying so as ssh does when the host closes it.
// ssh -G, which connects nowhere, is ssh's own, reading the
// configuration in HOME alone.
func Main(remote, log string, args []string) int {
	if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, strings.Join(args, " "))
		f.Close()
	}
	var local []string
	control := false
	i := 0
options:
	for ; i < len(args); i++ {
		switch args[i] {
		case "-T", "-N":
		case "-G":
			config := filepath.Join(os.Getenv("HOME"), ".ssh", "config")
			if _, err := os.Stat(config); err != nil {
				config = os.DevNull
			}
			cmd := exec.Command("/usr/bin/ssh", append([]string{"-F", config}, args...)...)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			cmd.Run()
			return cmd.ProcessState.ExitCode()
		case "-o", "-p":
			i++
		case "-L":
			i++
			local = append(local, args[i])
		case "-O":
			i++
			control = true
		case "--":
			i++
			break options
		default:
			break options
		}
	}
	host := strings.TrimPrefix(args[i], "ssh://")
	command := args[i+1:]
	switch {
	case control:
		return 0
	case host == "refused":
		fmt.Fprintln(os.Stderr, "tester@refused: Permission denied (publickey,password).")
		return 255
	case host == "slow":
		select {}
	case host == "stranger":
		trusted := filepath.Join(remote, "trusted")
		if _, err := os.Stat(trusted); err != nil {
			q := "The authenticity of host 'stranger (192.0.2.7)' can't be established.\nED25519 key fingerprint is SHA256:Kx3fakeFingerprintForTests.\nThis key is not known by any other names.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? "
			out, err := exec.Command(os.Getenv("SSH_ASKPASS"), q).Output()
			if err != nil || strings.TrimSpace(string(out)) != "yes" {
				fmt.Fprintln(os.Stderr, "Host key verification failed.")
				return 255
			}
			os.WriteFile(trusted, nil, 0o600)
		}
	case host == "asker":
		out, err := exec.Command(os.Getenv("SSH_ASKPASS"), "Enter passphrase for key '/k': ").Output()
		if err != nil || strings.TrimSpace(string(out)) != "sesame" {
			fmt.Fprintln(os.Stderr, "tester@asker: Permission denied (publickey).")
			return 255
		}
	}
	if len(local) > 0 {
		// The forward's parent, which started it, must end it: one left
		// behind, as a real ssh -N would be, says so and ends.
		dir := os.Getenv(forwardsEnv)
		mine := filepath.Join(dir, fmt.Sprintf("forward-%d", os.Getpid()))
		os.WriteFile(mine, []byte(log+"\n"+strings.Join(args, " ")), 0o600)
		defer os.Remove(mine)
		parent := os.Getppid()
		go func() {
			for os.Getppid() == parent {
				time.Sleep(50 * time.Millisecond)
			}
			os.Rename(mine, filepath.Join(dir, fmt.Sprintf("leaked-%d", os.Getpid())))
			os.Exit(255)
		}()
		local, sock, _ := strings.Cut(local[0], ":")
		os.Remove(local)
		l, err := net.Listen("unix", local)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 255
		}
		for n := 2; ; n++ {
			c, err := l.Accept()
			if err != nil {
				return 255
			}
			if host == "noforward" {
				fmt.Fprintf(os.Stderr, "channel %d: open failed: administratively prohibited: open failed\n", n)
				c.Close()
				continue
			}
			relay := func() {
				defer c.Close()
				s, err := net.Dial("unix", sock)
				if err != nil {
					fmt.Fprintf(os.Stderr, "channel %d: open failed: connect failed: open failed\n", n)
					return
				}
				defer s.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(c, s); done <- struct{}{} }()
				go func() { io.Copy(s, c); done <- struct{}{} }()
				<-done
			}
			dropped := filepath.Join(remote, "forward-dropped")
			if _, err := os.Stat(dropped); host == "flaky" && err != nil {
				relay()
				os.WriteFile(dropped, nil, 0o600)
				fmt.Fprintf(os.Stderr, "Connection to %s closed by remote host.\n", host)
				return 0
			}
			go relay()
		}
	}
	// The host's /Applications is in its home, so that no app of this
	// machine's is ever run.
	cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(strings.Join(command, " "), `"/Applications/`, `"`+remote+`/Applications/`))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") && !strings.HasPrefix(kv, "GOREX_") && !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "SSH_ASKPASS") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+remote, "PATH="+filepath.Join(remote, "fakebin")+":/usr/bin:/bin")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Run()
	return cmd.ProcessState.ExitCode()
}

// Running are the arguments of the forwards that fake ssh programs
// logging to log started (any, for log "") and that still run, or were
// left running by their parent, once those ending have had a while to.
func Running(log string) []string {
	if forwards.dir == "" {
		return nil
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var left []string
		leaked := false
		files, _ := os.ReadDir(forwards.dir)
		for _, f := range files {
			b, _ := os.ReadFile(filepath.Join(forwards.dir, f.Name()))
			theirs, call, _ := strings.Cut(string(b), "\n")
			kind, pid, _ := strings.Cut(f.Name(), "-")
			n, _ := strconv.Atoi(pid)
			switch {
			case log != "" && theirs != log:
			case kind == "leaked":
				leaked = true
				left = append(left, call+" (left running by its parent)")
			// A forward its parent killed leaves its file behind; signal
			// 0 tells whether it still runs.
			case alive(n):
				left = append(left, call)
			}
		}
		if len(left) == 0 || leaked || time.Now().After(deadline) {
			return left
		}
	}
}

// alive reports whether the process pid runs.
func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	return err == nil && p.Signal(syscall.Signal(0)) == nil
}

// Leaked are every fake ssh's forwards still running, as Running(""),
// for TestMain to fail a run that leaves any; their directory goes.
func Leaked() []string {
	left := Running("")
	if forwards.dir != "" {
		os.RemoveAll(forwards.dir)
	}
	return left
}
