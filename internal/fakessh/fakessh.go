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
	"strings"
)

// HomeEnv is set, to the remote home, when the test binary runs as the
// fake ssh.
const HomeEnv = "GOREX_FAKE_SSH_HOME"

const logEnv = "GOREX_FAKE_SSH_LOG"

// Script is the ssh program to put first on a PATH: the running test
// binary, as an ssh reaching the home remote, logging each call to log.
func Script(remote, log string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("#!/bin/sh\nexport %s='%s' %s='%s'\nexec '%s' -- \"$@\"\n", HomeEnv, remote, logEnv, log, exe), nil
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
// its first connection.
func Main(remote, log string, args []string) int {
	if f, err := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, strings.Join(args, " "))
		f.Close()
	}
	var forwards []string
	control := false
	i := 0
options:
	for ; i < len(args); i++ {
		switch args[i] {
		case "-T", "-N":
		case "-o":
			i++
		case "-L":
			i++
			forwards = append(forwards, args[i])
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
	if len(forwards) > 0 {
		local, sock, _ := strings.Cut(forwards[0], ":")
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
