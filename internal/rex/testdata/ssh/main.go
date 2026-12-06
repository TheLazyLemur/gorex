// Command ssh is the ssh a CLI the tests run finds first on its PATH: the
// system's, but reading the configuration in HOME, the test's, alone, as
// ssh reads the account's own home's otherwise. An ssh told which file to
// read, or asked its version, is the system's as it is.
package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
)

func main() {
	ssh, none := "/usr/bin/ssh", os.DevNull
	if runtime.GOOS == "windows" {
		ssh = filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	}
	args := os.Args[1:]
	if !slices.Contains(args, "-F") && !slices.Contains(args, "-V") {
		config := filepath.Join(os.Getenv("HOME"), ".ssh", "config")
		if _, err := os.Stat(config); err != nil {
			config = none
		}
		args = append([]string{"-F", config}, args...)
	}
	cmd := exec.Command(ssh, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	if err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(255)
	}
}
