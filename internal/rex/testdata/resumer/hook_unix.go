//go:build !windows

package main

import "os/exec"

// hookCmd runs hook as an agent does, under /bin/sh.
func hookCmd(hook string) *exec.Cmd { return exec.Command("/bin/sh", "-c", hook) }
