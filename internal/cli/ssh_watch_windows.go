package cli

import "os/exec"

// shortcut: on Windows a forward outlives a command killed outright, until its host drops it; end it with a job object if they pile up there.
func inOwnGroup(*exec.Cmd) {}

func watch(*exec.Cmd) (stop func(), err error) { return func() {}, nil }
