package cli

import "testing"

// TestExitTextDrivesNoTerminal prints how a program on a host ended, in words
// the host chose.
func TestExitTextDrivesNoTerminal(t *testing.T) {
	if got := (exited{ExitCode: 1, Error: "a\x1b]0;b\a"}).text(); got != "a ]0;b " {
		t.Errorf("it says %q", got)
	}
}
