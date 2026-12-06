//go:build !windows

package cli

// pidElevated and selfElevated are Windows' alone: --elevated is refused
// elsewhere before either is asked.
func pidElevated(int) (bool, error) { panic("pidElevated is for Windows alone") }
func selfElevated() bool            { panic("selfElevated is for Windows alone") }
