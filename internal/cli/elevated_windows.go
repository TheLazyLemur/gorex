package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// pidElevated reports whether process pid runs with administrator rights.
func pidElevated(pid int) (bool, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return false, err
	}
	defer tok.Close()
	return tok.IsElevated(), nil
}

// selfElevated reports whether this process has administrator rights.
func selfElevated() bool {
	e, err := pidElevated(os.Getpid())
	return err == nil && e
}
