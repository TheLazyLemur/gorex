//go:build freebsd

package rex

// terminalListeners lists no ports: this server cannot.
func terminalListeners(int) ([]heldPort, string) { return nil, "unsupported" }
