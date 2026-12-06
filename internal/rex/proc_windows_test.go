package rex

import (
	"os"
	"testing"
)

// TestInspectReadsTheParent checks that a process's parent is read, which
// the process method's ancestors are walked up by.
func TestInspectReadsTheParent(t *testing.T) {
	// given
	// ... this process, whose parent Windows also reports to the runtime
	pid := os.Getpid()

	// when
	// ... it is read
	p := inspect(pid)

	// then
	// ... its parent is the runtime's
	if p.ppid != os.Getppid() {
		t.Errorf("ppid %d, want %d", p.ppid, os.Getppid())
	}
}
