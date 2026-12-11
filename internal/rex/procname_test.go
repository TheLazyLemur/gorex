package rex

import (
	"encoding/json"
	"testing"
)

// TestVersionNamedProgram checks that a program whose process name is a
// version, as Claude Code's is, is named by its first argument.
func TestVersionNamedProgram(t *testing.T) {
	// given
	// ... a process_changed event whose foreground is named by a version
	payload := json.RawMessage(`{"foreground":{"pid":7,"name":"2.1.325","argv0":"claude","cwd":"/work"},"ancestors":[]}`)

	// when
	// ... the client reads what runs in the block
	in, err := (&Client{}).ProcessChanged("block:1", payload)

	// then
	// ... the program is claude
	if err != nil || in.Program != "claude" {
		t.Fatalf("program = %q, err = %v; want claude", in.Program, err)
	}
}
