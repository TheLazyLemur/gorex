package terminal

import "testing"

// TestPasteSafe checks Ghostty's rule for pastes that could run commands:
// a line break unless the program brackets pastes, and a bracket's end
// either way.
func TestPasteSafe(t *testing.T) {
	// given
	// ... pastes with and without line breaks and a bracket's end
	cases := []struct {
		text      string
		bracketed bool
		safe      bool
	}{
		{"ls -l", false, true},
		{"ls\n", false, false},
		{"ls\r", false, false},
		{"ls\nrm x\n", true, true},
		{"x\x1b[201~rm x\n", true, false},
		{"x\x1b[201~", false, false},
	}
	for _, c := range cases {
		// when
		// ... each is checked
		got := pasteSafe(c.text, c.bracketed)

		// then
		// ... only those that cannot run a command are safe
		if got != c.safe {
			t.Errorf("pasteSafe(%q, bracketed %v) = %v, want %v", c.text, c.bracketed, got, c.safe)
		}
	}
}
