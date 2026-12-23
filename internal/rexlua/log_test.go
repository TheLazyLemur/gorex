package rexlua

import (
	"bytes"
	"testing"
)

// TestScriptLogLines checks that rex.log in a script prints each line of a
// message with its level, as Rex 1.1.0-preview.3 does.
func TestScriptLogLines(t *testing.T) {
	// given
	// ... a script that logs a message of three lines, and a debug one
	var out bytes.Buffer
	s := NewScript(ScriptOptions{Source: []byte(`rex.log("warn", "a\n\nb") rex.log("debug", "hidden")`), Name: "t.lua", Host: benchHost{}, Err: &out})
	defer s.Close()

	// when
	// ... it runs
	if _, err := s.Run(); err != nil {
		t.Fatal(err)
	}

	// then
	// ... each line is printed at the level, and the debug one is not
	if want := "warn: a\nwarn: \nwarn: b\n"; out.String() != want {
		t.Errorf("printed %q, want %q", out.String(), want)
	}
}
