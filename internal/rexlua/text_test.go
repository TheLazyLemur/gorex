package rexlua

import (
	"io"
	"strings"
	"testing"
)

func TestTextTooWideToMeasureRaises(t *testing.T) {
	// given
	// ... a run of wide characters wider than the terminal text is measured on, with no place to cut it
	s := NewScript(ScriptOptions{Source: []byte(`local ok, e = pcall(rex.text.width, string.rep("日", 40000)) return tostring(ok) .. " " .. tostring(e)`), Name: "-e", Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it is measured
	got, err := s.Run()

	// then
	// ... it raises, rather than giving the width of what the terminal kept
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "too many to measure at once") {
		t.Fatalf("got %s", got)
	}
}
