package rexlua

import (
	"io"
	"strings"
	"testing"
)

func TestLongTextIsMeasured(t *testing.T) {
	// given
	// ... runs wider than the terminal text is measured on, with no two ASCII characters to cut them between
	s := NewScript(ScriptOptions{Source: []byte(`local w = rex.text.width return w(string.rep("日", 40000)) .. " " .. w(string.rep("e\204\129", 70000)) .. " " .. w("e" .. string.rep("\204\129", 70000)) .. " " .. w(string.rep("🇬🇧", 35001))`), Name: "-e", Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... it is measured
	got, err := s.Run()

	// then
	// ... each has its width, as Rex gives it
	if err != nil {
		t.Fatal(err)
	}
	if want := "80000 70000 1 70002"; !strings.Contains(string(got), want) {
		t.Fatalf("got %s, want %s", got, want)
	}
}
