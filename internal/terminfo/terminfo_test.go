package terminfo

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCompiled checks that the compiled entry is the source's, as tic
// compiles it, so that go generate was run after the source changed.
func TestCompiled(t *testing.T) {
	tic, err := exec.LookPath("tic")
	if err != nil {
		t.Skip("no tic on PATH")
	}
	// given
	// ... the source, compiled by tic
	dir := t.TempDir()
	if out, err := exec.Command(tic, "-x", "-o", dir, "xterm-rex.terminfo").CombinedOutput(); err != nil {
		t.Fatalf("tic: %v\n%s", err, out)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "*", Name))

	// when
	// ... tic's file is read
	got, err := os.ReadFile(matches[0])

	// then
	// ... it is the compiled entry
	if err != nil || !bytes.Equal(got, compiled) {
		t.Errorf("tic compiles xterm-rex.terminfo to another entry (%v): run go generate ./internal/terminfo", err)
	}
}
