package rex

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestStatePerMachine checks that a server whose directory another
// machine claimed, as on a home shared over NFS, keeps its socket and
// state in a directory of its own there, as Rex does, and that the first
// machine to look claims an unclaimed one.
func TestStatePerMachine(t *testing.T) {
	if machineID() == "" {
		t.Skip("this machine has no machine-id, as a container may not, so its state stays in its directory")
	}

	// given
	// ... one directory another machine claimed, and one no machine has
	shared, fresh := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(shared, "machine-owner"), []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// when
	// ... this machine's server looks for its socket in each
	t.Setenv("GOREX_DIR", shared)
	inShared := SocketPath()
	t.Setenv("GOREX_DIR", fresh)
	inFresh := SocketPath()
	owner, _ := os.ReadFile(filepath.Join(fresh, "machine-owner"))

	// then
	// ... the shared one's is in machines/<this machine>, the fresh one's in it, which it claimed
	if filepath.Dir(filepath.Dir(inShared)) != filepath.Join(shared, "machines") || inFresh != filepath.Join(fresh, "server.sock") ||
		filepath.Base(filepath.Dir(inShared)) != strings.TrimSpace(string(owner)) {
		t.Errorf("sockets %s and %s; fresh owner %q", inShared, inFresh, owner)
	}
}

// TestEnvironmentFile checks that /etc/environment's lines are read as
// Rex reads them, by what a throwaway Rex gave its terminals for each.
func TestEnvironmentFile(t *testing.T) {
	// given
	// ... a file with each kind of line
	file := "# a comment\nPLAIN=one\nQUOTED=\"two words\"\nSINGLE='three'\nexport EXPORTED=four\nSPACED = five\nEMPTY=\nDOLLAR=$HOME/x\n  INDENT=six\nNOEQUALS\nTRAIL=seven # note\n"

	// when
	// ... it is read
	got := parseEnvironment(file)

	// then
	// ... each is as Rex had it, the lines that are no setting gone
	want := []string{"PLAIN=one", "QUOTED=two words", "SINGLE=three", "EXPORTED=four", "EMPTY=", "DOLLAR=$HOME/x", "INDENT=six", "TRAIL=seven"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
