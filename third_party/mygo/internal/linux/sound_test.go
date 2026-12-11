//go:build linux && (amd64 || arm64)

package linux

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPlaySound(t *testing.T) {
	// given
	// ... paplay and aplay on PATH, but not pw-play, each keeping the file it plays
	dir := t.TempDir()
	keep := "#!/bin/sh\n/bin/cp \"$1\" \"$0.part\" && /bin/mv \"$0.part\" \"$0.played\"\n"
	for _, name := range []string{"paplay", "aplay"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(keep), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	soundPlayer = sync.OnceValue(findSoundPlayer)
	wav := []byte("RIFF\x24\x00\x00\x00WAVEfmt ")

	// when
	// ... a sound plays
	err := shell{}.PlaySound(wav)

	// then
	// ... paplay, the first player found, plays the sound's bytes, and aplay does not
	if err != nil {
		t.Fatal(err)
	}
	played := filepath.Join(dir, "paplay.played")
	deadline := time.Now().Add(5 * time.Second)
	for _, err := os.Stat(played); err != nil && time.Now().Before(deadline); _, err = os.Stat(played) {
		time.Sleep(10 * time.Millisecond)
	}
	got, err := os.ReadFile(played)
	if err != nil || !bytes.Equal(got, wav) {
		t.Fatalf("paplay played %q, %v; want %q", got, err, wav)
	}
	if _, err := os.Stat(filepath.Join(dir, "aplay.played")); err == nil {
		t.Error("aplay played too")
	}
}
