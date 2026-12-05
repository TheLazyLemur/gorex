//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// TestKittyRewriteSplit checks that a Kitty graphics command naming a
// PNG file is rewritten the same however a program's output is split
// between reads.
// kittyPNG is a 1×1 red PNG, base64.
const kittyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"

func TestKittyRewriteSplit(t *testing.T) {
	// given
	// ... output with a PNG file's command, a direct one and a quiet one
	png, _ := base64.StdEncoding.DecodeString(kittyPNG)
	f := filepath.Join(t.TempDir(), "x.png")
	if err := os.WriteFile(f, png, 0o600); err != nil {
		t.Fatal(err)
	}
	path := base64.StdEncoding.EncodeToString([]byte(f))
	out := []byte("a\x1b_Ga=T,i=1,t=f,f=100;" + path + "\x1b\\b\x1b_Ga=T,i=2,t=d,f=24,s=1,v=1;AAAA\x1b\\c\x1b_Ga=q,i=3,t=f;" + path + "\x1b\\d")

	// when
	// ... it is read one byte at a time
	var vt, streams []byte
	var k kittyRewriter
	for i := range out {
		for _, seg := range k.rewrite(out[i : i+1]) {
			vt = append(vt, seg.vt...)
			streams = append(streams, orVT(seg.out, seg.vt)...)
		}
	}

	// then
	// ... the terminal and the streams get the PNG in the command, the
	// direct one as it is and the query, made quiet only for the streams
	want := "a\x1b_Gt=d,m=0,a=T,i=1,f=100;" + kittyPNG + "\x1b\\b\x1b_Ga=T,i=2,t=d,f=24,s=1,v=1;AAAA\x1b\\c"
	if wantVT := want + "\x1b_Ga=q,i=3,t=f;" + path + "\x1b\\d"; !bytes.Equal(vt, []byte(wantVT)) {
		t.Errorf("the terminal got %q, want %q", vt, wantVT)
	}
	if wantOut := want + "\x1b_Gq=2,a=q,i=3,t=f;" + path + "\x1b\\d"; !bytes.Equal(streams, []byte(wantOut)) {
		t.Errorf("the streams got %q, want %q", streams, wantOut)
	}
}

// orVT returns a unless it is nil.
func orVT(a, b []byte) []byte {
	if a == nil {
		return b
	}
	return a
}
