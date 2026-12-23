//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mitchellh.com/libghostty"
)

// queries ask the terminal what programs ask it, in raw mode, and show
// the answers as cat -v does, the last one DSR 5's. XTVERSION is left
// out: each server gives its own version (TestTerminalVersion).
var queries = []string{"raw", "print", "\x1b[c\x1b[>c\x1b[=c\x1b[6n\x1b[?6n\x1b[?2004$p\x1b[4$p\x1b[?u\x1b]10;?\a\x1b]11;?\x1b\\\x1b]12;?\a\x1b]4;1;?\a\x1b[18t\x1b[14t\x1b[16t\x1bP$qm\x1b\\\x1bP+q544e;436f;636f6c6f7273;524742;5463;4d73;536d756c78;536574756c63;6b6273;6b63757531;736d637570;626f677573;6e616d65;696e646e\x1b\\\x1b[?996n\x05\x1b[5n", "catv"}

// kittyQueries asks about images of the Kitty graphics protocol in each
// format and medium a shell can send: raw RGB, PNG, zlib, a file, a
// temporary file and a bad payload, then shows the answers as cat -v does.
// The files go when the block hangs up: removed once printed, they could
// be gone before a loaded server reads the queries
// (TestKittyQueriesReadLate).
const kittyQueries = `stty raw -echo; f=$(mktemp); g=$(mktemp -t tty-graphics-protocol.XXXXXX); trap 'rm -f "$f" "$g"' EXIT HUP; printf '` + kittyPNG + `' | base64 -d > $f; cp $f $g
printf '\033_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\033\\'
printf '\033_Gi=32,a=q,t=d,f=100;` + kittyPNG + `\033\\'
printf '\033_Gi=33,a=q,t=f,f=100;%s\033\\' "$(printf %s "$f" | base64)"
printf '\033_Gi=34,a=q,t=t,f=100;%s\033\\' "$(printf %s "$g" | base64)"
printf '\033_Gi=35,s=1,v=1,a=q,t=d,f=24,o=z;eJz7z8AAAAMAAQA=\033\\'
printf '\033_Gi=36,s=2,v=2,a=q,t=d,f=24;AAAA\033\\'
printf '\033_Ga=q,t=d,f=24;AAAA\033\\'
printf '\033[5n'; cat -v`

// kittyStream sends, once Enter is typed, images of the Kitty graphics
// protocol in a PNG file and a temporary PNG file, which go to clients
// in the command; directly, which goes as it is; in a file that is not
// there and in shared memory, which go made quiet; and queries. Rex
// makes a raw (not PNG) file's command quiet too. Each run writes the
// files again, as a terminal removes a temporary file once it reads it;
// they go with sshDir.
var kittyStream = func() []string {
	f, g := filepath.Join(sshDir, "kitty.png"), filepath.Join(sshDir, "tty-graphics-protocol.png")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return []string{"noecho", "write", f, kittyPNG, "write", g, kittyPNG, "print", "READY", "readline", "print",
		"\x1b_Ga=T,i=41,t=f,f=100,q=2;" + b64(f) + "\x1b\\" +
			"\x1b_Ga=T,i=42,t=t,f=100,q=2;" + b64(g) + "\x1b\\" +
			"\x1b_Ga=T,i=43,t=d,f=100,q=2;" + kittyPNG + "\x1b\\" +
			"\x1b_Ga=T,i=44,t=d,f=24,s=1,v=1,o=z,m=1;eJz7z8\x1b\\\x1b_Gm=0;AAAAMAAQA=\x1b\\" +
			"\x1b_Ga=d,d=I,i=44\x1b\\" +
			"\x1b_Ga=q,i=47,t=d,f=24,s=1,v=1;AAAA\x1b\\\x1b_Ga=q,i=48,q=1,t=d,f=24,s=1,v=1;AAAA\x1b\\" +
			"\x1b_Ga=T,i=49,t=f,f=100;" + b64("/nonexistent/x.png") + "\x1b\\" +
			"\x1b_Ga=T,i=50,t=s,f=100;" + b64("/gorexnoshm") + "\x1b\\" +
			"\x1b_Ga=t,i=51,t=f,f=100;" + b64(f) + "\x1b\\\x1b_Ga=p,i=51,p=2\x1b\\" +
			"\x1b_Ga=q,i=45,q=1,t=f,f=100;" + b64("/nonexistent/x.png") + "\x1b\\END", "sleep", "600"}
}()

// queryScenarios check that the server answers the terminal's queries,
// as Rex's does, so that no client's terminal needs to.
var queryScenarios = []scenario{
	{"terminal queries", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", queries...) + `}`},
		{actor, tm("format") + " until [0n", `{"session_id":"session#1","block_id":"block#1"}`},
	}},
	{"kitty graphics stream", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program("", kittyStream...) + `}`},
		{actor, tm("format") + " until READY", `{"session_id":"session#1","block_id":"block#1"}`},
		{actor, "stream.open", `{"session_id":"session#1","block_id":"block#1","until":"resize"}`},
		// Enter, which a Windows console's line input waits for.
		{actor, tm("write"), `{"session_id":"session#1","block_id":"block#1","args":{"data":"\r"}}`},
		{actor, "stream.read", `{"session_id":"session#1","block_id":"block#1","until":"END"}`},
	}},
	{"kitty graphics queries", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram(kittyQueries, "") + `}`},
		{actor, tm("format") + " until [0n", `{"session_id":"session#1","block_id":"block#1"}`},
	}},
}

// TestTerminalVersion checks that a terminal answers XTVERSION as Rex's
// does, named rex, with GoRex's version, as server.version gives it.
func TestTerminalVersion(t *testing.T) {
	// given
	// ... a session whose block asks XTVERSION and shows the answer
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var sess struct {
		ID string `json:"session_id"`
	}
	var w struct {
		BlockIDs []string `json:"block_ids"`
	}
	created := c.Call("session.create", map[string]any{}, &sess)
	attached := c.Call("session.attach", map[string]any{"session_id": sess.ID}, nil)
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("raw", "print", "\x1b[>q", "catv"), Dir: testWork}}}
	opened := c.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": layout}, &w)
	if created != nil || attached != nil || opened != nil {
		t.Fatal(created, attached, opened)
	}

	// when
	// ... its screen is read once the answer came
	var out struct {
		Content string `json:"content"`
	}
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(out.Content, "^[\\") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		c.Call(TerminalCreator+".format", map[string]any{"session_id": sess.ID, "block_id": w.BlockIDs[0], "unwrap": true}, &out)
	}

	// then
	// ... the answer names rex and GoRex's version
	if want := "^[P>|rex " + Version + "^[\\"; out.Content != want {
		t.Errorf("answered %q, want %q", out.Content, want)
	}
}

// TestKittyQueriesReadLate checks that the kitty graphics queries
// scenario's files are still there when a server, loaded, reads the
// program's output only once it is waiting for input.
func TestKittyQueriesReadLate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("kittyQueries is a POSIX shell script")
	}
	// given
	// ... kittyQueries run in a terminal nobody reads until cat echoes a line
	p, err := startPTY("late", "/bin/sh", []string{"/bin/sh", "-c", kittyQueries}, t.TempDir(),
		[]string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}, 40, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	defer p.hangup()
	var mu sync.Mutex
	var printed []byte
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := p.read(buf)
			mu.Lock()
			printed = append(printed, buf[:n]...)
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	waitPrinted := func(text string) []byte {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			out := append([]byte(nil), printed...)
			mu.Unlock()
			if bytes.Contains(out, []byte(text)) {
				return out
			}
		}
		t.Fatalf("%q never printed", text)
		return nil
	}
	waitPrinted("\x1b[5n")
	p.write([]byte("late\n"))
	out := waitPrinted("late")

	// when
	// ... the server's terminal reads it all then
	vt, err := newVT(40, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer vt.Close()
	var answers []byte
	vt.SetEffectWritePty(func(_ *libghostty.Terminal, d []byte) { answers = append(answers, d...) })
	var k kittyRewriter
	for _, seg := range k.rewrite(out) {
		vt.VTWrite(seg.vt)
	}

	// then
	// ... the file and the temporary file are still there to read
	want := "\x1b_Gi=31;OK\x1b\\\x1b_Gi=32;OK\x1b\\\x1b_Gi=33;OK\x1b\\\x1b_Gi=34;OK\x1b\\\x1b_Gi=35;OK\x1b\\" +
		"\x1b_Gi=36;EINVAL: invalid data\x1b\\\x1b[0n"
	if string(answers) != want {
		t.Errorf("answered %q, want %q", answers, want)
	}
}
