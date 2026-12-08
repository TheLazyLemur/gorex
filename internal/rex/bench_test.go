//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// benchServer starts a server for a benchmark, stopped as it ends.
func benchServer(b *testing.B) *Client {
	c, _ := serve(b, testDir(b))
	b.Cleanup(func() { c.Shutdown() })
	return c
}

// BenchmarkCall measures a request and its answer: the cost every method
// of the API pays, here with the server's sessions listed.
func BenchmarkCall(b *testing.B) {
	c := benchServer(b)
	newSession(b, c, shellBlock())
	b.ReportAllocs()
	for b.Loop() {
		must(b, c, "session.list", map[string]any{}, nil)
	}
}

// BenchmarkBlocks measures listing a session's blocks, as a client does
// when one changes.
func BenchmarkBlocks(b *testing.B) {
	c := benchServer(b)
	sid, _ := newSession(b, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.5, Before: shellBlock(), After: shellBlock()}})
	must(b, c, "session.attach", map[string]any{"session_id": sid}, nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Blocks(sid); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTerminalOutput measures a terminal's output on its way from the
// program printing it to a client's stream, 64 KiB an iteration, from yes,
// which prints faster than the server carries: the MB/s is the server's.
func BenchmarkTerminalOutput(b *testing.B) {
	if runtime.GOOS == "windows" {
		b.Skip("needs sh")
	}
	c := benchServer(b)
	line := "the quick brown fox jumps over the lazy dog 0123456789 \033[32mgreen\033[0m"
	loud := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool),
		Command: []string{"/usr/bin/yes", line}, Dir: testWork}}}
	sid, blocks := newSession(b, c, loud)
	must(b, c, "session.attach", map[string]any{"session_id": sid}, nil)
	s := c.Stream(sid, blocks[0], 120, 40)
	defer s.Close()
	const chunk = 64 << 10
	buf := make([]byte, 32<<10)
	b.SetBytes(chunk)
	b.ReportAllocs()
	for b.Loop() {
		for got := 0; got < chunk; {
			n, err := s.Read(buf[:min(len(buf), chunk-got)])
			if err != nil {
				b.Fatal(err)
			}
			got += n
		}
	}
}

// TestHoldFor checks when a stream's writer waits for more output before
// sending: only for a small message that follows another closely.
func TestHoldFor(t *testing.T) {
	for name, c := range map[string]struct {
		pending uint64
		since   time.Duration
		want    time.Duration
	}{
		"the echo of a key after a pause goes at once": {pending: 1, since: time.Second, want: 0},
		"a small message just after another waits":     {pending: 1 << 10, since: 200 * time.Microsecond, want: 800 * time.Microsecond},
		"a large message just after another goes":      {pending: gatherUnder, since: 0, want: 0},
		"a small message a millisecond after one goes": {pending: 1 << 10, since: gatherFor, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... bytes pending, and how long ago the last message went

			// when
			// ... the writer asks how long to hold them
			got := holdFor(c.pending, c.since)

			// then
			// ... it waits only for a small message that follows another closely
			if got != c.want {
				t.Errorf("holdFor(%d, %v) = %v, want %v", c.pending, c.since, got, c.want)
			}
		})
	}
}

// BenchmarkTerminalIntake measures how fast the server takes in what a
// program prints, 32 MiB a run, while a client's stream reads it: the rate
// a program that draws as fast as it can, as a full-screen animation, is
// held to. The program marks when it starts and ends printing, so the
// time is its own.
func BenchmarkTerminalIntake(b *testing.B) {
	if runtime.GOOS == "windows" {
		b.Skip("needs sh's sleep in the stand-in's steps")
	}
	dir := testDir(b)
	c, _ := serve(b, dir)
	b.Cleanup(func() { c.Shutdown() })
	const size = 32 << 20
	var took time.Duration
	n := 0
	for b.Loop() {
		n++
		started, printed := filepath.Join(dir, "started"+strconv.Itoa(n)), filepath.Join(dir, "printed"+strconv.Itoa(n))
		// The program sleeps first, so the stream is open before it prints.
		session := attachedTo(b, c, "sleep", "0.8", "touch", started, "repeat", strconv.Itoa(size), "x", "touch", printed, "sleep", "600")
		blocks, err := c.Blocks(session)
		if err != nil {
			b.Fatal(err)
		}
		s := c.Stream(session, blocks[0].ID, 120, 40)
		go func() {
			buf := make([]byte, 64<<10)
			for {
				if _, err := s.Read(buf); err != nil {
					return
				}
			}
		}()
		waitFile(printed)
		from, _ := os.Stat(started)
		to, err := os.Stat(printed)
		if err != nil {
			b.Fatal(err)
		}
		took += to.ModTime().Sub(from.ModTime())
		s.Close()
		must(b, c, "session.destroy", map[string]any{"session_id": session}, nil)
	}
	b.ReportMetric(float64(size)*float64(n)/took.Seconds()/1e6, "intake-MB/s")
}
