package rex

import (
	"runtime"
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
			n, err := s.Read(buf)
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
