package rex

import (
	"runtime"
	"testing"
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
// program printing it to a client's stream, 64 KiB an iteration.
func BenchmarkTerminalOutput(b *testing.B) {
	if runtime.GOOS == "windows" {
		b.Skip("needs sh")
	}
	c := benchServer(b)
	line := "the quick brown fox jumps over the lazy dog 0123456789 \033[32mgreen\033[0m"
	loud := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool),
		Command: []string{"/bin/sh", "-c", "while :; do echo '" + line + "'; done"}, Dir: testWork}}}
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
