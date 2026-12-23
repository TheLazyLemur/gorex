//go:build darwin || freebsd || linux

package rex

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestTerminalUIsWaitForNoOne checks that a plugin whose terminal UIs never
// read, print without end, never start or never say that they ended holds
// up no other block and no close, and that nothing of them stays.
func TestTerminalUIsWaitForNoOne(t *testing.T) {
	// given
	// ... a terminal that works, and one of each that does not
	testHome(t)
	h := newTermHost(t, "")
	works := h.screen()
	h.on(works, "resize", `{"columns":70,"rows":5}`)
	h.until(works, "70x5")
	h.settle()
	before := runtime.NumGoroutine()
	var bad []string
	for _, order := range []string{`"deaf"`, `"flood"`, `{"lines":[]}`, `"silent"`} {
		id := h.screen()
		h.order("terminal.open", order)
		h.on(id, "resize", `{"columns":70,"rows":5}`)
		time.Sleep(300 * time.Millisecond)
		bad = append(bad, id)
	}
	h.order()

	// when
	// ... far more is typed than a socket holds, a client does not read the
	// flood, and one ends without a word
	typed := `{"data":"` + strings.Repeat("z", 900<<10) + `"}`
	for range 24 {
		h.on(bad[0], "write", typed)
	}
	h.follows(0, bad[1])
	h.end(bad[3], "", "x")
	since := time.Now()
	answer := h.print(works, "fine") + h.on(works, "format", `{}`)
	answered := time.Since(since)
	since = time.Now()
	for _, id := range bad {
		h.shut(id)
	}
	closed := time.Since(since)

	// then
	// ... the one that works answered at once, the others closed in the time
	// they are given, and what ran for them is gone
	if answer != "print null\nformat {\"content\":\"70x5\\nfine\"}\n" || answered > 2*time.Second {
		t.Errorf("the other terminal answered %s after %v", answer, answered)
	}
	if closed > 5*time.Second {
		t.Errorf("closing took %v", closed)
	}
	left := 0
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if left = runtime.NumGoroutine(); left <= before+2 { // a timer's or a connection's may come and go
			return
		}
	}
	stacks := make([]byte, 1<<20)
	t.Errorf("%d goroutines ran before, and %d still do:\n%s", before, left, stacks[:runtime.Stack(stacks, true)])
}
