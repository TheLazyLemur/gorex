//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestStatusLeavesWithAProgramNoPollSaw checks that a working record
// goes once its program has left the foreground, though it led and left
// between two looks at the foreground, which then find the same shell:
// as a busy server's polls miss a program that reports and is
// interrupted at once, Rex's removal coming all the same.
func TestStatusLeavesWithAProgramNoPollSaw(t *testing.T) {
	needBash(t)
	// given
	// ... an interactive bash in a block, which the server has seen lead the terminal
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var mu sync.Mutex
	var heard []string
	c.OnEvent(func(e Event) {
		var v struct {
			Event struct {
				Type    string `json:"type"`
				Payload struct {
					Name    string          `json:"name"`
					Payload json.RawMessage `json:"payload"`
				} `json:"payload"`
			} `json:"event"`
		}
		if json.Unmarshal(e.Payload, &v) == nil && v.Event.Type == "block_event" {
			mu.Lock()
			heard = append(heard, v.Event.Payload.Name+" "+string(v.Event.Payload.Payload))
			mu.Unlock()
		}
	})
	has := func(s string) bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.ContainsFunc(heard, func(h string) bool { return strings.Contains(h, s) })
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{bash, "--norc", "--noprofile", "-i"}, Dir: testWork}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	for deadline := time.Now().Add(5 * time.Second); !has(`"name":"bash"`) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	// when
	// ... a program reports work and is interrupted as soon as the report is heard, well within a poll
	write := func(data string) {
		must(t, c, TerminalCreator+".write", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"data": data}}, nil)
	}
	write(`sh -c "printf '\033]7501;state=working:id=q\007'; read x"` + "\n")
	for deadline := time.Now().Add(5 * time.Second); !has(`program_status_changed {"id":"q"`) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	write("\x03")
	for deadline := time.Now().Add(2 * time.Second); !has(`program_status_removed`) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}

	// then
	// ... its record went, as it left the foreground
	if !has(`program_status_removed {"ids":["q"],"reason":"foreground"}`) {
		mu.Lock()
		t.Errorf("heard %q", heard)
		mu.Unlock()
	}
}
