//go:build darwin || linux

package rex

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// queries asks the terminal what programs ask it, in raw mode, and shows
// the answers as cat -v does, the last one DSR 5's. XTVERSION is left
// out: each server gives its own version (TestTerminalVersion).
const queries = `stty raw -echo; printf '\033[c\033[>c\033[=c\033[6n\033[?6n\033[?2004$p\033[4$p\033[?u\033]10;?\007\033]11;?\033\\\033]4;1;?\007\033[18t\033[14t\033[16t\033P$qm\033\\\033P+q544e;436f;636f6c6f7273;524742;5463;4d73;536d756c78;536574756c63;6b6273;6b63757531;736d637570;626f677573;6e616d65;696e646e\033\\\033[?996n\005\033[5n'; exec cat -v`

// queryScenarios check that the server answers the terminal's queries,
// as Rex's does, so that no client's terminal needs to.
var queryScenarios = []scenario{
	{"terminal queries", []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + program(queries, "") + `}`},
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
	var layout map[string]any
	json.Unmarshal([]byte(program(`stty raw -echo; printf '\033[>q\033[5n'; exec cat -v`, "")), &layout)
	opened := c.Call("session.new_window", map[string]any{"session_id": sess.ID, "layout": layout}, &w)
	if created != nil || attached != nil || opened != nil {
		t.Fatal(created, attached, opened)
	}

	// when
	// ... its screen is read once the answers came
	var out struct {
		Content string `json:"content"`
	}
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(out.Content, "[0n") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		c.Call(TerminalCreator+".format", map[string]any{"session_id": sess.ID, "block_id": w.BlockIDs[0], "unwrap": true}, &out)
	}

	// then
	// ... the answer names rex and GoRex's version
	if want := "^[P>|rex " + Version + "^[\\^[[0n"; out.Content != want {
		t.Errorf("answered %q, want %q", out.Content, want)
	}
}
