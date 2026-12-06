//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// openCases are unit 6.2's rex open (story 111): which app it asks, the
// URLs and files it asks that app to open with client.url.open, and its
// errors, with an app standing in for one that would open them.
func openCases() []cliCase {
	var w struct {
		session, block string
		app            *Client
		mu             sync.Mutex
		heard          []string
	}
	inBlock := func() []string { return []string{"REX_BLOCK=" + w.block} }
	asClient := func() []string { return []string{"REX_CLIENT=" + w.app.ID} }
	// app connects an app that owns the session's block and answers each
	// action with reply, keeping what it was asked.
	app := func(reply map[string]any) func(t *testing.T, c *Client) {
		return func(t *testing.T, c *Client) {
			if w.app == nil {
				a, err := dialApp(c.hc)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { a.Close() })
				w.app = a
				w.session, w.block = catSession(t, a, "w")
				must(t, a, "session.attach", map[string]any{"session_id": w.session}, nil)
				must(t, a, "session.own_block", map[string]any{"session_id": w.session, "block_ids": []string{w.block}}, nil)
			}
			w.app.OnEvent(func(e Event) {
				if e.Type != "client_perform_requested" {
					return
				}
				var v struct {
					CallID    string          `json:"call_id"`
					Action    string          `json:"action"`
					Args      json.RawMessage `json:"args"`
					Origin    string          `json:"origin"`
					SessionID string          `json:"session_id"`
					BlockID   string          `json:"block_id"`
				}
				json.Unmarshal(e.Payload, &v)
				w.mu.Lock()
				w.heard = append(w.heard, fmt.Sprintf("%s %s %s in its session %t, its block %t", v.Action, v.Args, v.Origin, v.SessionID == w.session, v.BlockID == w.block))
				w.mu.Unlock()
				answer := map[string]any{"call_id": v.CallID, "result": nil}
				if reply != nil {
					answer = map[string]any{"call_id": v.CallID, "error": reply}
				}
				go w.app.Call("client.reply", answer, nil)
			})
		}
	}
	// heard is what the app was asked since the case before, each test
	// directory as <dir>: in /tmp, or Windows's Temp, its separators
	// slashes in a URL and doubled backslashes in JSON.
	testDirPath := regexp.MustCompile(`(/tmp|Temp)(/|\\\\)rex\d+`)
	heard := func(*testing.T, *Client) string {
		w.mu.Lock()
		defer w.mu.Unlock()
		out := testDirPath.ReplaceAllString(strings.Join(w.heard, "\n"), "<dir>")
		w.heard = nil
		return out
	}
	open := func(env func() []string, args ...string) cliCase {
		// The server's own client is an app that never answers: a second
		// is enough to wait for it.
		return cliCase{args: append([]string{"--timeout", "1s", "open"}, args...), env: env, check: heard, files: map[string]string{"report.txt": "report\n", "notes v2.md": "notes\n"}}
	}
	refused := map[string]any{"code": "not_supported", "message": "this app does not open URLs"}
	// Rex's app's answer when the system can't open the link
	notOpened := map[string]any{"code": "internal", "message": "The system couldn’t open the link."}
	return []cliCase{
		// the only app connected, the test's own client, which never answers
		open(nil, "https://example.com/x"),
		open(nil, "-v", "https://example.com/x"),
		{args: []string{"open"}},
		// an app that owns the block rex open runs in, the default
		// window's focused block, and REX_CLIENT's
		withSetup(open(inBlock, "https://example.com/x"), app(nil)),
		open(inBlock, "-v", "https://example.com/pull/42?a=1&b=2", "mailto:someone@example.com"),
		open(nil, "-v", "https://example.com/x"),
		open(asClient, "-v", "https://example.com/x"),
		// files, by path here, relative or absolute, and what is neither
		open(inBlock, "-v", "<dir>/report.txt", "<dir>/notes v2.md"),
		open(inBlock, "-v", "<dir>"),
		open(inBlock, "-v", "nosuch"),
		open(inBlock, "-v", "x:y"),
		open(inBlock, "-v", "https://example.com/x", "<dir>/nosuch.txt"),
		open(inBlock, "-v", "http://localhost:3000/login"),
		// an app that refuses
		withSetup(open(inBlock, "https://example.com/x"), app(refused)),
		// an app that could not open it
		withSetup(open(inBlock, "https://example.com/x"), app(notOpened)),
	}
}

// withSetup is cc with setup run before it.
func withSetup(cc cliCase, setup func(*testing.T, *Client)) cliCase {
	cc.setup = setup
	return cc
}

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"open", openCases})
}

// TestRexOpenAlias checks that GoRex's CLI, run as rex-open, is rex
// open, as Rex's is, for a $BROWSER that names one program.
func TestRexOpenAlias(t *testing.T) {
	// given
	// ... GoRex's CLI linked as rex-open, a GoRex server, and an app that owns a block and keeps what it is asked to open
	link := filepath.Join(testDir(t), "rex-open"+exeSuffix)
	if err := os.Symlink(gorexCLIBin(t), link); err != nil {
		t.Fatal(err)
	}
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	asked := make(chan map[string]any, 1)
	c.OnEvent(func(e Event) {
		var v map[string]any
		if e.Type == "client_perform_requested" && json.Unmarshal(e.Payload, &v) == nil {
			asked <- v
			go c.Call("client.reply", map[string]any{"call_id": v["call_id"], "result": nil}, nil)
		}
	})

	// when
	// ... rex-open is given a URL, as a program opens a link with $BROWSER
	_, stderr, err := guardedCLI(t, link, socketIn(dir), nil, "", "https://example.com/login")

	// then
	// ... it asks the app to open it with client.url.open
	if err != nil {
		t.Fatalf("rex-open failed: %v\n%s", err, stderr)
	}
	got := <-asked
	if got["action"] != "client.url.open" || fmt.Sprint(got["args"]) != "map[url:https://example.com/login]" {
		t.Errorf("the app was asked %v %v, want client.url.open of https://example.com/login", got["action"], got["args"])
	}
}
