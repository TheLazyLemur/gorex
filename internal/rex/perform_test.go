//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// requests keeps the call_ids of the client_perform_requested events a
// client hears.
func requests(c *Client) chan string {
	ch := make(chan string, 64)
	c.OnEvent(func(e Event) {
		var p struct {
			CallID string `json:"call_id"`
		}
		if e.Type == "client_perform_requested" && json.Unmarshal(e.Payload, &p) == nil {
			ch <- p.CallID
		}
	})
	return ch
}

// performAsync calls client.perform in the background, sending the
// code it fails with, empty when it succeeds.
func performAsync(c *Client, params map[string]any) chan string {
	ch := make(chan string, 1)
	go func() { ch <- codeOf(c, "client.perform", params) }()
	return ch
}

// TestPerformTimeout checks that a request the client does not answer in
// time fails with timeout, that its reply comes too late, and that the
// next request in line is asked only then.
func TestPerformTimeout(t *testing.T) {
	// given
	// ... an app that hears requests and answers none, and two requests for it
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	app := dial(t)
	asked := requests(app)
	first := performAsync(c, map[string]any{"client_id": app.ID, "action": "first", "timeout_ms": 200})
	firstCall := <-asked
	second := performAsync(c, map[string]any{"client_id": app.ID, "action": "second", "timeout_ms": 5000})

	// when
	// ... the first request's time passes, then the app answers it, then the second
	firstCode := <-first
	late := codeOf(app, "client.reply", map[string]any{"call_id": firstCall, "result": nil})
	secondCall := <-asked
	must(t, app, "client.reply", map[string]any{"call_id": secondCall, "result": nil}, nil)

	// then
	// ... the first times out, its reply finds nothing waiting, and the second is asked after it and performed
	if firstCode != CodeTimeout || late != CodeNotFound || secondCall == firstCall || <-second != "" {
		t.Errorf("first %q, late reply %q, calls %q then %q", firstCode, late, firstCall, secondCall)
	}
}

// TestPerformClientLeaves checks that a client's line holds one request
// asked and 16 waiting, refusing one more at once, and that when the
// client leaves each fails with client_unavailable and the client is
// gone.
func TestPerformClientLeaves(t *testing.T) {
	// given
	// ... an app that answers nothing, asked once, and 17 more requests for it
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	app, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	asked := requests(app)
	first := performAsync(c, map[string]any{"client_id": app.ID, "action": "a0"})
	<-asked
	done := make(chan string, maxPerformWaiting+1)
	for i := 1; i <= maxPerformWaiting+1; i++ {
		go func() { done <- <-performAsync(c, map[string]any{"client_id": app.ID, "action": fmt.Sprint("a", i)}) }()
	}
	var refused string
	select {
	case refused = <-done:
	case <-time.After(5 * time.Second):
	}

	// when
	// ... the app leaves
	app.Close()
	codes := []string{<-first}
	for range maxPerformWaiting {
		codes = append(codes, <-done)
	}
	after := codeOf(c, "client.perform", map[string]any{"client_id": app.ID, "action": "after"})

	// then
	// ... one request was refused while the app was there, the line's fail with client_unavailable, and the client is no more
	if refused != CodeClientUnavailable || slices.ContainsFunc(codes, func(code string) bool { return code != CodeClientUnavailable }) || after != CodeNotFound {
		t.Errorf("refused %q, the line's %q, after leaving %q", refused, codes, after)
	}
}

// TestPerformSelf checks that a client can answer its own request: its
// reply does not wait in line behind the request it answers.
func TestPerformSelf(t *testing.T) {
	// given
	// ... a client that answers each request with a result
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()
	var once sync.Once
	c.OnEvent(func(e Event) {
		var p struct {
			CallID string `json:"call_id"`
		}
		if e.Type == "client_perform_requested" && json.Unmarshal(e.Payload, &p) == nil {
			once.Do(func() { go c.Call("client.reply", map[string]any{"call_id": p.CallID, "result": "done"}, nil) })
		}
	})

	// when
	// ... it asks itself to perform an action
	var out performOut
	err := c.Call("client.perform", map[string]any{"client_id": c.ID, "action": "x", "timeout_ms": 2000}, &out)

	// then
	// ... it performs it, with its result
	if err != nil || string(out.Result) != `"done"` || out.PerformedBy != c.ID {
		t.Errorf("perform: %v %+v", err, out)
	}
}
