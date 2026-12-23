package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestPrintPlugins checks how rex server status and rex whoami show the
// block plugins, in the words recorded from Rex 1.1.0-preview.2.
func TestPrintPlugins(t *testing.T) {
	// given
	// ... plugins in each state, one to be retried and one whose retry is due
	at := func(in time.Duration) string { return time.Now().Add(in).Format(time.RFC3339Nano) }
	plugins := fmt.Sprintf(`[
{"name":"ok","pid":7,"version":"v1 2","creators":["com.example.a","com.example.b"]},
{"name":"new","availability":{"state":"starting","reason":"plugin_starting","message":"the plugin is starting"},"pid":8},
{"name":"crash","availability":{"state":"unavailable","reason":"plugin_crashed","message":"the plugin crashed","retry_at":%[1]q},"restarts":2,"last_error":{"message":"the plugin crashed (exit status 3)","at":%[3]q}},
{"name":"due","availability":{"state":"unavailable","reason":"plugin_crashed","message":"the plugin crashed","retry_at":%[2]q},"version":"v1"},
{"name":"refuse","availability":{"state":"unavailable","reason":"plugin_failed","message":"the plugin failed to start"},"last_error":{"message":"the plugin refused to start","plugin_message":"bad \"settings\"","at":%[3]q}},
{"name":"off","availability":{"state":"unavailable","reason":"plugin_disabled","message":"the plugin is disabled"}}]`,
		at(4400*time.Millisecond), at(-time.Second), at(0)) // 4.4 s, which a slow machine still prints as 4 s

	// when
	// ... they are printed
	var got strings.Builder
	printPlugins(&got, json.RawMessage(plugins))

	// then
	// ... each has its line, and what is known of it under it
	want := `plugin: ok: running (pid 7, version v1 2)
  creators: com.example.a, com.example.b
plugin: new: starting: plugin_starting (pid 8)
plugin: crash: unavailable: plugin_crashed, retry in 4s
  restarts: 2
  last error: the plugin crashed (exit status 3)
plugin: due: unavailable: plugin_crashed, retry now (version v1)
plugin: refuse: unavailable: plugin_failed
  last error: the plugin refused to start (the plugin said: "bad \"settings\"")
plugin: off: unavailable: plugin_disabled
`
	if got.String() != want {
		t.Errorf("printed\n%s\nwant\n%s", got.String(), want)
	}
}
