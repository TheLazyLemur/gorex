//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// serversCase is a client.action request for an action of
// testdata/config/servers.lua, its session and block those of the other
// server when other is set.
type serversCase struct {
	action     string
	listed     bool
	server     string
	session    bool
	fixedBlock bool
	otherBlock bool
}

var serversCases = []serversCase{
	{action: "context", listed: true, server: "other", session: true, fixedBlock: true},
	{action: "context", listed: true},
	{action: "list", listed: true, server: "other", session: true},
	{action: "focus", listed: true, server: "other", session: true},
	{action: "block", listed: true, server: "other", session: true, otherBlock: true},
	{action: "handle", listed: true},
	{action: "handle"},
	{action: "blockhandle", listed: true},
	{action: "blockhandle", listed: true, server: "other", session: true, otherBlock: true},
	{action: "unlisted", listed: true},
	{action: "names", listed: true},
	{action: "here", listed: true},
	{action: "exec", listed: true, server: "other", session: true},
	{action: "exec", listed: true},
	{action: "exectimeout", listed: true, server: "other", session: true},
	{action: "execmax", listed: true, server: "other", session: true},
	{action: "execinteractive", listed: true, server: "other", session: true},
	{action: "execblock", listed: true, server: "other", session: true, otherBlock: true},
	{action: "execblocktable", listed: true, server: "other", session: true, otherBlock: true},
	{action: "execblockcwd", listed: true, server: "other", session: true, otherBlock: true},
	{action: "execbadblock", listed: true, server: "other", session: true, otherBlock: true},
	{action: "execbadopts", listed: true, server: "other", session: true},
	{action: "execmaxcuts", listed: true, server: "other", session: true},
	{action: "execinteractivefalse", listed: true, server: "other", session: true},
}

// TestDifferentialServers checks configuration file actions that call
// another server of their client's: the home server asks the client
// with client_call_requested, which makes the call there and answers
// with client.reply, as the app does for a host's session.
func TestDifferentialServers(t *testing.T) {
	// given
	// ... a throwaway Rex pair and a GoRex pair, the home of each with servers.lua, the other with a session
	testHome(t)
	text, err := os.ReadFile(fixture("servers.lua"))
	if err != nil {
		t.Fatal(err)
	}
	socks := map[string][2]string{}
	rexHome, rexOther := startRex(t), startRex(t)
	socks["Rex"] = [2]string{socketIn(rexHome), socketIn(rexOther)}
	ourHome, ourOther := testDir(t), testDir(t)
	homeC, _ := serveAt(t, ourHome)
	otherC, _ := serveAt(t, ourOther)
	defer homeC.Shutdown()
	defer otherC.Shutdown()
	socks["GoRex"] = [2]string{socketIn(ourHome), socketIn(ourOther)}
	writeFile(t, filepath.Join(rexHome, "init.lua"), string(text))
	writeFile(t, filepath.Join(ourHome, "init.lua"), string(text))

	// when
	// ... each case runs on each pair, the home's client making the calls asked of it on the other server
	heard := map[string][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, pair := range socks {
		wg.Go(func() {
			home, err := dialSocket(pair[0])
			if err != nil {
				t.Error(err)
				return
			}
			defer home.Close()
			other, err := dialSocket(pair[1])
			if err != nil {
				t.Error(err)
				return
			}
			defer other.Close()
			var reload struct {
				Diagnostics []any `json:"diagnostics"`
			}
			must(t, home, "server.config_reload", map[string]any{}, &reload)
			if len(reload.Diagnostics) != 0 {
				t.Errorf("%s found the configuration wrong: %v", name, reload.Diagnostics)
			}
			// standin sets no title: cmd.exe's console sets one a moment after it starts, which the block case would race.
			block := map[string]any{"flavor": ShellFlavor, "options": map[string]any{"shell": "none", "command": standin("sleep", "600"), "login": false}}
			var made struct {
				ID string `json:"session_id"`
			}
			must(t, other, "session.create", map[string]any{"label": "far", "initial_windows": []any{map[string]any{"layout": map[string]any{"block": block}}}}, &made)
			// The app hears the whole of each server it reaches.
			must(t, other, "session.attach_all", map[string]any{"event_scope": "all"}, nil)
			var view SessionView
			must(t, other, "session.view", map[string]any{"session_id": made.ID}, &view)
			otherBlock := string(view.Windows[0].FocusedBlockID)
			// The home's directory as it is, and quoted, which on Windows
			// doubles its backslashes.
			dir := socketDir(pair[0])
			normal := strings.NewReplacer(made.ID, "<session>", otherBlock, "<block>", strings.Trim(jsonString(dir), `"`), "<dir>", dir, "<dir>")
			var out []string
			var outMu sync.Mutex
			home.OnEvent(func(e Event) {
				if e.Type != "client_call_requested" {
					return
				}
				var p struct {
					CallID string          `json:"call_id"`
					Server string          `json:"server"`
					Method string          `json:"method"`
					Args   json.RawMessage `json:"args"`
				}
				json.Unmarshal(e.Payload, &p)
				asked := anyID.ReplaceAllString(normal.Replace("asked "+p.Server+" "+p.Method+" "+string(p.Args)), "<made>")
				outMu.Lock()
				// A program's end is polled for as long as it runs, as many times as that takes.
				if len(out) == 0 || out[len(out)-1] != asked {
					out = append(out, asked)
				}
				outMu.Unlock()
				go func() {
					var res json.RawMessage
					reply := map[string]any{"call_id": p.CallID}
					// The client starts no login shell, which would read the account's startup files.
					if p.Method == "session.new_block" {
						p.Args = json.RawMessage(strings.Replace(string(p.Args), `"exit":`, `"login":false,"exit":`, 1))
					}
					if err := other.Call(p.Method, p.Args, &res); err != nil {
						reply["error"] = map[string]any{"code": "internal", "message": "the call failed"}
					} else {
						reply["result"] = res
					}
					home.Call("client.reply", reply, nil)
				}()
			})
			for _, sc := range serversCases {
				in := map[string]any{"action": sc.action}
				if sc.listed {
					in["servers"] = []any{map[string]any{"name": "other", "id": "X"}}
				}
				if sc.server != "" {
					in["server"] = sc.server
				}
				if sc.session {
					in["session_id"] = made.ID
				}
				if sc.fixedBlock {
					in["block_id"] = "block:01a24600-0000-7000-8000-000000000001"
				}
				if sc.otherBlock {
					in["block_id"] = otherBlock
				}
				var res struct {
					Result json.RawMessage `json:"result"`
				}
				err := home.Call("client.action", in, &res)
				outMu.Lock()
				out = append(out, anyPID.ReplaceAllString(normal.Replace(sc.action+" "+string(res.Result)+" "+errText(err)), "${1}<pid>"))
				outMu.Unlock()
			}
			mu.Lock()
			heard[name] = out
			mu.Unlock()
		})
	}
	wg.Wait()

	// then
	// ... GoRex's results and calls asked are Rex's
	for i := range max(len(heard["Rex"]), len(heard["GoRex"])) {
		var r, g string
		if i < len(heard["Rex"]) {
			r = heard["Rex"][i]
		}
		if i < len(heard["GoRex"]) {
			g = heard["GoRex"][i]
		}
		if r != g {
			t.Errorf("step %d:\n Rex   %s\n GoRex %s", i, r, g)
		}
	}
}

// anyPID is a process's ID in JSON, or in JSON quoted in JSON, such as
// a title's owner's, which Windows' console sets.
var anyPID = regexp.MustCompile(`(pid\\?":)\d+`)

// errText is an error's text, empty for none.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return "error: " + err.Error()
}
