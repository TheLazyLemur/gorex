//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// promptCase is an action of testdata/config/prompts.lua that a CLI
// connection runs while two apps are connected: app0 answers each
// question with replies, in turn, each a result's JSON, "error:code" for
// an error or "leave" to close its connection, and app1 answers with
// not_supported, or says nothing when silent. With during, the CLI runs
// that action, or that method when it has a dot, once app0 has the
// question, before app0 answers.
type promptCase struct {
	name, action, args string
	replies            []string
	silent             bool
	during             string
}

// ask is the ask action: rex.ui's function fn with the options spec.
func ask(fn, spec string, replies ...string) promptCase {
	return promptCase{action: "ask", args: fmt.Sprintf(`{"fn":%q,"spec":%s}`, fn, spec), replies: replies}
}

func (pc promptCase) named(name string) promptCase { pc.name = name; return pc }

func silent(pc promptCase) promptCase { pc.silent = true; return pc }

var promptCases = []promptCase{
	silent(ask("input", `{"title":"Branch","placeholder":"name","value":"main","confirm":"Create"}`, `{"text":"feature"}`).named("input answered")),
	ask("input", `{"title":"Branch"}`, `{"text":""}`).named("input answered empty"),
	ask("input", `{"title":"Branch"}`, `{"cancelled":true}`).named("input cancelled"),
	ask("input", `{"title":"Branch"}`, `{"ids":["a"]}`, `{"cancelled":false}`, `{"cancelled":true,"text":"a"}`, `{"text":5}`, `null`, `{}`, `"a"`, `{"text":"ok"}`).named("input refusing answers"),
	ask("input", `{"title":5,"placeholder":6,"items":["x"],"multiple":true,"other":1}`, `{"text":"a"}`).named("input options left out or turned to text"),
	ask("input", `{"title":"T","timeout":0.5}`, `{"text":"a"}`).named("input timeout in seconds"),
	ask("input", `{"title":"T","timeout":5000}`, `{"text":"a"}`).named("input timeout at most an hour"),
	ask("input", `{"title":"T","timeout":0.3}`).named("input timing out"),
	ask("pick", `{"title":"Pick","items":["a","b"]}`, `{"ids":["b"]}`).named("pick of strings"),
	ask("pick", `{"title":"Stage","confirm":"Stage","items":[{"id":"x","title":"X","subtitle":"dir","icon":"document","detail":"M"},{"id":"y","icon":"weird","subtitle":3,"selected":true}]}`, `{"ids":["x"]}`).named("pick of tables"),
	ask("pick", `{"title":"T","multiple":true,"items":[{"id":"x","title":"X","selected":true},"y","z"]}`, `{"ids":["q"]}`, `{"ids":["x","x"]}`, `{"text":"x"}`, `{"ids":["z","x"]}`).named("pick of several"),
	ask("pick", `{"title":"T","multiple":true,"items":["x","y"]}`, `{"ids":null}`, `{"ids":[]}`).named("pick of none"),
	ask("pick", `{"title":"T","items":["x","y"]}`, `{"ids":["x","y"]}`, `{"ids":[]}`, `{"ids":["q"]}`, `{"text":"x"}`, `{"ids":"x"}`, `{"ids":["x"],"extra":1}`).named("pick refusing answers"),
	ask("pick", `{"title":"T","allow_other":true,"items":["x","y"]}`, `{"text":"mine"}`).named("pick of other text"),
	ask("pick", `{"title":"T","allow_other":true,"items":["x","y"]}`, `{"ids":["y"]}`).named("pick of other, an item"),
	ask("pick", `{"title":"T","items":[]}`, `{"ids":[]}`, `{"cancelled":true}`).named("pick of no items"),
	ask("input", `{"title":"T"}`, "error:not_supported").named("every app unsupported"),
	ask("input", `{"title":"T"}`, "error:internal").named("an app failing"),
	ask("input", `{"title":"T"}`, "leave").named("the app leaving"),
	{name: "two questions", action: "twice", replies: []string{`{"text":"one"}`}},
	{name: "a helper asks", action: "helped", replies: []string{`{"text":"h"}`}},
	{name: "the asker's next requests run", action: "ask", args: `{"fn":"input","spec":{"title":"T"}}`, replies: []string{`{"text":"a"}`}, during: "plain"},
	silent(promptCase{name: "every app busy", action: "ask", args: `{"fn":"input","spec":{"title":"T"}}`, replies: []string{`{"text":"a"}`}, during: "again"}),
	silent(promptCase{name: "a reload cancelling", action: "ask", args: `{"fn":"input","spec":{"title":"T"}}`, during: "server.config_reload"}),
	{name: "a lock held while the action asks", action: "locked", replies: []string{`{"text":"a"}`}, during: "try"},
	{name: "a lock released before the action asks", action: "released", replies: []string{`{"text":"a"}`}, during: "try"},
	{name: "a lock ending with its action", action: "try"},
	{name: "pcall cannot ask", action: "guarded"},
	{name: "a metamethod cannot ask", action: "metamethod"},
	{name: "an iterator cannot ask", action: "iterator"},
	{name: "rex.invoke cannot ask", action: "invoked"},
	{name: "a coroutine cannot ask", action: "own_coroutine"},
	ask("input", `{}`).named("input without a title"),
	ask("input", `{"title":""}`).named("input with an empty title"),
	ask("input", `{"title":"T","timeout":0}`).named("input with no time"),
	ask("input", `{"title":"T","timeout":"5"}`).named("input with timeout text"),
	ask("pick", `{"title":"T"}`).named("pick without items"),
	ask("pick", `{"title":"T","items":[{"title":"X"}]}`).named("pick of an item without id"),
	ask("pick", `{"title":"T","items":["x","x"]}`).named("pick of an id twice"),
	ask("pick", `{"title":"T","items":[1]}`).named("pick of a number"),
	ask("pick", `{"title":"T","multiple":true,"allow_other":true,"items":["x"]}`).named("pick of several and other"),
	ask("pick", `{"title":"T","multiple":"yes","items":["x"]}`).named("pick with multiple text"),
}

// TestDifferentialPrompts runs each prompt case against a throwaway Rex
// and a GoRex server, and compares what the apps heard, how their
// replies went and what the action returned.
func TestDifferentialPrompts(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server whose configuration file
	// ... defines actions that ask
	testHome(t)
	text, err := os.ReadFile(fixture("prompts.lua"))
	if err != nil {
		t.Fatal(err)
	}
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	socks := map[string]string{"Rex": socketIn(rexDir), "GoRex": socketIn(ourDir)}
	for name, dir := range map[string]string{"Rex": rexDir, "GoRex": ourDir} {
		writeFile(t, filepath.Join(dir, "init.lua"), string(text))
		var reload map[string]any
		app, err := dialSocket(socks[name])
		if err != nil {
			t.Fatal(err)
		}
		must(t, app, "server.config_reload", map[string]any{}, &reload)
		app.Close()
		if d := reload["diagnostics"].([]any); len(d) != 0 {
			t.Fatalf("%s found the configuration wrong: %v", name, d)
		}
	}
	// The client serve made leaves, so as not to be asked; another stops
	// the server.
	c.Close()
	defer func() {
		if sc, err := dialSocket(socks["GoRex"]); err == nil {
			sc.Shutdown()
		}
	}()

	// when
	// ... each case runs on each server, the servers side by side
	heard := map[string][][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, sock := range socks {
		wg.Go(func() {
			var out [][]string
			for _, pc := range promptCases {
				out = append(out, runPrompt(t, sock, pc))
			}
			mu.Lock()
			heard[name] = out
			mu.Unlock()
		})
	}
	wg.Wait()

	// then
	// ... each case went the same way on each
	for i, pc := range promptCases {
		rb, ob := strings.Join(heard["Rex"][i], "\n    "), strings.Join(heard["GoRex"][i], "\n    ")
		t.Logf("%s\n  Rex:\n    %s", pc.name, rb)
		if rb != ob {
			t.Errorf("case %q differs:\n  Rex:\n    %s\n  GoRex:\n    %s", pc.name, rb, ob)
		}
	}
}

// runPrompt runs a prompt case against the server listening on sock,
// on connections of its own, and returns what happened: what each app
// heard and how its replies went, what the action running during it
// returned, and what the action returned, error messages by their codes.
func runPrompt(t *testing.T, sock string, pc promptCase) []string {
	t.Helper()
	apps := [2]*Client{}
	for i := range apps {
		c, err := dialSocket(sock)
		if err != nil {
			t.Error(err)
			return nil
		}
		defer c.Close()
		apps[i] = c
	}
	asker, err := DialCLI(context.Background(), sock)
	if err != nil {
		t.Error(err)
		return nil
	}
	defer asker.Close()
	// Earlier cases' apps have left: only these two are asked.
	for list, deadline := (clientListOut{}), time.Now().Add(5*time.Second); len(slices.DeleteFunc(list.Clients, func(c listedClient) bool { return c.Info.Kind != "app" })) != 2; time.Sleep(5 * time.Millisecond) {
		list = clientListOut{}
		if err := apps[0].Call("client.list", map[string]any{}, &list); err != nil || time.Now().After(deadline) {
			t.Errorf("other clients stayed: %v %+v", err, list)
			return nil
		}
	}
	var mu sync.Mutex
	// Each app's events, then its replies; what ran during; the action.
	lines := [6][]string{}
	note := func(i int, f string, a ...any) {
		mu.Lock()
		lines[i] = append(lines[i], fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	outcome := func(err error) string {
		if ae, ok := err.(*APIError); ok {
			return ae.Code
		}
		if err != nil {
			return err.Error()
		}
		return "ok"
	}
	var answered sync.WaitGroup
	// app0 answers each question once app1 has, so that each server
	// hears them in turn.
	app1Said := make(chan struct{}, 8)
	for i, app := range apps {
		app.OnEvent(func(e Event) {
			if !strings.HasPrefix(e.Type, "client_prompt") {
				return
			}
			note(2*i, "heard %s %s", e.Type, e.Payload)
			var v map[string]any
			json.Unmarshal(e.Payload, &v)
			if e.Type != "client_prompt_requested" || i == 1 && pc.silent {
				return
			}
			answered.Add(1)
			go func() {
				defer answered.Done()
				reply := func(r map[string]any) string {
					r["call_id"] = v["call_id"]
					return outcome(app.Call("client.reply", r, nil))
				}
				if i == 1 {
					note(3, "error not_supported: %s", reply(map[string]any{"error": map[string]any{"code": "not_supported", "message": "no palette"}}))
					app1Said <- struct{}{}
					return
				}
				if !pc.silent {
					<-app1Said
				}
				if pc.during != "" {
					var res actionOut
					call := func() error { return asker.Call("client.action", map[string]any{"action": pc.during}, &res) }
					if strings.Contains(pc.during, ".") {
						call = func() error { return asker.Call(pc.during, map[string]any{}, nil) }
					}
					err := call()
					note(4, "%s while the question waits: %s %s", pc.during, outcome(err), res.Result)
				}
				for _, r := range pc.replies {
					switch {
					case r == "leave":
						note(1, "leaves")
						app.Close()
					case strings.HasPrefix(r, "error:"):
						note(1, "error %s: %s", r[6:], reply(map[string]any{"error": map[string]any{"code": r[6:], "message": "cannot"}}))
					default:
						note(1, "result %s: %s", r, reply(map[string]any{"result": json.RawMessage(r)}))
					}
				}
			}()
		})
	}
	var res actionOut
	in := map[string]any{"action": pc.action}
	if pc.args != "" {
		in["args"] = json.RawMessage(pc.args)
	}
	err = asker.Call("client.action", in, &res)
	answered.Wait()
	// Each app's events come before the answer to a call it makes after.
	for _, app := range apps {
		app.Call("client.list", map[string]any{}, nil)
	}
	note(5, "action: %s %s", outcome(err), res.Result)
	mu.Lock()
	defer mu.Unlock()
	return slices.Concat([]string{"app0:"}, lines[0], lines[1], []string{"app1:"}, lines[2], lines[3], lines[4], lines[5])
}
