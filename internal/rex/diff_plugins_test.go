//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// saysProgram is a block plugin that notes its directory and environment
// in the file $1.env, says the lines of the file $1, and then does $2.
const saysProgram = `#!/bin/sh
{ pwd; env; } > "$1.env"
cat "$1" >&4
case $2 in
exit*) exit "${2#exit}" ;;
stay) exec sleep 60 ;;
esac
while read -r line <&3; do
	case $line in
	*'"shutdown"'*) printf '%s\n' '{"type":"bye","reason":"shutdown"}' >&4; exit 0 ;;
	*'"ping"'*) id=${line#*'"id":'}; printf '%s\n' '{"type":"reply","id":'"${id%%[,\}]*}"'}' >&4 ;;
	esac
done
`

// saidPlugin is a plugin that says lines and then does what.
type saidPlugin struct {
	name  string
	lines []string
	what  string
}

// pluginWelcome is a welcome that offers creators, each a JSON object.
func pluginWelcome(creators ...string) string {
	return `{"type":"welcome","version":"v1","creators":[` + strings.Join(creators, ",") + `]}`
}

// creatorJSON is a creator that is right but for more, further members or
// others in place of its own.
func creatorJSON(name, more string) string {
	c := map[string]json.RawMessage{}
	for _, members := range []string{`{"name":` + jsonString(name) + `,"title":"T","description":"D.","flavors":[{"name":"page","title":"P","description":"F."}]}`, "{" + strings.TrimPrefix(more, ",") + "}"} {
		if err := json.Unmarshal([]byte(members), &c); err != nil {
			panic(err)
		}
	}
	b, _ := json.Marshal(c)
	return string(b)
}

// randomText is up to about 280 bytes of what a plugin may put in a line:
// control and format characters, wide ones, and spaces at the cut.
func randomText(r *rand.Rand) string {
	alphabet := []rune("ab \t\n\r\x00\x07\x1b\x7f\u0085\u009b\u00a0\u200b\u2028\u2029\u202eé漢🙂")
	n := r.IntN(20)
	if r.IntN(2) == 0 {
		n = 235 + r.IntN(22)
	}
	var b strings.Builder
	for b.Len() < n {
		if n > 20 && b.Len() < 230 {
			b.WriteByte('x')
			continue
		}
		b.WriteRune(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

// saidPlugins are the plugins TestPluginsMatchRex runs: those that settle
// in a state within seconds, and some of random words and names.
func saidPlugins(r *rand.Rand) []saidPlugin {
	flavors := func(fs string) string { return `,"flavors":[` + fs + `]` }
	flavor := func(more string) string { return `{"name":"a","title":"A","description":"F."` + more + `}` }
	repeat := func(line string, n int) []string { return slices.Repeat([]string{line}, n) }
	ok := pluginWelcome(creatorJSON("com.example.ok", ""))
	plugins := []saidPlugin{
		{"runs", []string{ok}, "loop"},
		{"refuses", []string{`{"type":"bye","reason":"bad\nsettings\u001b[31m"}`}, "exit0"},
		{"refuses-in-silence", []string{`{"type":"bye"}`}, "exit1"},
		{"is-newer", []string{`{"type":"welcome","api_revision":999,"creators":[]}`}, "loop"},
		{"chose-below-0", []string{`{"type":"welcome","api_revision":-1,"creators":[]}`}, "loop"},
		{"exits", []string{pluginWelcome(creatorJSON("com.example.exits", ""))}, "exit3"},
		{"leaves-and-stays", []string{pluginWelcome(), `{"type":"bye","reason":"done"}`}, "stay"},
		{"offers-nothing", []string{`{"type":"welcome"}`}, "loop"},
		{"breaks-19", append([]string{pluginWelcome()}, repeat("junk", 19)...), "loop"},
		{"breaks-20", append([]string{pluginWelcome()}, repeat("junk", 20)...), "loop"},
		{"breaks-first", append(repeat("junk", 20), pluginWelcome()), "loop"},
		{"breaks-with-replies", append([]string{pluginWelcome()}, repeat(`{"type":"reply","id":999}`, 20)...), "loop"},
		{"breaks-with-welcomes", append([]string{pluginWelcome()}, repeat(pluginWelcome(), 20)...), "loop"},
		{"says-unknown", append([]string{pluginWelcome()}, repeat(`{"type":"zzz"}`, 30)...), "loop"},
		{"says-nothing", append([]string{pluginWelcome()}, repeat("", 30)...), "loop"},
		{"says-too-much", []string{pluginWelcome(), strings.Repeat("q", 9<<20)}, "loop"},
		{"catalogue", []string{pluginWelcome(
			creatorJSON("com.x.esc", `,"title":"T\u001b[31m\nx","description":"D\u0007\n."`), creatorJSON("com.x.long", `,"title":"`+strings.Repeat("t", 400)+`"`),
			creatorJSON("com.x.space", `,"title":" "`), creatorJSON("com.x.dspace", `,"description":" "`),
			creatorJSON("com.x.dup", `,"title":"One"`), creatorJSON("com.x.dup", `,"title":"Two"`),
			creatorJSON("com.x.dupfl", flavors(flavor("")+","+flavor(`,"title":"B"`))),
			creatorJSON("com.x.order", flavors(flavor(`,"name":"b"`)+","+flavor(`,"name":"_x"`)+","+flavor(`,"name":"B"`)+","+flavor(`,"name":"a-b"`)+","+flavor(`,"name":"a"`)+","+flavor(`,"name":"a_b"`))),
			creatorJSON("com.x.apiempty", `,"api":{}`), creatorJSON("com.x.apinull", `,"api":null`),
			creatorJSON("com.x.api", `,"api":{"methods":{"get":{}},"events":{"changed":{"type":"object"}}}`), creatorJSON("com.x.apibad", `,"api":{"methods":{"Bad Name":{"description":"x"}}}`),
			creatorJSON("com.x.optobj", flavors(flavor(`,"options_schema":{"type":"object"},"ui":["terminal"]`))), creatorJSON("com.x.optfalse", flavors(flavor(`,"options_schema":false`))),
			creatorJSON("com.x.optnull", flavors(flavor(`,"options_schema":null`))), creatorJSON("com.x.optnonsense", flavors(flavor(`,"options_schema":{"type":"nonsense"}`))),
			creatorJSON("com.x.optstr", flavors(flavor(`,"options_schema":"x"`))), creatorJSON("com.x.optnum", flavors(flavor(`,"options_schema":42`))), creatorJSON("com.x.opttype", flavors(flavor(`,"options_schema":{"type":5}`))),
			creatorJSON("com.x.uibad", flavors(flavor(`,"ui":["web"]`))), creatorJSON("com.x.uiempty", flavors(flavor(`,"ui":[]`))),
			creatorJSON("com.x.flbad", flavors(flavor(`,"name":"a b"`))), creatorJSON("com.x.flname", flavors(flavor(`,"name":"A_1-b"`))), creatorJSON("com.x.fllong", flavors(flavor(`,"name":"`+strings.Repeat("a", 300)+`"`))),
			creatorJSON("com.x.flnotitle", flavors(`{"name":"a","description":"F."}`)), creatorJSON("com.x.flnodesc", flavors(`{"name":"a","title":"A"}`)), creatorJSON("com.x.flspace", flavors(flavor(`,"description":" "`))),
			creatorJSON("com.x.nofl", `,"flavors":[]`), creatorJSON("com.x.nodesc", `,"description":""`), creatorJSON("com.x.notitle", `,"title":""`),
			creatorJSON("com."+strings.Repeat("a", 63), ""), creatorJSON("com."+strings.Repeat("a", 64), ""), creatorJSON("com"+strings.Repeat(".aaaa", 80), ""), creatorJSON("com.superlogical", ""), creatorJSON("com.superlogical.z", ""), creatorJSON("", ""),
		)}, "loop"},
	}
	for i := range 12 {
		text := jsonString(randomText(r))
		plugins = append(plugins, saidPlugin{fmt.Sprint("random-version-", i), []string{`{"type":"welcome","version":` + text + `,"creators":[]}`}, "loop"},
			saidPlugin{fmt.Sprint("random-refusal-", i), []string{`{"type":"bye","reason":` + text + `}`}, "exit0"})
	}
	names, flavorNames, seen := []string{}, []string{}, map[string]bool{}
	for range 60 {
		name := make([]byte, 1+r.IntN(5))
		for i := range name {
			name[i] = "ab1-._A"[r.IntN(7)]
		}
		if !seen[string(name)] {
			names = append(names, creatorJSON(string(name), ""))
			flavorNames = append(flavorNames, creatorJSON(fmt.Sprint("com.fl.n", len(flavorNames)), flavors(flavor(`,"name":"`+string(name)+`"`))))
		}
		seen[string(name)] = true
	}
	return append(plugins, saidPlugin{"random-names", []string{pluginWelcome(names...)}, "loop"}, saidPlugin{"random-flavors", []string{pluginWelcome(flavorNames...)}, "loop"})
}

// settled is a server's plugins and their creators in words that do not
// vary from run to run.
func settled(t *testing.T, status, creators []byte) []string {
	t.Helper()
	var st struct {
		Plugins []map[string]any `json:"plugins"`
	}
	var list struct {
		Creators []map[string]any `json:"creators"`
	}
	if err := json.Unmarshal(status, &st); err != nil {
		t.Fatalf("%v in %s", err, status)
	}
	if err := json.Unmarshal(creators, &list); err != nil {
		t.Fatalf("%v in %s", err, creators)
	}
	var out []string
	for _, p := range st.Plugins {
		delete(p, "pid")
		delete(p, "restarts") // it depends on when each is asked
		for _, k := range []string{"last_error", "availability"} {
			if m, ok := p[k].(map[string]any); ok {
				delete(m, "at")
				delete(m, "retry_at")
			}
		}
		b, _ := json.Marshal(p)
		out = append(out, string(b))
	}
	for _, c := range list.Creators {
		if c["plugin"] == nil {
			continue
		}
		delete(c, "host_id")
		if a, ok := c["availability"].(map[string]any); ok {
			delete(a, "retry_at")
		}
		b, _ := json.Marshal(c)
		out = append(out, string(b))
	}
	return out
}

// TestPluginsMatchRex runs the same plugins under a throwaway Rex and a
// GoRex server, and compares what each says of them, the creators they
// offer, and the directory and variables they run with. What is not
// compared: process IDs, times and how often each restarted.
func TestPluginsMatchRex(t *testing.T) {
	// given
	// ... Rex and GoRex on the same configuration file of plugins
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	plugins := saidPlugins(rand.New(rand.NewPCG(seed, 0)))
	files := func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "says"), []byte(saysProgram), 0o700); err != nil {
			t.Fatal(err)
		}
		var lua strings.Builder
		for _, p := range plugins {
			path := filepath.Join(dir, p.name)
			writeFile(t, path, strings.Join(p.lines, "\n")+"\n")
			fmt.Fprintf(&lua, "rex.plugin{ name = %q, command = { %q, %q, %q }, env = { FOO = \"bar\", REX_PLUGIN_PIPES = \"9\" } }\n", p.name, filepath.Join(dir, "says"), path, p.what)
		}
		writeFile(t, filepath.Join(dir, "init.lua"), lua.String())
	}
	bin := rexBinary(t)
	testHome(t)
	theirs, ours := testDir(t), testDir(t)
	files(theirs)
	files(ours)
	runRex(t, bin, theirs)
	started := make(chan *Server, 1)
	serving = func(s *Server) {
		if s.dir == ours {
			started <- s
		}
	}
	t.Cleanup(func() { serving = nil })
	c, done := serveAt(t, ours)
	t.Cleanup(func() { c.Shutdown(); <-done })
	srv := <-started

	// when
	// ... each has settled, a plugin that said goodbye killed after 5 s
	ask := func() (rexSays, gorexSays []string) {
		status, _, err := rexCLI(t, socketIn(theirs), "server", "status", "--json")
		if err != nil {
			t.Fatal(err)
		}
		list, _, err := rexCLI(t, socketIn(theirs), "api", "call", "block_creator.list", "{}")
		if err != nil {
			t.Fatal(err)
		}
		mine, _ := srv.supervisor.list()
		ourStatus, _ := json.Marshal(map[string]any{"plugins": mine})
		out, _ := srv.blockCreatorList(nil, struct{}{})
		ourList, _ := json.Marshal(out)
		return settled(t, []byte(status), []byte(list)), settled(t, ourStatus, ourList)
	}
	rexSays, gorexSays := ask()
	for deadline := time.Now().Add(25 * time.Second); (!slices.Equal(rexSays, gorexSays) || !strings.Contains(strings.Join(rexSays, "\n"), "signal: killed")) && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		rexSays, gorexSays = ask()
	}

	// then
	// ... they say the same
	for _, l := range rexSays {
		if !slices.Contains(gorexSays, l) {
			t.Errorf("only Rex says %.2000s", l)
		}
	}
	for _, l := range gorexSays {
		if !slices.Contains(rexSays, l) {
			t.Errorf("only GoRex says %.2000s", l)
		}
	}
	// ... and a plugin runs in the same place, with the same variables
	if r, g := ranWith(t, theirs), ranWith(t, ours); r != g {
		t.Errorf("under Rex a plugin runs with\n%s\nunder GoRex with\n%s", r, g)
	}
}

// ranWith is where the plugin "runs" of the server in dir ran, below the
// server's state, and the names of its variables with the values that count.
func ranWith(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "runs.env"))
	if err != nil {
		t.Fatal(err)
	}
	where, env, _ := strings.Cut(string(b), "\n")
	_, where, _ = strings.Cut(where, "/plugins/")
	var vars []string
	for _, kv := range strings.Split(env, "\n") {
		if regexp.MustCompile(`^(FOO|REX_PLUGIN_PIPES|TERM|HOME)=`).MatchString(kv) {
			vars = append(vars, kv)
		} else if name, _, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(name, "REX_") {
			// runRex keeps the test's own from Rex.
			if _, inherited := os.LookupEnv(name); !inherited || name == "REX_SERVER" {
				vars = append(vars, name)
			}
		}
	}
	slices.Sort(vars)
	return where + "\n" + strings.Join(vars, "\n")
}
