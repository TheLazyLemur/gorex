//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A differential test runs the same scenario against a throwaway Rex and
// a GoRex server, through GoRex's client, and compares what each answers
// and what an observer attached to the session hears.

// call is a step of a scenario: on connection conn (actor, observer,
// stranger or extra), with arguments as JSON in which a placeholder, such
// as "block#2", stands for the ID it was given on that server. A method
// written "m until text" calls m again until its result holds text, for
// a program's output to arrive; the stream steps of diff_stream_test.go
// read a block's stream, and the audio steps of diff_audio_test.go an
// audio block's. events.block gives the block events the
// observer heard so far, those named in names, or all but
// process_changed; conn.open connects the extra connection and
// conn.close closes it, conn.drop drops it without a close and
// conn.resume continues its client on a new connection. app.answer makes a connection play an app: it
// answers each client_perform_requested with the reply its arguments
// give, call_id added, says nothing when they are empty, and closes its
// connection when they are {"leave":true}; app.heard gives the requests
// it heard since the last app.heard. config.use writes the server's
// configuration file and its modules, each named from the server's
// directory, from a file of testdata/config or {"text": ...}, or removes
// it for null;
// server.status config gives server.status's config alone. A method
// written "m words" leaves out its diagnostics' messages, one written
// "m settled" calls m again until its result stays the same a while, for
// events a server may send late under load, and one written "m message"
// compares its error's message too.
type call struct {
	conn   int
	method string
	args   string
}

// The connections of a scenario: the actor makes most calls; the
// observer attaches to the session and its events are compared; the
// stranger attaches to nothing; the extra connects only when a step
// opens it.
const (
	actor = iota
	observer
	stranger
	extra
)

// scenario is a list of calls, run after the prologue: the actor creates
// session#1, the observer attaches to it, then the actor does.
type scenario struct {
	name  string
	steps []call
}

var prologue = []call{
	{actor, "session.create", `{"label":"diff"}`},
	{observer, "session.attach", `{"session_id":"session#1"}`},
	{actor, "session.attach", `{"session_id":"session#1"}`},
}

// sh is a layout of one block whose program prints nothing and runs
// longer than any scenario. shell none keeps Rex from starting it through
// the user's login shell, and login false from starting it through
// /usr/bin/login, which gives it the account's home. On Windows, which has
// no sleep, standin sleeps: one process the server ends with the block,
// where cmd.exe's ping outlived it and kept its console host for minutes.
var sh = map[bool]string{
	false: `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","sleep 600"],"cwd":"/tmp"}}}`,
	true:  `{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON("sleep", "600") + `,"cwd":` + jsonString(testWork) + `}}}`,
}[runtime.GOOS == "windows"]

// outcome is what one step gave: its result or error code, and the
// observer's events, normalised.
type outcome struct {
	Result any   `json:"result,omitempty"`
	Error  any   `json:"error,omitempty"`
	Events []any `json:"events"`
	// pidWidths has bit n set when a pid of n digits was normalised in
	// this step or one before it.
	pidWidths uint
}

// The normalisation, each entry with why it is needed:
//   - IDs become placeholders by first appearance: each server makes its own;
//     so do IDs a message quotes.
//   - The 8 hex digits that end an ID, in a default label, become its
//     placeholder: a window's default label is made from its ID; then the
//     6 that end it, a short ID, become its placeholder and ~6. In a
//     step's arguments, a placeholder and ~n stands for the n hex digits
//     that end its ID.
//   - Timestamps become "<time>": each server reads its own clock.
//   - host_id becomes "<host>": each server keeps its own host ID.
//   - pid becomes "<pid>": each server starts its own processes.
//   - A named pipe's remote_addr, the server's own pipe, becomes "<pipe>":
//     each server listens on its own.
//   - A host list's hash becomes a placeholder, as an ID: it covers
//     updated_at, which each server sets from its own clock. So does a
//     keymap's hash in a step whose result names the server's directory:
//     it covers the load's diagnostics, which name files there.
//   - server_status, in session.bootstrap, is left out: it describes the
//     server process (its pid, socket and instance) and Rex's Tailscale
//     and pairing, which GoRex has not.
//   - The query a target.resolve result echoes is the step's, placeholders
//     and all: it holds the hex digits of IDs each server draws.
//   - A run of short ID completions, in target.complete, is sorted by
//     placeholder: Rex sorts them by their hex digits, which each server
//     draws at random.
//   - On Windows, a session.list_clients result's clients are sorted by
//     client: its clock gives attachments the same time under load, and
//     Rex lists clients that attached at the same time in no fixed order.
//   - A run of client_disconnected events is sorted by client, and of
//     block_closed events by block: Rex sends those of a destroyed session
//     in no fixed order. A client_left goes after the client_performed of
//     the request its client left unanswered, which Rex sends before or
//     after it.
//   - A block's api, in session.describe_block, is left out: the parity
//     tests check its schemas.
//   - block_event events are left out of a step's: they come as the
//     program runs, not as a step does. events.block compares them.
//   - A block's first process_changed has no foreground as the program
//     starts; a Rex under load names what held the terminal then: the
//     program, its later generations at times one earlier, or the process
//     before it exec'd the program, which the next names. Where one server's
//     first has no foreground and the other's has one, that first is left
//     out, and so is the other's when it names the process before the
//     program; the block's generations are then compared counting from
//     its first compared event.
//   - A program_resume_changed the same as the block's one before it is
//     left out: it carries the whole list, which a client replaces, and
//     a Rex under load has once sent one report's twice.
//   - An audio block's status_changed before its first with an owner
//     and a backend is left out: Rex sends one as it starts the block,
//     one as it has set up the device and one as the block gets its
//     owner, in an order that varies; GoRex the last alone, its device
//     set up as it starts.
var (
	idPattern   = regexp.MustCompile(`^([a-z_]+):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	timePattern = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$`)
)

// placeholders maps a server's IDs to placeholders and back.
type placeholders struct {
	toName, toID  map[string]string
	suffix, short map[string]string
	count         map[string]int
	pidWidths     uint // bit n set for each pid of n digits normalised
}

func newPlaceholders() *placeholders {
	return &placeholders{toName: map[string]string{}, toID: map[string]string{}, suffix: map[string]string{}, short: map[string]string{}, count: map[string]int{}}
}

func (m *placeholders) name(id, as string) {
	m.toName[id], m.toID[as] = as, id
	m.suffix[id[len(id)-8:]] = as
	m.short[id[len(id)-6:]] = as + "~6"
}

// keymapHashes gives each keymap hash in v, beside its generation, a
// placeholder, as an ID: the hash covers the load's diagnostics, which
// name files in each server's own directory.
func (m *placeholders) keymapHashes(v any) {
	switch v := v.(type) {
	case map[string]any:
		if h, ok := v["hash"].(string); ok && v["generation"] != nil && len(h) == 64 && m.toName[h] == "" {
			m.count["keymap"]++
			m.name(h, fmt.Sprintf("keymap#%d", m.count["keymap"]))
		}
		for _, k := range sortedKeys(v) {
			m.keymapHashes(v[k])
		}
	case []any:
		for _, e := range v {
			m.keymapHashes(e)
		}
	}
}

// collect gives each ID in v a placeholder, in the order a walk of v
// with sorted keys meets them.
func (m *placeholders) collect(v any) {
	switch v := v.(type) {
	case map[string]any:
		// A host list's hash covers updated_at, which each server sets
		// from its own clock: it becomes a placeholder as an ID does,
		// which a keymap's hash, beside its generation, does not.
		if h, ok := v["hash"].(string); ok && v["generation"] == nil && len(h) == 64 && m.toName[h] == "" {
			m.count["hash"]++
			m.name(h, fmt.Sprintf("hash#%d", m.count["hash"]))
		}
		for _, k := range sortedKeys(v) {
			m.collect(v[k])
		}
	case []any:
		for _, e := range v {
			m.collect(e)
		}
	case string:
		if sm := idPattern.FindStringSubmatch(v); sm != nil && m.toName[v] == "" {
			m.count[sm[1]]++
			m.name(v, fmt.Sprintf("%s#%d", sm[1], m.count[sm[1]]))
		}
	}
}

// normalise returns v with the normalisation above applied.
func (m *placeholders) normalise(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range v {
			out[k] = m.normalise(e)
			switch k {
			case "host_id":
				out[k] = "<host>"
			case "pid":
				out[k] = "<pid>"
				m.pidWidths |= 1 << len(fmt.Sprint(e))
			case "remote_addr":
				if s, _ := e.(string); strings.HasPrefix(s, `\\.\pipe\`) {
					out[k] = "<pipe>"
				}
			}
		}
		delete(out, "server_status")
		delete(out, "api")
		if cs, ok := out["completions"].([]any); ok {
			sortShortIDs(cs)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = m.normalise(e)
		}
		return out
	case string:
		if n := m.toName[v]; n != "" {
			return n
		}
		if timePattern.MatchString(v) {
			return "<time>"
		}
		for id, n := range m.toName {
			v = strings.ReplaceAll(v, id, n)
		}
		for suf, n := range m.suffix {
			v = strings.ReplaceAll(v, suf, n)
		}
		for suf, n := range m.short {
			v = strings.ReplaceAll(v, suf, n)
		}
		return v
	}
	return v
}

// resolve returns v with each placeholder replaced by its ID.
func (m *placeholders) resolve(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			v[k] = m.resolve(e)
		}
	case []any:
		for i, e := range v {
			v[i] = m.resolve(e)
		}
	case string:
		if id := m.toID[v]; id != "" {
			return id
		}
		// placeholder~n, anywhere in the string, is the last n hex
		// digits of the ID.
		return suffixRef.ReplaceAllStringFunc(v, func(ref string) string {
			base, tail, _ := strings.Cut(ref, "~")
			id := m.toID[base]
			if id == "" {
				return ref
			}
			kind, _, _ := strings.Cut(id, ":")
			hex := strings.ReplaceAll(id[len(kind)+1:], "-", "")
			n, _ := strconv.Atoi(tail)
			end := hex[len(hex)-n:]
			// Four digits or more match an ID by its end, or a short ID
			// whole: the step relies on no other ID of its kind ending so.
			for other, as := range m.toName {
				if n >= 4 && as != base && strings.HasPrefix(other, kind+":") && strings.HasSuffix(strings.ReplaceAll(other, "-", ""), end) {
					panic(fmt.Sprintf("%s and %s both end in %s", base, as, end))
				}
			}
			return end
		})
	}
	return v
}

var suffixRef = regexp.MustCompile(`[a-z_]+#\d+~\d+`)

// sortShortIDs sorts each run of short ID completions of one kind by
// value, a placeholder once normalised.
func sortShortIDs(cs []any) {
	key := func(c any) string {
		m := c.(map[string]any)
		if m["form"] != "id" {
			return ""
		}
		return m["target"].(map[string]any)["kind"].(string)
	}
	for i := 0; i < len(cs); {
		j := i + 1
		for j < len(cs) && key(cs[i]) != "" && key(cs[j]) == key(cs[i]) {
			j++
		}
		slices.SortStableFunc(cs[i:j], func(a, b any) int {
			return strings.Compare(a.(map[string]any)["value"].(string), b.(map[string]any)["value"].(string))
		})
		i = j
	}
}

func sortedKeys(v map[string]any) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// recorder keeps the events a connection hears.
type recorder struct {
	mu     sync.Mutex
	events []any
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func (r *recorder) take() []any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

// run runs a scenario's steps on three connections to one server,
// returning what each step gave. With want, it waits after each step
// until the observer has heard as many events as want gives for it. A
// step followed by an until step gives its events to that step: what it
// starts, as a program's exit after the line it reads, comes as it comes,
// and the until step waits for it.
func run(t *testing.T, three [3]*Client, dir string, steps []call, want []int) []outcome {
	t.Helper()
	conns := append(three[:], nil)
	m := newPlaceholders()
	m.name(conns[actor].ID, "client#actor")
	m.name(conns[observer].ID, "client#observer")
	m.name(conns[stranger].ID, "client#stranger")
	rec, blockRec := &recorder{}, &recorder{}
	apps := map[int]*recorder{}
	ss := streams{}
	defer ss.close()
	as := audioConns{}
	defer as.close()
	defer func() {
		if conns[extra] != nil {
			conns[extra].Close()
		}
	}()
	conns[observer].OnEvent(func(e Event) {
		var v map[string]any
		if json.Unmarshal(e.Payload, &v) != nil {
			return
		}
		if inner, _ := v["event"].(map[string]any); inner != nil && inner["type"] == "block_event" {
			blockRec.mu.Lock()
			blockRec.events = append(blockRec.events, inner["payload"])
			blockRec.mu.Unlock()
			return
		}
		rec.mu.Lock()
		rec.events = append(rec.events, map[string]any{"type": e.Type, "payload": v})
		rec.mu.Unlock()
	})
	var out []outcome
	var carried []any
	for i, s := range steps {
		var args any
		if err := json.Unmarshal([]byte(s.args), &args); err != nil {
			t.Fatalf("%s %s: %v", s.method, s.args, err)
		}
		var res any
		var o outcome
		method, until, _ := strings.Cut(s.method, " until ")
		method, words := strings.CutSuffix(method, " words")
		method, settled := strings.CutSuffix(method, " settled")
		method, message := strings.CutSuffix(method, " message")
		call := func() error { return conns[s.conn].Call(method, m.resolve(args), &res) }
		switch {
		case strings.HasPrefix(method, "stream."):
			call = func() (err error) {
				res, err = ss.call(conns[s.conn], method, m.resolve(args).(map[string]any))
				return err
			}
		case strings.HasPrefix(method, "audio."):
			call = func() (err error) {
				res, err = as.call(conns[s.conn], method, m.resolve(args).(map[string]any))
				return err
			}
		case method == "events.block":
			call = func() error {
				res = blockEvents(blockRec, args.(map[string]any))
				return nil
			}
		case method == "conn.open":
			call = func() error {
				c, err := dialApp(conns[actor].hc)
				if err == nil {
					conns[extra] = c
					m.name(c.ID, "client#extra")
				}
				return err
			}
		case method == "app.answer":
			call = func() error {
				answer(conns[s.conn], args.(map[string]any), apps, s.conn)
				return nil
			}
		case method == "app.heard":
			call = func() error {
				res = apps[s.conn].take()
				if res == nil {
					res = []any{}
				}
				return nil
			}
		case method == "config.use":
			// It writes the server's configuration file, and the modules
			// it requires, from testdata/config or as {"text": ...} gives
			// them, or removes those named null.
			call = func() error {
				for name, from := range args.(map[string]any) {
					text := gone
					switch from := from.(type) {
					case string:
						b, err := os.ReadFile(filepath.Join("testdata", "config", from))
						if err != nil {
							return err
						}
						text = string(b)
					case map[string]any:
						text = from["text"].(string)
					}
					writeFile(t, filepath.Join(dir, name), text)
				}
				return nil
			}
		case method == "server.status config":
			call = func() error {
				var st map[string]any
				err := conns[s.conn].Call("server.status", m.resolve(args), &st)
				res = st["config"]
				return err
			}
		case method == "conn.drop":
			// It drops the extra connection with no close, as a network
			// does, and waits until the server has noticed.
			call = func() error {
				id := conns[extra].ID
				conns[extra].ws.CloseNow()
				for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
					var list clientListOut
					if err := conns[actor].Call("client.list", map[string]any{}, &list); err != nil || slices.ContainsFunc(list.Clients, func(c listedClient) bool { return c.ClientID == id && c.ConnectionState == "lost" }) {
						return err
					}
				}
				return fmt.Errorf("the server did not notice %s dropped", id)
			}
		case method == "conn.resume":
			// It continues the extra connection's client on a new one.
			call = func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c, err := sayHello(ctx, conns[actor].hc, socketBase, clientInfo{Kind: "app", Platform: platform(), Name: "GoRex", Version: Version}, conns[extra].token)
				if err == nil {
					conns[extra] = c
				}
				return err
			}
		case method == "conn.close":
			// It waits until the server has let the client go.
			call = func() error {
				id := conns[extra].ID
				conns[extra].Close()
				for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
					var list clientListOut
					if err := conns[actor].Call("client.list", map[string]any{}, &list); err != nil || !slices.ContainsFunc(list.Clients, func(c listedClient) bool { return c.ClientID == id }) {
						return err
					}
				}
				return fmt.Errorf("the server kept %s", id)
			}
		}
		err := call()
		if method == "client.keymap" && err == nil {
			res = normaliseKeymap(res)
		}
		// Each server's directory is its own: a diagnostic names files in
		// it, as JSON writes it, backslashes escaped, which the keymap's
		// hash covers even where the message is left out.
		quoted, _ := json.Marshal(dir)
		b, _ := json.Marshal(res)
		namesDir := bytes.Contains(b, quoted[1:len(quoted)-1])
		if words && err == nil {
			res = diagnosticsInWords(res)
			b, _ = json.Marshal(res)
		}
		if bytes.Contains(b, quoted[1:len(quoted)-1]) {
			json.Unmarshal(bytes.ReplaceAll(b, quoted[1:len(quoted)-1], []byte("<dir>")), &res)
		}
		for deadline := time.Now().Add(10 * time.Second); err == nil && until != "" && !strings.Contains(fmt.Sprint(res), until) && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
			res = nil
			err = call()
		}
		for deadline, last := time.Now().Add(10*time.Second), ""; err == nil && settled && fmt.Sprint(res) != last && time.Now().Before(deadline); {
			last = fmt.Sprint(res)
			time.Sleep(500 * time.Millisecond)
			res = nil
			err = call()
		}
		var ae *APIError
		switch {
		case errors.As(err, &ae):
			o.Error = map[string]any{"code": ae.Code, "status": float64(ae.Status)}
			if message {
				o.Error.(map[string]any)["message"] = m.normalise(ae.Msg)
			}
		case err != nil:
			t.Fatalf("%s %s: %v", s.method, s.args, err)
		default:
			m.collect(res)
		}
		// GoRex queues a step's events before it answers, so the
		// observer's answer, read after the events queued before it,
		// comes once they are all recorded. Rex may queue them after it
		// answers, as its guide allows: it gets until it has sent as
		// many as GoRex did. A Rex that sends more fails this step or
		// the next.
		conns[observer].Call("session.list", map[string]any{}, nil)
		for deadline := time.Now().Add(5 * time.Second); want != nil && len(carried)+rec.count() < want[i] && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		heard := rec.take()
		if namesDir {
			m.keymapHashes(res)
			m.keymapHashes(heard)
		}
		for _, e := range heard {
			m.collect(e)
		}
		events := append(carried, heard...)
		carried = nil
		if i+1 < len(steps) && strings.Contains(steps[i+1].method, " until ") {
			carried, events = events, nil
		}
		o.Result, o.Events = m.normalise(res), m.normalise(events).([]any)
		o.pidWidths = m.pidWidths
		if r, _ := o.Result.(map[string]any); method == "session.list_clients" && runtime.GOOS == "windows" && r != nil {
			cs, _ := r["clients"].([]any)
			slices.SortFunc(cs, func(a, b any) int {
				return strings.Compare(a.(map[string]any)["client_id"].(string), b.(map[string]any)["client_id"].(string))
			})
		}
		if result, _ := o.Result.(map[string]any); method == "target.resolve" && result["results"] != nil {
			r := result["results"].([]any)
			queries := jsonValue([]byte(s.args)).(map[string]any)["queries"].([]any)
			for i := range r {
				r[i].(map[string]any)["query"] = queries[i]
			}
		}
		if o.Events == nil {
			o.Events = []any{}
		}
		sortUnordered(o.Events)
		out = append(out, o)
	}
	return out
}

// laterActions are the server actions of Rex's that GoRex's keymap
// lists only once later phases bring their creators and methods.
var laterActions = regexp.MustCompile(`^com\.superlogical\.(tunnel|fs)\.|^com\.superlogical\.terminal\.(list_dir|ports)$`)

// normaliseKeymap leaves out of a client.keymap result what differs by
// design: the configuration file's path and the server's instance, each
// server's own; the actions of later phases; and the descriptions of
// actions and their arguments, which GoRex writes in its own words.
func normaliseKeymap(res any) any {
	r := res.(map[string]any)
	cfg := r["config"].(map[string]any)
	cfg["path"], cfg["instance_id"] = "<path>", "<instance>"
	if actions, ok := r["actions"].([]any); ok {
		var kept []any
		for _, a := range actions {
			if !laterActions.MatchString(a.(map[string]any)["name"].(string)) {
				kept = append(kept, withoutDescriptions(a))
			}
		}
		r["actions"] = kept
	}
	return r
}

// diagnosticsInWords is a result whose diagnostics' messages are left
// out, where each server words them its own way: their severity, source,
// action, key and mode are still compared.
func diagnosticsInWords(res any) any {
	if ds, ok := res.(map[string]any)["diagnostics"].([]any); ok {
		for _, d := range ds {
			d.(map[string]any)["message"] = "<words>"
		}
	}
	return res
}

// withoutDescriptions returns v without its objects' description strings.
func withoutDescriptions(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range v {
			if _, isText := e.(string); k != "description" || !isText {
				out[k] = withoutDescriptions(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = withoutDescriptions(e)
		}
		return out
	}
	return v
}

// answer makes a connection answer the client_perform_requested events
// it hears with reply, recording them in apps[conn]: with no reply, it
// says nothing; with "leave", it closes its connection.
func answer(c *Client, reply map[string]any, apps map[int]*recorder, conn int) {
	if apps[conn] == nil {
		apps[conn] = &recorder{}
	}
	r := apps[conn]
	c.OnEvent(func(e Event) {
		if e.Type != "client_perform_requested" {
			return
		}
		var v map[string]any
		json.Unmarshal(e.Payload, &v)
		r.mu.Lock()
		r.events = append(r.events, v)
		r.mu.Unlock()
		switch {
		case reply["leave"] == true:
			go c.Close()
		case len(reply) > 0:
			out := map[string]any{"call_id": v["call_id"]}
			for k, x := range reply {
				out[k] = x
			}
			go c.Call("client.reply", out, nil)
		}
	})
}

// blockEvents returns the block events a recorder holds, those whose
// name args lists in names, or all but process_changed.
func blockEvents(r *recorder, args map[string]any) []any {
	names, _ := args["names"].([]any)
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []any{}
	for _, e := range r.events {
		name := e.(map[string]any)["name"]
		if names == nil && name != "process_changed" || slices.Contains(names, name) {
			out = append(out, e)
		}
	}
	return out
}

// alignStarts applies the normalisation of a block's first
// process_changed to each server's events.block result.
func alignStarts(rex, ours *outcome) {
	r, _ := rex.Result.([]any)
	o, _ := ours.Result.([]any)
	// starts gives the indexes of a block's first two process_changed.
	starts := func(events []any, block any) []int {
		var at []int
		for i, e := range events {
			if ev := e.(map[string]any); ev["name"] == "process_changed" && ev["block_id"] == block && len(at) < 2 {
				at = append(at, i)
			}
		}
		return at
	}
	fg := func(e any) any { return e.(map[string]any)["payload"].(map[string]any)["foreground"] }
	// same is whether two events name one process, generations aside.
	same := func(a, b any) bool {
		pa, pb := maps.Clone(a.(map[string]any)["payload"].(map[string]any)), maps.Clone(b.(map[string]any)["payload"].(map[string]any))
		delete(pa, "generation")
		delete(pb, "generation")
		return reflect.DeepEqual(pa, pb)
	}
	for _, e := range slices.Concat(r, o) {
		block := e.(map[string]any)["block_id"]
		rAt, oAt := starts(r, block), starts(o, block)
		if len(rAt) == 0 || len(oAt) == 0 || (fg(r[rAt[0]]) == nil) == (fg(o[oAt[0]]) == nil) {
			continue
		}
		null, named, at, other := &r, &o, rAt, oAt
		if fg(o[oAt[0]]) == nil {
			null, named, at, other = &o, &r, oAt, rAt
		}
		// The null side's next names the program; the other's first, a
		// process before it, when its own next names the program.
		before := len(at) == 2 && len(other) == 2 && !same((*named)[other[0]], (*null)[at[1]]) && same((*named)[other[1]], (*null)[at[1]])
		*null = slices.Delete(*null, at[0], at[0]+1)
		if before {
			*named = slices.Delete(*named, other[0], other[0]+1)
		}
		renumber(*null, block)
		renumber(*named, block)
	}
	if rex.Result != nil {
		rex.Result = r
	}
	if ours.Result != nil {
		ours.Result = o
	}
}

// dropRepeats leaves out of an events.block result each
// program_resume_changed the same as the one before it for its block,
// and an audio block's status_changed before its first with an owner and
// a backend.
func dropRepeats(o *outcome) {
	events, _ := o.Result.([]any)
	last := map[any]any{}
	started := map[any]bool{}
	o.Result = slices.DeleteFunc(slices.Clone(events), func(e any) bool {
		ev := e.(map[string]any)
		if ev["creator_name"] == AudioCreator && ev["name"] == "status_changed" {
			p := ev["payload"].(map[string]any)
			if !started[ev["block_id"]] && (p["source"] == nil || p["backend"] == "") {
				return true
			}
			started[ev["block_id"]] = true
			return false
		}
		if ev["name"] != "program_resume_changed" {
			return false
		}
		repeat := reflect.DeepEqual(last[ev["block_id"]], ev)
		last[ev["block_id"]] = ev
		return repeat
	})
	if events == nil {
		o.Result = nil
	}
}

// renumber numbers a block's process_changed generations from 1 at its
// first.
func renumber(events []any, block any) {
	base := -1.0
	for i, e := range events {
		ev := e.(map[string]any)
		if ev["name"] != "process_changed" || ev["block_id"] != block {
			continue
		}
		p := maps.Clone(ev["payload"].(map[string]any))
		if base < 0 {
			base = p["generation"].(float64) - 1
		}
		p["generation"] = p["generation"].(float64) - base
		ev = maps.Clone(ev)
		ev["payload"] = p
		events[i] = ev
	}
}

// dialThree connects three clients to the server listening on sock.
func dialThree(t *testing.T, sock string) [3]*Client {
	t.Helper()
	var conns [3]*Client
	for i := range conns {
		c, err := dialSocket(sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		conns[i] = c
	}
	return conns
}

// startRex runs a throwaway Rex server in a directory of the test's own,
// with init.lua there its configuration file, none until a test writes
// it, as a GoRex server a test serves has, no saved sessions, none of this
// terminal's Rex variables, the test's own home, which a GoRex server the
// test serves shares, and the flags given, and stops it as the test ends.
// It listens on socketIn(dir), a named pipe on Windows, where Rex cannot
// spell a Unix socket's path. The test is skipped when no rex is installed.
func startRex(t *testing.T, flags ...string) string {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	dir := testDir(t)
	runRex(t, bin, dir, flags...)
	return dir
}

// runRex runs the Rex bin in dir as startRex does, and returns what stops
// it, which also runs as the test ends.
func runRex(t *testing.T, bin, dir string, flags ...string) (stop func()) {
	t.Helper()
	cmd := rexServer(bin, dir, flags...)
	log, err := os.OpenFile(filepath.Join(dir, "rex.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		log.Close()
		close(done)
	}()
	stop = sync.OnceFunc(func() {
		// Windows has no SIGTERM to send: Rex is asked to stop as SIGTERM
		// asks it, saving its sessions.
		if cmd.Process.Signal(syscall.SIGTERM) != nil {
			if c, err := dialSocket(socketIn(dir)); err == nil {
				c.Shutdown()
			}
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
	t.Cleanup(stop)
	for i := 0; i < 250; i++ {
		// Listening, not only there: Rex makes its socket before it listens.
		if conn, err := dialPath(context.Background(), socketIn(dir)); err == nil {
			conn.Close()
			return stop
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "rex.log"))
	t.Fatalf("Rex did not start:\n%s", b)
	return stop
}

// rexServer is the command runRex runs.
func rexServer(bin, dir string, flags ...string) *exec.Cmd {
	cmd := exec.Command(bin, append([]string{"server", "run", "--listen", Endpoint(socketIn(dir)),
		"--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", filepath.Join(dir, "init.lua")}, flags...)...)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") && !strings.HasPrefix(kv, "OSC7577_TOKEN=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	return cmd
}

// differences lists the JSON paths where two values differ.
func differences(path string, rex, ours any) []string {
	switch r := rex.(type) {
	case map[string]any:
		o, ok := ours.(map[string]any)
		if !ok {
			break
		}
		var out []string
		keys := sortedKeys(r)
		for k := range o {
			if _, ok := r[k]; !ok {
				keys = append(keys, k)
			}
		}
		for _, k := range keys {
			out = append(out, differences(path+"."+k, r[k], o[k])...)
		}
		return out
	case []any:
		o, ok := ours.([]any)
		if !ok {
			break
		}
		var out []string
		for i := range max(len(r), len(o)) {
			var rv, ov any = "<none>", "<none>"
			if i < len(r) {
				rv = r[i]
			}
			if i < len(o) {
				ov = o[i]
			}
			out = append(out, differences(fmt.Sprintf("%s[%d]", path, i), rv, ov)...)
		}
		return out
	}
	rb, _ := json.Marshal(rex)
	ob, _ := json.Marshal(ours)
	if string(rb) != string(ob) {
		return []string{fmt.Sprintf("%s\n      Rex:   %s\n      GoRex: %s", path, rb, ob)}
	}
	return nil
}

// TestDifferential runs each scenario against a throwaway Rex and a GoRex
// server, and compares them step by step, stopping a scenario at the first
// step that differs.
func TestDifferential(t *testing.T) {
	testHome(t)
	for _, sc := range slices.Concat(scenarios, eventScenarios, statusScenarios, serverScenarios, clientScenarios, layerScenarios, queryScenarios) {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			differ(t, sc)
		})
	}
}

// TestDifferentialLimits runs the limits scenario against a throwaway Rex
// and a GoRex server whose limits are as low.
func TestDifferentialLimits(t *testing.T) {
	saved := defaultLimits
	defaultLimits = serverLimits{sessions: 2, blocks: 4, windows: 2, panes: 2}
	t.Cleanup(func() { defaultLimits = saved })
	differ(t, limitsScenario, "--max-sessions", "2", "--max-blocks", "4", "--max-windows", "2", "--max-panes", "2")
}

// differ runs a scenario against a throwaway Rex, started with flags, and
// a GoRex server, and compares them step by step, stopping at the first
// step that differs.
func differ(t *testing.T, sc scenario, flags ...string) {
	// given
	// ... the scenario's steps after the prologue
	steps := append(slices.Clone(prologue), sc.steps...)

	// when
	// ... it runs against GoRex, then against Rex, each new, and again
	// while Rex raced its own start or the pids' widths differ
	ours, theirs := runPair(t, steps, flags)
	for try := 1; try < 3 && (rexRaced(theirs) || pidsWidthsDiffer(ours, theirs)); try++ {
		t.Logf("Rex named its own process as a block's, or the servers' pids differ in width; running %s again", sc.name)
		ours, theirs = runPair(t, steps, flags)
	}

	// then
	// ... each step gives the same result, error and events
	for i := range steps {
		if strings.HasPrefix(steps[i].method, "events.block") {
			alignStarts(&theirs[i], &ours[i])
			dropRepeats(&theirs[i])
			dropRepeats(&ours[i])
		}
		rb, _ := json.Marshal(theirs[i])
		// A client that leaves as soon as it is asked to perform has,
		// as Rex tells it, lost its connection before it answered, or,
		// when Rex hears it leave before it marks the request asked,
		// disconnected while the request waited.
		rb = bytes.ReplaceAll(rb, []byte(`disconnected while the request waited`), []byte(`lost its connection before it answered`))
		t.Logf("step %d %s %s\n  Rex: %s", i, steps[i].method, steps[i].args, rb)
		ob, _ := json.Marshal(ours[i])
		diffs := differences("", jsonValue(rb), jsonValue(ob))
		if len(diffs) > 0 {
			t.Fatalf("scenario %s differs at step %d, %s %s:\n  %s\nRex's outcome:   %s\nGoRex's outcome: %s",
				sc.name, i, steps[i].method, steps[i].args, strings.Join(diffs, "\n  "), rb, ob)
		}
	}
}

// rexRaced reports whether Rex named its own server as a block's
// foreground: it looks at a new block's process as it starts, and when
// it looks twice before the program has replaced the copy of Rex it
// starts as, it keeps that description of the process, and the block's
// events are of its start, not of the scenario.
func rexRaced(theirs []outcome) bool {
	bin, _ := exec.LookPath("rex")
	bin, _ = filepath.EvalSymlinks(bin)
	b, _ := json.Marshal(theirs)
	path, _ := json.Marshal(bin)
	return bin != "" && bytes.Contains(b, []byte(`"path":`+string(path)))
}

// pidsWidthsDiffer reports whether the pids each server gave have
// different numbers of digits, as when the system's pids pass 1000 or
// 10000, or wrap, between the two runs: a pid is normalised away, but
// its digits still count towards a reply cut to a size, as ports'.
func pidsWidthsDiffer(ours, theirs []outcome) bool {
	return ours[len(ours)-1].pidWidths != theirs[len(theirs)-1].pidWidths
}

// runPair runs the steps against a GoRex server, then against a
// throwaway Rex started with flags, each new with three connections,
// and returns what each step gave on each.
func runPair(t *testing.T, steps []call, flags []string) (ours, theirs []outcome) {
	t.Helper()
	rexDir, ourDir := startRex(t, flags...), testDir(t)
	rexConns := dialThree(t, socketIn(rexDir))
	c, _ := serveAt(t, ourDir)
	ourConns := dialThree(t, socketIn(ourDir))
	defer ourConns[actor].Shutdown()
	// The client serve made leaves, so that each server has the three
	// alone, as target.resolve lists them. The observer asks, so that the
	// actor's request ids, which client.action's ordered_after gives, are
	// the same on each server.
	c.Close()
	for list, deadline := (clientListOut{}), time.Now().Add(5*time.Second); len(list.Clients) != 3; time.Sleep(5 * time.Millisecond) {
		if err := ourConns[observer].Call("client.list", map[string]any{}, &list); err != nil || time.Now().After(deadline) {
			t.Fatalf("the server kept the first client: %v %+v", err, list)
		}
	}
	ours = run(t, ourConns, ourDir, steps, nil)
	want := make([]int, len(ours))
	for i, o := range ours {
		want[i] = len(o.Events)
	}
	return ours, run(t, rexConns, rexDir, steps, want)
}

// sortUnordered sorts each run of client_disconnected events by client,
// and of block_closed events by block: Rex sends those of a destroyed
// session in no fixed order. A client's client_left goes after the
// client_performed of the request it left unanswered.
func sortUnordered(events []any) {
	key := func(e any) (kind, id string) {
		inner, _ := e.(map[string]any)["payload"].(map[string]any)["event"].(map[string]any)
		if inner == nil {
			return "", ""
		}
		payload, _ := inner["payload"].(map[string]any)
		switch inner["type"] {
		case "client_disconnected":
			return "client", payload["client_id"].(string)
		case "block_closed":
			return "block", payload["block_id"].(string)
		}
		return "", ""
	}
	for i := 0; i < len(events); {
		kind, _ := key(events[i])
		j := i
		for j < len(events) {
			if k, _ := key(events[j]); k == "" || k != kind {
				break
			}
			j++
		}
		slices.SortStableFunc(events[i:j], func(a, b any) int {
			_, x := key(a)
			_, y := key(b)
			return strings.Compare(x, y)
		})
		i = max(j, i+1)
	}
	// A client that leaves while asked to perform: Rex sends its
	// client_left before or after the failed request's client_performed.
	for i := 1; i < len(events); i++ {
		prev, _ := events[i-1].(map[string]any)
		cur, _ := events[i].(map[string]any)
		if prev["type"] == "client_left" && cur["type"] == "client_performed" &&
			prev["payload"].(map[string]any)["client_id"] == cur["payload"].(map[string]any)["client_id"] {
			events[i-1], events[i] = cur, prev
		}
	}
}

func jsonValue(b []byte) any {
	var v any
	json.Unmarshal(b, &v)
	return v
}

// TestDifferentialOptions checks the shell flavor's options_schema
// against a throwaway Rex's, descriptions aside.
func TestDifferentialOptions(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server
	t.Setenv("GOREX_DIR", startRex(t))
	theirs := flavorOptions(t)
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()

	// when
	// ... GoRex lists its creators
	ours := flavorOptions(t)

	// then
	// ... the shell and audio flavors take the options Rex's do
	if diffs := schemaDiff("options_schema", theirs, ours); len(diffs) > 0 {
		t.Errorf("the flavors' options differ from Rex's:\n%s", strings.Join(diffs, "\n"))
	}
}

// flavorOptions returns the shell and audio flavors' options_schema, by
// flavor, from the server Dial reaches.
func flavorOptions(t *testing.T) any {
	t.Helper()
	c, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var out struct {
		Creators []struct {
			Name    string `json:"name"`
			Flavors []struct {
				Flavor  string `json:"flavor"`
				Options any    `json:"options_schema"`
			} `json:"flavors"`
		} `json:"creators"`
	}
	if err := c.Call("block_creator.list", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
	options := map[string]any{}
	for _, cr := range out.Creators {
		for _, f := range cr.Flavors {
			if f.Flavor == ShellFlavor || f.Flavor == MicrophoneFlavor || f.Flavor == SpeakerFlavor {
				options[f.Flavor] = f.Options
			}
		}
	}
	if len(options) != 3 {
		t.Fatalf("not each of the shell and audio flavors in %+v", out)
	}
	return options
}
