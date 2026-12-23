//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// farPair is two servers, the first of which has the second, its host
// "other", in its host list, and a client of each.
type farPair struct {
	t          *testing.T
	bin        [2]string // Rex's program, or empty for GoRex
	rev        int       // the clients' API revision
	here       [2]string // each server's directory
	c          [2]*revConn
	stop       [2]func()
	session    string
	hostID     [2]string  // each server's host_id
	relay      *wireRelay // between the two
	back       string     // the first server's address for a host list
	other, bad string     // host list IDs: the second server, and one nothing answers at
}

// farServer starts Rex's program bin, or GoRex when it is empty, in dir.
func farServer(t *testing.T, bin, dir string) (stop func()) {
	if bin != "" {
		return runRex(t, bin, dir, "--restore=true")
	}
	c, done := serveAt(t, dir)
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			c.Shutdown()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

// newFarPair makes a pair in the test's home of testHome's.
func newFarPair(t *testing.T, here, there string, rev int) *farPair {
	p := &farPair{t: t, bin: [2]string{here, there}, rev: rev}
	for i, bin := range []string{here, there} {
		p.here[i] = testDir(t)
		p.stop[i] = farServer(t, bin, p.here[i])
		p.c[i], _ = dialRevision(t, socketIn(p.here[i]), fmt.Sprintf(`{"type":"hello","api_revision":%d}`, rev))
		var st struct {
			HostID string `json:"host_id"`
		}
		b, _ := p.c[i].call(t, "server.status", `{}`)
		json.Unmarshal(b, &st)
		p.hostID[i] = st.HostID
	}
	p.relay = newWireRelay(t, socketIn(p.here[1]))
	p.back = Endpoint(socketIn(p.here[0]))
	if runtime.GOOS == "windows" {
		p.back = newWireRelay(t, socketIn(p.here[0])).at
	}
	p.other = p.put("other", p.relay.at)
	p.bad = p.put("gone", Endpoint(socketIn(testDir(t))))
	b, e := p.c[0].call(t, "session.create", `{"label":"far"}`)
	if e != nil {
		t.Fatal(e.Message)
	}
	var made struct {
		SessionID string `json:"session_id"`
	}
	json.Unmarshal(b, &made)
	p.session = made.SessionID
	p.c[0].call(t, "session.attach", `{"session_id":"`+p.session+`"}`)
	return p
}

func (p *farPair) put(label string, endpoints ...string) string {
	eps, _ := json.Marshal(endpoints)
	b, e := p.c[0].call(p.t, "hosts.put", fmt.Sprintf(`{"host":{"label":%q,"endpoints":%s}}`, label, eps))
	if e != nil {
		p.t.Fatal(e.Message)
	}
	var out hostsPutOut
	json.Unmarshal(b, &out)
	return out.Host.ID
}

// tell gives an answer's or an event's text with what each run draws named.
func (p *farPair) tell(s string) string {
	for i, d := range p.here {
		s = strings.ReplaceAll(s, d, []string{"HERE", "THERE"}[i])
		if p.hostID[i] != "" {
			s = strings.ReplaceAll(s, p.hostID[i], []string{"HOST-HERE", "HOST-THERE"}[i])
		}
	}
	return s
}

var farSh = `"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":` + standinJSON("print", "READY\r\n", "cat") + `,"cwd":` + jsonString(testWork) + `}`

// farHosts is a file every machine has, for downloads.
var farHosts = map[bool]string{false: "/etc/hosts", true: `C:\Windows\System32\drivers\etc\hosts`}[runtime.GOOS == "windows"]

// farTyped is what "typing" gives input. Rex on Windows sends keys as
// win32-input-mode has them, which GoRex does not yet: #364.
var farTyped = map[bool]string{false: `{"paste":"xy"},{"key":"enter"}`, true: `{"paste":"xy"}`}[runtime.GOOS == "windows"]

func farLeaf(host string) string { return `{"block":{"host":"` + host + `",` + farSh + `}}` }

const noUUID = "0199abcd-1234-7abc-8def-0123456789ab"

// farCall is revConn.call, waiting up to two minutes. After a ^ the method may
// have a member of the request's frame. An answer's issued_tickets, a member
// of its frame, follow its payload.
func farCall(t *testing.T, c *revConn, method, payload string) (string, bool) {
	c.n++
	id := fmt.Sprint(c.n)
	method, more, _ := strings.Cut(method, "^")
	if more != "" {
		more = "," + more
	}
	send(t, c.ws, fmt.Sprintf(`{"type":"request","id":%q,"method":%q,"payload":%s%s}`, id, method, payload, more))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for {
		_, b, err := c.ws.Read(ctx)
		if err != nil {
			return "connection closed: " + closeReason(err), false
		}
		var res response
		json.Unmarshal(b, &res)
		switch {
		case res.Type != "response":
			c.events = append(c.events, res.Payload)
		case res.ID != id:
		case res.Error != nil:
			return fmt.Sprintf("error %d %s: %s", res.Error.Status, res.Error.Code, res.Error.Message), false
		case res.IssuedTickets != nil:
			return "ok " + string(res.Payload) + " issued " + string(res.IssuedTickets), true
		default:
			return "ok " + string(res.Payload), true
		}
	}
}

// play runs a script on the pair, returning what it saw. A line is a step:
//
//	N METHOD PAYLOAD   a call on client N, 0 of the first server's and 1 of
//	                   the second's; N? tries until it does well
//	save $NAME REGEXP  names what the last answer has of it
//	events N           the events client N had
//	sent               what the first server asked the second since
//	dial N SERVER REV  another client; hangup N closes it
//	drop, resume SERVER  cut that stream, and take it up again
//	data SERVER TICKET opens a ticket's stream; streamed says what it gave,
//	and ready waits until its program has started
//	host - LABEL URL   another host in the first server's list, named $LABEL
//	relay HOW          cuts, stalls, refuses the servers' connections; break
//	                   stalls them, and cuts and refuses them in a moment
//	conf N LUA         a server's configuration, from when it is next started
//	stop N, again N    a server; kill N ends its process with SIGKILL
//	sleep MS
func (p *farPair) play(script string) []string {
	t := p.t
	conns := map[string]*revConn{"0": p.c[0], "1": p.c[1]}
	var saved, seen []string
	last := ""
	streamed, ready := make(chan string, 1000), make(chan struct{}, 1)
	var drop func()            // cuts the last stream
	var dropped chan [2]string // its token and what it read, once cut
	named := func(what string) string {
		for i := len(saved) - 2; i >= 0; i -= 2 {
			what = strings.ReplaceAll(what, saved[i+1], saved[i])
		}
		return "    " + farText(p.tell(what))
	}
	see := func(what string) { seen = append(seen, named(what)) }
	p.relay.taken()
	if strings.Contains(script, "$WEB") {
		// The host's server behind an http:// address and an https:// one whose
		// certificate no one knows.
		to := &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.Scheme, r.Out.URL.Host = "http", "rex" },
			Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialPath(ctx, socketIn(p.here[1]))
			}},
		}
		web, tls := httptest.NewServer(to), httptest.NewTLSServer(to)
		t.Cleanup(func() { web.CloseClientConnections(); web.Close(); tls.CloseClientConnections(); tls.Close() })
		saved = append(saved, "$WEB", p.put("web", web.URL), "$TLS", p.put("tls", tls.URL))
	}
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		line = strings.TrimSpace(line)
		seen = append(seen, line)
		names := strings.NewReplacer(append([]string{"$HERE", p.back, "$THERE", Endpoint(socketIn(p.here[1])), "$SH", farSh, "$S", p.session,
			"$OTHER", p.other, "$GONE", p.bad, "$TERM", "com.superlogical.terminal", "$DATA", terminalProtocol, "$NOID", noUUID, "$HOSTS", jsonString(farHosts), "$WORK", jsonString(testWork), "$EXIT3", standinJSON("sleep", "0.2", "exit", "3"), "$TITLED", standinJSON("print", "\x1b]2;far\a", "cat")}, saved...)...)
		if !strings.HasPrefix(line, "save ") {
			line = names.Replace(line)
		}
		f := strings.SplitN(line, " ", 3)
		n := 0
		if len(f) > 1 {
			n, _ = strconv.Atoi(f[1])
		}
		switch f[0] {
		case "sleep":
			time.Sleep(time.Duration(n) * time.Millisecond)
		case "save":
			m := regexp.MustCompile(f[2]).FindString(last)
			if m == "" {
				t.Fatalf("no %s in %s", f[2], last)
			}
			saved = append([]string{f[1], m}, saved...)
		case "events":
			farCall(t, conns[f[1]], "server.version", "{}")
			// These come when they come among the others: Rex tells the
			// first in any order, and the program sets its title meanwhile.
			aside := func(s string) bool {
				return strings.Contains(s, "block_availability_changed") || strings.Contains(s, `"title_changed"`)
			}
			// The shell a host on Windows restores names its window as it
			// starts, which a server hears if it is back by then.
			restored := func(s string) bool {
				return strings.Contains(s, `"title_changed"`) && strings.Contains(s, "pwsh.exe")
			}
			var away []string
			for _, e := range conns[f[1]].events {
				if aside(string(e)) && !restored(string(e)) {
					away = append(away, named(string(e)))
				}
			}
			for _, e := range conns[f[1]].events {
				// How often a view changes, or a process is looked at, and
				// where among the rest it is told, is each server's own.
				if s := string(e); !strings.Contains(s, "session_view_changed") && !strings.Contains(s, `"process_changed"`) &&
					!strings.Contains(s, "hosts_changed") && !aside(s) && !restored(s) {
					see(s)
				}
			}
			slices.Sort(away)
			seen = append(seen, away...)
			conns[f[1]].events = nil
		case "sent":
			from := len(seen)
			var focus []string // which Rex tells aside from the rest
			for _, l := range p.relay.taken() {
				_, l, _ = strings.Cut(l, " ")
				var m struct {
					Type, Method string
					Payload      json.RawMessage
					For          json.RawMessage `json:"forwarded_for"`
				}
				l, ok := strings.CutPrefix(l, "-> ")
				if !ok || json.Unmarshal([]byte(l), &m) != nil || m.Type != "request" {
					continue
				}
				switch m.Method {
				case "session.attach", "session.attach_all", "block_creator.list", "session.list_blocks", "session.view", "server.status", "data.connect", "session.detach":
					continue // each server's own way to find what is there, and when to open a stream
				}
				what := fmt.Sprintf("%s for %s %s", m.Method, m.For, m.Payload)
				if strings.Contains(what, `"type":"focus"`) {
					if n != 2 { // a block that ends by itself hears of it or not
						focus = append(focus, what)
					}
					continue
				}
				see(what)
			}
			// Rex tells of the block left and the one entered in either order. By
			// block, whose IDs are in the order they were made in, each in its own.
			block := func(what string) string { _, id, _ := strings.Cut(what, `"block_id":`); return id[:min(len(id), 44)] }
			slices.SortStableFunc(focus, func(a, b string) int { return strings.Compare(block(a), block(b)) })
			for _, f := range focus {
				see(f)
			}
			if n == 1 {
				// Of different blocks, once the host is back: Rex tells it
				// these in any order.
				slices.Sort(seen[from:])
			}
		case "dial":
			g := strings.Fields(f[2])
			at, _ := strconv.Atoi(g[0])
			conns[f[1]], _ = dialRevision(t, socketIn(p.here[at]), `{"type":"hello","api_revision":`+g[1]+`}`)
		case "host":
			g := strings.Fields(f[2])
			saved = append([]string{"$" + strings.ToUpper(g[0]), p.put(g[0], g[1])}, saved...)
		case "hangup":
			conns[f[1]].ws.CloseNow()
		case "bye":
			conns[f[1]].ws.Close(websocket.StatusNormalClosure, "")
		case "stop":
			p.stop[n]()
		case "kill":
			var st struct{ PID int }
			b, _ := p.c[n].call(t, "server.status", `{}`)
			json.Unmarshal(b, &st)
			if st.PID == os.Getpid() || st.PID <= 0 {
				t.Fatalf("server %d is no process of its own: %d", n, st.PID)
			}
			proc, err := os.FindProcess(st.PID)
			if err != nil {
				t.Fatal(err)
			}
			proc.Kill()
			p.stop[n]()
		case "conf":
			writeFile(t, filepath.Join(p.here[n], "init.lua"), f[2])
		case "again":
			p.stop[n] = farServer(t, p.bin[n], p.here[n])
			conns[f[1]], _ = dialRevision(t, socketIn(p.here[n]), fmt.Sprintf(`{"type":"hello","api_revision":%d}`, p.rev))
		case "relay":
			if f[1] == "break" {
				p.relay.do("stall")
				time.AfterFunc(700*time.Millisecond, func() {
					for _, how := range []string{"refuse", "cut", "go"} {
						p.relay.do(how)
					}
				})
				continue
			}
			p.relay.do(f[1])
		case "data":
			c, err := dialSocket(socketIn(p.here[n]))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := base64.RawURLEncoding.DecodeString(f[2])
			ws, token, nonce, err := c.dialData(append([]byte{msgHello}, raw...))
			see(fmt.Sprintf("err=%v", err))
			if err != nil {
				continue
			}
			dropped = make(chan [2]string, 1)
			drop = func() { ws.CloseNow() }
			go func(dropped chan [2]string) {
				all := ""
				for {
					_, b, err := ws.Read(t.Context())
					if err != nil {
						streamed <- fmt.Sprintf("READY %v, its nonce %v, then %v", strings.Contains(all, "READY"), strings.Contains(all, fmt.Sprintf("rex1;%d;", nonce)), err)
						dropped <- [2]string{string(token), all}
						return
					}
					if all += string(b); strings.Contains(all, "READY") {
						select {
						case ready <- struct{}{}:
						default:
						}
					}
				}
			}(dropped)
			time.Sleep(300 * time.Millisecond)
		case "ready":
			select {
			case <-ready:
			case <-time.After(10 * time.Second):
				see("the program never started")
			}
		case "drop":
			drop()
			<-streamed
		case "resume":
			c, err := dialSocket(socketIn(p.here[n]))
			if err != nil {
				t.Fatal(err)
			}
			was := <-dropped
			// One byte again, as a client that lost it asks.
			ws, _, _, err := c.dialData(binary.LittleEndian.AppendUint64(append([]byte{msgResume}, was[0]...), uint64(len(was[1])-1)))
			dropped <- was
			if err != nil {
				see(fmt.Sprintf("err=%v", err))
				continue
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			all := ""
			for err == nil {
				var b []byte
				if _, b, err = ws.Read(ctx); err == nil {
					all += string(b)
				}
			}
			cancel()
			see(fmt.Sprintf("the byte again %v, and what came since %v", strings.HasPrefix(all, was[1][len(was[1])-1:]), strings.Contains(all[1:], "z")))
		case "streamed":
			select {
			case s := <-streamed:
				see(s)
			case <-time.After(10 * time.Second):
				see("the stream goes on")
			}
		default:
			who, until := strings.CutSuffix(f[0], "?")
			for try := 0; ; try++ {
				ok := false
				last, ok = farCall(t, conns[who], f[1], f[2])
				if ok || !until {
					break
				}
				if try == 60 {
					t.Logf("%s never did well: %s", line, last)
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			see(last)
		}
	}
	return seen
}

// farAttach is GoRex's own words for a session a client is not attached to, and
// farMadeUp a label the server chose, farPipe where a test's server
// is on Windows.
var (
	farPipe   = regexp.MustCompile(`\bgorex-[0-9a-f]{8}\b|http://127\.0\.0\.1:\d+`)
	farAttach = regexp.MustCompile(`attach to session (\S+) first, with session\.attach`)
	farMadeUp = regexp.MustCompile(`"label":"[a-z]+-[a-z]+(-\d+)?"`)
)

// farRandom is what a run draws for itself, and farText a text without it.
var farRandom = regexp.MustCompile(`\b(session|block|window|layer|split|client|host):[0-9a-f]{8}-[0-9a-f-]{27}\b|"(ticket|channel_nonce|version|modified_at|connected_at|updated_at|connection_lost_at|ordered_after)":"[^"]*"|"hash":"[0-9a-f]+"|"(revision|to_revision|pid|expires_in_ms)":\d+|Window [0-9a-f]{8}|(creating "[^"]*": )*(options: json|decoding flavor options): .*$|(the host has not been reached|creating "[^"]*": the host could not be reached: .*)$`)

func farText(s string) string {
	s = farAttach.ReplaceAllString(s, "stream is not attached to session $1")
	s = farMadeUp.ReplaceAllString(s, `"label":"?"`)
	s = farPipe.ReplaceAllString(s, "PIPE")
	s = farRandom.ReplaceAllStringFunc(s, func(m string) string {
		switch m[len(m)-1] {
		case '"':
			return m[:strings.Index(m, ":")] + `:"?"`
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if m[0] == '"' {
				return m[:strings.Index(m, ":")] + ":0"
			}
		}
		if strings.Contains(m, "options: ") {
			return "OPTIONS" // in each server's own words
		}
		if strings.HasPrefix(m, "the host has") || strings.HasPrefix(m, "creating") {
			// Rex, which connects to every host at once, tells one it never
			// reached from one it lost; GoRex says what went wrong of both.
			return "UNREACHED"
		}
		if strings.HasPrefix(m, "Window") {
			return "Window ?"
		}
		kind, _, _ := strings.Cut(m, ":")
		return kind + ":?"
	})
	var out strings.Builder // with the members of each object in order
	for {
		i := strings.IndexAny(s, "{[")
		if i < 0 {
			return out.String() + s
		}
		d := json.NewDecoder(strings.NewReader(s[i:]))
		var v any
		if d.Decode(&v) != nil {
			return out.String() + s
		}
		if m, ok := v.(map[string]any); ok && m["api"] != nil {
			m["api"] = "its creator's" // compared on their own
		}
		b, _ := json.Marshal(withoutDescriptions(v))
		out.WriteString(s[:i] + string(b))
		s = s[i+int(d.InputOffset()):]
	}
}

// farPairs are the servers a scenario runs on, the first using the second as a
// host; the first pair, Rex's own, is what the others are compared with.
var farPairs = []struct {
	name       string
	here, host bool // Rex's
}{{"Rex on Rex", true, true}, {"GoRex on GoRex", false, false}, {"GoRex on Rex", false, true}, {"Rex on GoRex", true, false}}

// farScenarios are what a client does with blocks on another host.
var farScenarios = []struct{ name, script string }{
	{"create", `
0? session.new_block {"session_id":"$S","host":"$OTHER",$SH}
save $A block:[0-9a-f-]{36}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
events 0
sent
0 session.list_blocks {"session_id":"$S"}
0 session.view {"session_id":"$S"}
0 session.describe_block {"session_id":"$S","block_id":"$B"}
1 session.list {}
0 session.new_block {"session_id":"$S","host":null,$SH}
0 session.new_block {"session_id":"$S","host":"$GONE",$SH}
0 session.new_block {"session_id":"$S","host":"host:$NOID",$SH}
0 session.new_block {"session_id":"$S","host":"bad",$SH}
0 session.new_block {"session_id":"$S","host":"",$SH}
0 session.new_block {"session_id":"$S","host":"host:",$SH}
0 session.new_block {"session_id":"$S","host":"$OTHER ",$SH}
0 session.new_block {"session_id":"$S","host":"block:$NOID",$SH}
0 session.new_block {"session_id":"$S","host":7,$SH}
0 session.new_block {"session_id":"$S","host":"$OTHER","flavor":"com.example.x.y"}
0 session.new_block {"session_id":"$S","host":"$OTHER","flavor":"bad"}
0 session.new_block {"session_id":"$S","host":"$OTHER","flavor":"com.superlogical.terminal.shell","options":{"login":false,"command":7}}
0 session.new_split {"session_id":"$S","block_id":"$B","side":"right","layout":{"block":{"host":"$OTHER",$SH}}}
0 session.new_split {"session_id":"$S","block_id":"$B","side":"right","layout":{"block":{"host":"bad",$SH}}}
0 session.new_layer {"session_id":"$S","bounds":[0.1,0.1,0.5,0.5],"layout":{"block":{"host":"$OTHER",$SH}}}
sleep 300
events 0
sent
0 session.new_window {"session_id":"$S","layout":{"split":{"direction":"horizontal","ratio":0.5,"before":{"block":{"host":"$OTHER",$SH}},"after":{"block":{"host":"$OTHER","flavor":"com.example.x.y"}}}}}
0 session.new_window {"session_id":"$S","layout":{"split":{"direction":"horizontal","ratio":0.5,"before":{"block":{$SH}},"after":{"block":{"host":"$GONE",$SH}}}}}
sleep 300
events 0
0 session.create {"label":"two","initial_windows":[{"layout":{"block":{"host":"$OTHER",$SH}}}]}
0 session.create {"label":"two","initial_windows":[{"layout":{"block":{"host":"bad",$SH}}}]}
1 session.list {}
`},
	{"use", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
events 0
sent
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":70,"rows":5}}
0 block.method {"session_id":"$S","block_id":"$B","method":"size"}
0 block.method {"session_id":"$S","block_id":"$B","method":"nope","args":{}}
0 block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":0,"rows":5}}
0 $TERM.size {"session_id":"$S","block_id":"$B","args":{}}
0 $TERM.nope {"session_id":"$S","block_id":"$B","args":{}}
0 client.action {"session_id":"$S","block_id":"$B","action":"$TERM.reset"}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"key","payload":{"key":"key_a","text":"a","action":"press"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"nope"}}
0 client.key {"session_id":"$S","block_id":"$B","key":{"key":"key_b","text":"b","action":"press"}}
sleep 200
events 0
sent
0 session.disown_block {"session_id":"$S","block_ids":["$B"]}
0 session.own_block {"session_id":"$S","block_ids":["$B"],"mode":"request"}
0 session.set_block_label {"session_id":"$S","block_id":"$B","label":"mine"}
dial b 0 48
b session.attach {"session_id":"$S"}
b block.method {"session_id":"$S","block_id":"$B","method":"resize","args":{"columns":80,"rows":10}}
b session.own_block {"session_id":"$S","block_ids":["$B"],"mode":"take"}
sleep 200
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
hangup b
sleep 500
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
events 0
sent
0 session.detach {"session_id":"$S"}
0 session.attach {"session_id":"$S"}
sleep 200
sent
`},
	{"stream", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"nope"}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"","subprotocol":"$DATA"}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA","channel_nonce":"0"}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"nope","subprotocol":"$DATA"}
save $N "ticket":"[^"]*
0 $TERM.upload_begin {"session_id":"$S","block_id":"$B","args":{"ref":"upload:$NOID","name":"a.txt","size":3}}
0 $TERM.download_begin {"session_id":"$S","block_id":"$B","args":{"ref":"download:$NOID","path":$HOSTS}}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T [A-Za-z0-9_-]{22}
data 0 $T
ready
data 0 $T
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T2 [A-Za-z0-9_-]{22}
data 0 $T2
0 block.close {"session_id":"$S","block_id":"$B"}
streamed
`},
	{"close", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
events 0
sent
0 block.close {"session_id":"$S","block_id":"$B","undoable_for_secs":60}
sleep 200
events 0
sent
1 session.list {}
0 client.undo_close {}
sleep 200
events 0
sent
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":$EXIT3}}}}
sleep 500
events 0
sent 2
0 block.close {"session_id":"$S","block_id":"$B"}
sleep 300
events 0
sent
1 session.list {}
0 session.create {"label":"two","initial_windows":[{"layout":{"block":{"host":"$OTHER",$SH}}}]}
save $TWO session:[0-9a-f-]{36}
0 session.attach {"session_id":"$TWO"}
0 session.destroy {"session_id":"$TWO","undoable_for_secs":60}
0 client.undo_close {}
0 session.attach {"session_id":"$TWO"}
0 session.destroy {"session_id":"$TWO"}
sleep 300
1 session.list {}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $C block:[0-9a-f-]{36}
0 session.new_block {"session_id":"$S",$SH}
1 session.list {}
save $FAR session:[0-9a-f-]{36}
1 session.attach {"session_id":"$FAR"}
1 session.list_blocks {"session_id":"$FAR"}
save $HB block:[0-9a-f-]{36}
sleep 200
events 0
1 session.set_block_label {"session_id":"$FAR","block_id":"$HB","label":"theirs"}
0 session.list_blocks {"session_id":"$S"}
1 block.close {"session_id":"$FAR","block_id":"$HB"}
sleep 500
events 0
0 session.list_blocks {"session_id":"$S"}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $D block:[0-9a-f-]{36}
0 hosts.remove {"id":"$OTHER"}
0 block.method {"session_id":"$S","block_id":"$D","method":"size","args":{}}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
`},
	{"lost link", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T [A-Za-z0-9_-]{22}
data 0 $T
sleep 300
events 0
relay refuse
relay cut
streamed
sleep 300
events 0
0 session.list_blocks {"session_id":"$S"}
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"focus","payload":{"action":"in"}}}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
0 client.action {"session_id":"$S","block_id":"$B","action":"$TERM.reset"}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
0 session.disown_block {"session_id":"$S","block_ids":["$B"]}
0 session.own_block {"session_id":"$S","block_ids":["$B"],"mode":"take"}
0 session.set_block_label {"session_id":"$S","block_id":"$B","label":"mine"}
events 0
sent
relay accept
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $C block:[0-9a-f-]{36}
sleep 500
events 0
sent
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 session.list_blocks {"session_id":"$S"}
relay refuse
relay cut
sleep 300
0 block.close {"session_id":"$S","block_id":"$B"}
events 0
relay accept
0? block.method {"session_id":"$S","block_id":"$C","method":"size","args":{}}
sleep 500
events 0
sent 1
`},
	{"host restarts", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
stop 1
sleep 300
events 0
again 1
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 300
events 0
0 session.list_blocks {"session_id":"$S"}
1 session.list {}
`},
	{"titles", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER","flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":$TITLED}}}}
save $B block:[0-9a-f-]{36}
sleep 1000
events 0
relay refuse
relay cut
sleep 300
events 0
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 1000
events 0
stop 1
sleep 500
events 0
again 1
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 1500
events 0
0 session.list_blocks {"session_id":"$S"}
`},
	{"server restarts", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
0 session.disown_block {"session_id":"$S","block_ids":["$B"]}
sleep 100
sent
stop 0
sent
1 session.list {}
relay refuse
again 0
0 session.attach {"session_id":"$S"}
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 300
sent
0 session.list_blocks {"session_id":"$S"}
0 block.close {"session_id":"$S","block_id":"$B"}
sleep 300
sent
1 session.list {}
`},
	{"forwarded for", `
dial a 1 48
1 session.create {"label":"own"}
save $OWN session:[0-9a-f-]{36}
1 session.attach {"session_id":"$OWN"}
save $C1 client:[0-9a-f-]{36}
1 session.new_block {"session_id":"$OWN",$SH}
save $B block:[0-9a-f-]{36}
a session.attach {"session_id":"$OWN"}
save $CA client:[0-9a-f-]{36}
dial n 1 48
1 block.method^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","method":"resize","args":{"columns":70,"rows":5}}
sleep 150
1 block.method^"forwarded_for":"$C1" {"session_id":"$OWN","block_id":"$B","method":"resize","args":{"columns":71,"rows":6}}
sleep 150
1 block.method^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","method":"resize","args":{"columns":72,"rows":7}}
sleep 150
1 block.method {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
1 block.method^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
1 block.method^"forwarded_for":"" {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
1 block.method^"forwarded_for":null {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
1 session.list^"forwarded_for":"bad" {}
1 session.view^"forwarded_for":"bad" {"session_id":"$OWN"}
1 session.view^"forwarded_for":"client:$NOID" {"session_id":"$OWN"}
1 client.action^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","action":"$TERM.reset"}
1 block.event^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","event":{"type":"focus","payload":{"action":"in"}}}
1 block.close^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"block:$NOID"}
1 $TERM.size^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","args":{}}
1 $TERM.size^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","args":{}}
1 data.connect^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
1 session.create^"forwarded_for":"bad" {"label":"q"}
1 session.new_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN",$SH}
events 1
1 session.own_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"],"mode":"request"}
sleep 150
1 session.own_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
1 session.own_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
1 session.view {"session_id":"$OWN"}
1 block.method {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
1 session.own_block {"session_id":"$OWN","block_ids":["$B"],"mode":"request"}
sleep 150
a session.own_block {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
a session.disown_block {"session_id":"$OWN","block_ids":["$B"]}
sleep 150
1 session.own_block^"forwarded_for":"$CA" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
1 session.disown_block^"forwarded_for":"$CA" {"session_id":"$OWN","block_ids":["$B"]}
sleep 150
1 session.own_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
1 session.disown_block {"session_id":"$OWN","block_ids":["$B"]}
sleep 150
1 session.disown_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"]}
sleep 150
events 1
n session.own_block^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
sleep 150
n block.method^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
n data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
1 data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
1 data.connect^"forwarded_for":"$C1" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
1 data.connect^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"0"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"-1"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"01"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"+1"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":""}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"x"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":7}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":null}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"18446744073709551616"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"18446744073709551615"}
save $T [A-Za-z0-9_-]{22}
data 1 $T
1 data.connect {"session_id":"$OWN","block_id":"block:$NOID","data_ref_id":"terminal","channel_nonce":"0"}
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"","channel_nonce":"0"}
1 $TERM.download_begin {"session_id":"$OWN","block_id":"$B","args":{"ref":"download:0199abcd-1234-7abc-8def-012345678901","path":$HOSTS}}
1 $TERM.download_begin^"forwarded_for":"$C1" {"session_id":"$OWN","block_id":"$B","args":{"ref":"download:0199abcd-1234-7abc-8def-012345678902","path":$HOSTS}}
1 $TERM.download_begin^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","args":{"ref":"download:0199abcd-1234-7abc-8def-012345678903","path":$HOSTS}}
dial o 1 47
o session.attach {"session_id":"$OWN"}
o data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"9"}
o $TERM.download_begin^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","args":{"ref":"download:0199abcd-1234-7abc-8def-012345678904","path":$HOSTS}}
dial q 1 46
q session.attach {"session_id":"$OWN"}
q data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"9"}
q $TERM.download_begin^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","args":{"ref":"download:0199abcd-1234-7abc-8def-012345678905","path":$HOSTS}}
dial r 1 45
r session.attach {"session_id":"$OWN"}
r block.method^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
r block.method^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","method":"resize","args":{"columns":33,"rows":5}}
sleep 150
r data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"0"}
r data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","channel_nonce":"9"}
r block.method {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
dial x 1 44
x session.attach {"session_id":"$OWN"}
x session.new_block {"session_id":"$OWN","host":"host:$NOID",$SH}
x session.new_block {"session_id":"$OWN","host":"bad",$SH}
x session.new_window {"session_id":"$OWN","layout":{"block":{"host":"host:$NOID",$SH}}}
x session.new_window {"session_id":"$OWN","layout":{"block":{"host":7,$SH}}}
hangup 1
sleep 500
a block.method {"session_id":"$OWN","block_id":"$B","method":"size","args":{}}
dial y 0 48
y server.version^"forwarded_for":7 {}
dial z 0 45
z server.version^"forwarded_for":7 {}
`},
	{"forwarded for no client", `
1 session.create {"label":"own"}
save $OWN session:[0-9a-f-]{36}
1 session.attach {"session_id":"$OWN"}
1 session.new_block {"session_id":"$OWN",$SH}
save $B block:[0-9a-f-]{36}
1 block.event^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 block.method^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.action^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.key^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.perform^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.reply^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.set_label^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 client.undo_close^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 data.connect^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 focus_history.reverse^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 hosts.put^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 hosts.remove^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 server.plugin_restart^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.attach^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.attach_all^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.create^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.describe_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.detach_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.disown_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.float_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_direction^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_next_pane^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_next_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_previous_pane^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_previous_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.focus_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.list^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.list_blocks^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.list_clients^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.lower_layer^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.move^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.move_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.move_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.new_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.new_layer^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.new_split^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.new_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.own_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.raise_layer^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.resize_layer^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.resize_pane^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.set_block_label^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.set_label^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.set_layer_state^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.set_window_label^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.swap_blocks^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.transfer_window^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.view^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 session.zoom_block^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 target.complete^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
1 target.resolve^"forwarded_for":"bad" {"session_id":"$OWN","block_id":"$B","zz":1}
`},
	{"loops", `
host - me $HERE
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$ME",$SH}}}
save $M block:[0-9a-f-]{36}
sleep 200
0 block.method {"session_id":"$S","block_id":"$M","method":"size","args":{}}
0 session.list {}
1 hosts.put {"host":{"label":"back","endpoints":["$HERE"]}}
save $BACK host:[0-9a-f-]{36}
1 session.create {"label":"two"}
save $TWO session:[0-9a-f-]{36}
1 session.attach {"session_id":"$TWO"}
1? session.new_window {"session_id":"$TWO","layout":{"block":{"host":"$BACK",$SH}}}
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
0 session.list {}
1 session.list {}
`},
	{"link breaks", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 300
relay break
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
relay break
0 client.action {"session_id":"$S","block_id":"$B","action":"$TERM.reset"}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
relay break
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 session.list_blocks {"session_id":"$S"}
relay break
0 block.close {"session_id":"$S","block_id":"$B"}
relay accept
sleep 4000
1 session.list {}
`},
	{"older clients", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
dial a 0 44
dial b 0 45
dial c 0 46
dial d 0 47
a session.attach {"session_id":"$S"}
b session.attach {"session_id":"$S"}
c session.attach {"session_id":"$S"}
d session.attach {"session_id":"$S"}
a session.list_blocks {"session_id":"$S"}
b session.list_blocks {"session_id":"$S"}
c session.list_blocks {"session_id":"$S"}
d session.list_blocks {"session_id":"$S"}
a block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
a data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA","channel_nonce":"x"}
b data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA","channel_nonce":"x"}
c data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA","channel_nonce":"x"}
a session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $C block:[0-9a-f-]{36}
0 session.view {"session_id":"$S"}
a session.new_block {"session_id":"$S","host":"$OTHER",$SH}
save $D block:[0-9a-f-]{36}
0 session.list_blocks {"session_id":"$S"}
b session.new_block {"session_id":"$S","host":"$OTHER",$SH}
sleep 300
a block.close {"session_id":"$S","block_id":"$C"}
sleep 300
events a
events b
events d
`},
	{"web", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$WEB",$SH}}}
save $B block:[0-9a-f-]{36}
sleep 200
0 block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
0 data.connect {"session_id":"$S","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T [A-Za-z0-9_-]{22}
data 0 $T
0 block.close {"session_id":"$S","block_id":"$B"}
streamed
sleep 300
1 session.list {}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$TLS",$SH}}}
`},
	{"typing", farThere + `
0 block.method {"session_id":"$S","block_id":"$B","method":"input","args":{"parts":[` + farTyped + `]}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"paste","payload":{"text":"hi\nyou"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"paste"}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"mouse","payload":{"action":"press","button":"left"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"mouse","payload":{"action":"nope"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"mouse","payload":{"button":"nope","mods":"ctrl+nope"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"wheel","payload":{"delta_y":1}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"wheel","payload":{"delta_mode":"nope"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"key","payload":{"key":"nope","action":"press"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"key","payload":{"key":"key_a","mods":"shift"}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"focus","payload":{}}}
0 block.event {"session_id":"$S","block_id":"$B","event":{"type":"focus","payload":{"action":"nope"}}}
sleep 300
events 0
sent
`},
	{"arrange", `
0 session.new_window {"session_id":"$S","label":"w","layout":{"block":{$SH,"label":"near"}}}
save $N1 block:[0-9a-f-]{36}
0? session.new_split {"session_id":"$S","block_id":"$N1","direction":"horizontal","side":"after","layout":{"block":{"host":"$OTHER",$SH,"label":"far"}}}
save $G block:[0-9a-f-]{36}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $F block:[0-9a-f-]{36}
sleep 300
0 session.zoom_block {"session_id":"$S","block_id":"$G"}
0 session.focus_block {"session_id":"$S","block_id":"$F"}
0 session.focus_block {"session_id":"$S","block_id":"$G"}
sleep 200
0 session.float_block {"session_id":"$S","block_id":"$G","bounds":[0.1,0.1,0.5,0.5]}
0 session.detach_block {"session_id":"$S","block_id":"$G"}
sleep 200
0 block.method {"session_id":"$S","block_id":"$G","method":"size","args":{}}
0 session.set_block_label {"session_id":"$S","block_id":"$G","label":"off"}
0 session.move_block {"session_id":"$S","block_id":"$G","anchor_block_id":"$F","direction":"vertical","side":"before"}
sleep 300
0 session.close_window {"session_id":"$S"}
sleep 400
events 0
0 session.list_blocks {"session_id":"$S"}
1 session.list {}
0 session.destroy {"session_id":"$S"}
sleep 400
1 session.list {}
`},
	{"made anew", farThere + `
relay refuse
relay cut
1 block.close {"session_id":"$FAR","block_id":"$HB"}
sleep 300
1 session.list {}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 500
events 0
0 session.list_blocks {"session_id":"$S"}
0 session.describe_block {"session_id":"$S","block_id":"$B"}
1 session.list {}
`},
	{"taken and ended there", farThere + `
1 session.own_block {"session_id":"$FAR","block_ids":["$HB"],"mode":"take"}
sleep 200
events 0
0 session.list_blocks {"session_id":"$S"}
1 session.destroy {"session_id":"$FAR"}
sleep 500
events 0
0 session.list_blocks {"session_id":"$S"}
0? session.new_block {"session_id":"$S","host":"$OTHER",$SH}
1 session.list {}
`},
	{"failed split", farThere + `
0 session.new_window {"session_id":"$S","layout":{"split":{"direction":"horizontal","ratio":0.5,"before":{"block":{"host":"$OTHER",$SH}},"after":{"block":{"host":"$OTHER","flavor":"com.example.x.y"}}}}}
sleep 400
1 session.list_blocks {"session_id":"$FAR"}
0 session.list_blocks {"session_id":"$S"}
`},
	{"given up while away", farThere + `
relay refuse
relay cut
sleep 300
0 session.disown_block {"session_id":"$S","block_ids":["$B"]}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 500
1 session.list_blocks {"session_id":"$FAR"}
sent
`},
	{"files", `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER","flavor":"com.superlogical.fs.fs","options":{"working_dir":$WORK}}}}
save $B block:[0-9a-f-]{36}
sleep 300
0 session.list_blocks {"session_id":"$S"}
stop 0
relay refuse
again 0
0 session.attach {"session_id":"$S"}
relay accept
sleep 2500
0 session.list_blocks {"session_id":"$S"}
1 session.list {}
`},
	{"detached label", `
0 session.new_block {"session_id":"$S",$SH}
save $L block:[0-9a-f-]{36}
0 session.set_block_label {"session_id":"$S","block_id":"$L","label":"mine"}
sleep 300
events 0
stop 0
again 0
0 session.attach {"session_id":"$S"}
0 session.list_blocks {"session_id":"$S"}
`},
	{"forwarded without attaching", `
dial a 1 48
dial n 1 48
1 session.create {"label":"own"}
save $OWN session:[0-9a-f-]{36}
1 session.attach {"session_id":"$OWN"}
1 session.new_block {"session_id":"$OWN",$SH}
save $B block:[0-9a-f-]{36}
a session.attach {"session_id":"$OWN"}
save $CA client:[0-9a-f-]{36}
n session.own_block^"forwarded_for":"$CA" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
n session.disown_block^"forwarded_for":"$CA" {"session_id":"$OWN","block_ids":["$B"]}
n block.method^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","method":"resize","args":{"columns":10,"rows":3}}
n data.connect^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal"}
n block.event^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","event":{"type":"paste","payload":{"text":"x"}}}
n client.action^"forwarded_for":"$CA" {"session_id":"$OWN","block_id":"$B","action":"$TERM.reset"}
1 session.own_block^"forwarded_for":"$CA" {"session_id":"$OWN","block_ids":["$B"],"mode":"take"}
1 session.view {"session_id":"$OWN"}
`},
	{"stream by way of another server", `
dial a 1 48
dial b 1 48
1 session.create {"label":"own"}
save $OWN session:[0-9a-f-]{36}
1 session.attach {"session_id":"$OWN"}
save $REAL client:[0-9a-f-]{36}
1 session.new_block {"session_id":"$OWN",$SH}
save $B block:[0-9a-f-]{36}
a session.attach {"session_id":"$OWN"}
b session.attach {"session_id":"$OWN"}
a data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $T [A-Za-z0-9_-]{22}
data 1 $T
b data.connect^"forwarded_for":"client:$NOID" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $U [A-Za-z0-9_-]{22}
data 1 $U
a data.connect^"forwarded_for":"$REAL" {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $V [A-Za-z0-9_-]{22}
data 1 $V
1 data.connect {"session_id":"$OWN","block_id":"$B","data_ref_id":"terminal","subprotocol":"$DATA"}
save $W [A-Za-z0-9_-]{22}
data 1 $W
`},
}

// farThere begins a scenario with a block $B on the host, whose session there
// is $FAR and which is $HB there.
const farThere = `
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
1 session.list {}
save $FAR session:[0-9a-f-]{36}
1 session.attach {"session_id":"$FAR"}
sleep 400
1 session.list_blocks {"session_id":"$FAR"}
save $HB block:[0-9a-f-]{36}
events 0
sent`

// TestFarBlocksMatchRex plays each scenario with Rex and GoRex as the server
// and as its host, and compares what the client sees, and what the server asks
// of the host, with Rex as both.
func TestFarBlocksMatchRex(t *testing.T) {
	rex, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("needs the rex CLI")
	}
	program := func(is bool) string {
		if is {
			return rex
		}
		return ""
	}
	for _, sc := range farScenarios {
		t.Run(sc.name, func(t *testing.T) {
			var want []string
			for _, pair := range farPairs {
				t.Run(pair.name, func(t *testing.T) {
					testHome(t)
					got := newFarPair(t, program(pair.here), program(pair.host), 48).play(sc.script)
					if want == nil {
						want = got
						return
					}
					sameLines(t, want, got)
				})
			}
		})
	}
}

// TestFarKilledMatchesRex kills the server with SIGKILL while it has a block on
// a host and holds another for an undo, and starts it again.
func TestFarKilledMatchesRex(t *testing.T) {
	rex, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("needs the rex CLI")
	}
	var want []string
	for _, bin := range []string{rex, gorexCLIBin(t)} {
		testHome(t)
		got := newFarPair(t, bin, bin, 48).play(`
0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $B block:[0-9a-f-]{36}
0 session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}
save $C block:[0-9a-f-]{36}
0 block.close {"session_id":"$S","block_id":"$C","undoable_for_secs":600}
sleep 1500
kill 0
1 session.list {}
relay refuse
again 0
0 session.attach {"session_id":"$S"}
relay accept
0? block.method {"session_id":"$S","block_id":"$B","method":"size","args":{}}
sleep 1500
1 session.list {}
0 session.list_blocks {"session_id":"$S"}
0 block.close {"session_id":"$S","block_id":"$B"}
sleep 500
1 session.list {}
`)
		if want == nil {
			want = got
		}
		sameLines(t, want, got)
	}
}

// sameLines fails with the lines two runs of a script do not share.
func sameLines(t *testing.T, want, got []string) {
	step := ""
	for i := 0; i < max(len(want), len(got)); i++ {
		a, b := "nothing", "nothing"
		if i < len(want) {
			a = want[i]
		}
		if i < len(got) {
			b = got[i]
		}
		if a != b {
			t.Errorf("after %s\nRex:  %s\nhere: %s", step, strings.TrimSpace(a), strings.TrimSpace(b))
			// On from the next step both have.
			next := func(l []string) int {
				for j := i; j < len(l); j++ {
					if !strings.HasPrefix(l[j], "    ") {
						return j
					}
				}
				return len(l)
			}
			want, got = want[next(want):], got[next(got):]
			i = -1
			continue
		}
		if !strings.HasPrefix(a, "    ") {
			step = a
		}
	}
}

// farCLICases are the command line's flags and columns for blocks on hosts.
func farCLICases() []cliCase {
	split := func(args ...string) cliCase {
		return cliCase{args: append(append(append([]string{"split", "-s", "far", "--shell", "none"}, args...), "--"), catCmd...)}
	}
	return []cliCase{
		{args: []string{"block", "ls", "-s", "far"}, setup: func(t *testing.T, c *Client) {
			var out struct {
				Sessions []struct {
					SessionID string `json:"session_id"`
				} `json:"sessions"`
			}
			if err := c.Call("session.list", nil, &out); err != nil {
				t.Fatal(err)
			}
			id := out.Sessions[0].SessionID
			for _, m := range [][2]string{{"session.attach", `{}`}, {"session.new_window", `{"layout":{"block":{` + farSh + `}}}`}} {
				in := map[string]any{}
				json.Unmarshal([]byte(m[1]), &in)
				in["session_id"] = id
				if err := c.Call(m[0], in, nil); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{args: []string{"block", "inspect", "-s", "far"}, exitOnly: true},
		split("--host", "other"),
		split("-H", "OTHER", "--cwd", movedDirs[0]),
		split("--host", "oth"),
		split("--host", "nope"),
		split("--host", "host:"+noUUID),
		split("--host", "gone"),
		split("--host", "GONE"),
		split("--host="),
		// --keep-open: without it, a program that failed within 250 ms of its start alone keeps its block.
		{args: append([]string{"run", "-s", "far", "--host", "other", "--shell", "none", "--wait", "--keep-open", "--"}, standin("exit", "3")...)},
		{args: append([]string{"run", "-s", "far", "--host", "other", "--shell", "none", "--"}, catCmd...)},
		{args: append([]string{"new", "one", "--host", "other", "--shell", "none", "--"}, catCmd...)},
		{args: append([]string{"session", "new", "two", "-H", "other", "--shell", "none", "--"}, catCmd...)},
		{args: append([]string{"new", "no", "-H", "nope", "--shell", "none", "--"}, catCmd...)},
		{args: append([]string{"window", "new", "-s", "far", "three", "--host", "other", "--shell", "none", "--"}, catCmd...)},
		{args: append([]string{"window", "new", "-s", "far", "--host", "nope", "--shell", "none", "--"}, catCmd...)},
		{args: []string{"block", "new", "-s", "far", "--host", "other", ShellFlavor, `{"shell":"none","login":false,"command":` + standinJSON("cat") + `}`}},
		{args: []string{"block", "new", "-s", "far", "--host", "nope", ShellFlavor, `{"shell":"none","login":false,"command":` + standinJSON("cat") + `}`}},
		{args: []string{"block", "new", "-s", "far", "--host", "other", "com.example.notes.page"}},
		{args: []string{"block", "new", "-s", "far", "--host", "", "com.example.notes.page"}},
		{args: []string{"block", "ls", "-s", "far"}},
		{args: []string{"block", "ls", "-s", "far", "--short=false"}},
		{args: []string{"block", "ls", "-s", "far", "-H", "other"}},
		{args: []string{"block", "ls", "-s", "far", "-H", "other", "-q"}},
		{args: []string{"block", "ls", "-s", "far", "-H", "other", "--json"}, prose: func(s string) string {
			// What revision 49 added, which GoRex's CLI does not ask for.
			return regexp.MustCompile(`,\n *"drop": \[[^\]]*\]`).ReplaceAllString(s, "")
		}},
		{args: []string{"block", "ls", "-s", "far", "-H", "nope"}},
		{args: []string{"block", "ls", "-s", "far", "-H", ""}},
		{args: []string{"block", "ls", "-s", "far", "-H", "gone"}},
		{args: []string{"block", "ls", "-s", "far", "--local"}},
		{args: []string{"block", "ls", "-s", "far", "--local", "-H", "other"}},
		{args: []string{"block", "ls", "-A"}},
		{args: []string{"block", "ls", "-A", "-H", "other"}},
		{args: append([]string{"split", "-s", "far", "--host", "host:" + noUUID, "--shell", "none", "--"}, catCmd...), setup: func(t *testing.T, c *Client) {
			var out struct {
				Hosts []struct {
					Label     string   `json:"label"`
					Endpoints []string `json:"endpoints"`
				} `json:"hosts"`
			}
			var in listOut
			if err := errors.Join(c.Call("hosts.list", nil, &out), c.Call("session.list", nil, &in)); err != nil {
				t.Fatal(err)
			}
			for _, h := range out.Hosts {
				host := map[string]any{"label": "z by ID", "id": "host:" + noUUID, "endpoints": h.Endpoints}
				if h.Label != "other" {
					host = map[string]any{"label": "host:" + noUUID, "endpoints": h.Endpoints}
				}
				if err := c.Call("hosts.put", map[string]any{"host": host}, nil); err != nil {
					t.Fatal(err)
				}
			}
			block := json.RawMessage(`{"session_id":"` + in.Sessions[0].SessionID + `","host":"host:` + noUUID + `",` + farSh + `}`)
			within(t, 20*time.Second, "Rex has reached the new host", func() bool { return c.Call("session.new_block", block, nil) == nil })
		}},
		{args: []string{"block", "inspect", "-s", "far"}, prose: func(s string) string {
			about, _, _ := strings.Cut(s, "methods: ") // the host's own
			return about
		}},
		{args: []string{"block", "ls", "-s", "far"}, before: func(t *testing.T, c *Client) {
			var out struct {
				Hosts []struct {
					ID string `json:"id"`
				} `json:"hosts"`
			}
			if err := c.Call("hosts.list", nil, &out); err != nil {
				t.Fatal(err)
			}
			for _, h := range out.Hosts {
				if err := c.Call("hosts.remove", map[string]string{"id": h.ID}, nil); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{args: []string{"block", "ls", "-s", "far", "--short=false"}},
		{args: []string{"block", "inspect", "-s", "far"}, prose: func(s string) string {
			about, _, _ := strings.Cut(s, "methods: ")
			return about
		}},
		split("--host", "other"),
		{args: []string{"block", "ls", "-s", "far"}, prepare: func(t *testing.T, dir string) {
			broken := 0
			filepath.WalkDir(dir, func(f string, _ fs.DirEntry, _ error) error {
				if filepath.Base(f) == "everywhere.json" {
					writeFile(t, f, "{")
					broken++
				}
				return nil
			})
			if broken != 1 {
				t.Fatalf("%d lists of hosts in %s", broken, dir)
			}
		}},
		{args: []string{"block", "ls", "-s", "far", "-q"}},
		{args: []string{"block", "inspect", "-s", "far"}, prose: func(s string) string {
			about, _, _ := strings.Cut(s, "methods: ")
			return about
		}},
	}
}

// TestFarCLIMatchesRex runs the command lines for blocks on hosts through
// Rex's CLI and GoRex's.
func TestFarCLIMatchesRex(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("needs the rex CLI")
	}
	testHome(t)
	for _, server := range []struct{ name, bin string }{{"Rex", bin}, {"GoRex", ""}} {
		t.Run(server.name, func(t *testing.T) {
			differCLI(t, func(t *testing.T) (string, *Client) {
				p := newFarPair(t, server.bin, server.bin, 48)
				p.play(`0? session.new_window {"session_id":"$S","layout":{"block":{"host":"$OTHER",$SH}}}`)
				c, err := dialSocket(socketIn(p.here[0]))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return socketIn(p.here[0]), c
			}, farCLICases)
		})
	}
}
