//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// termHost is a blockHost whose steps are about the terminals of its blocks,
// with two more clients that can open their streams.
type termHost struct {
	*blockHost
	peers   [2]*Client
	streams streams
}

func newTermHost(t *testing.T, rex string) *termHost {
	h := &termHost{blockHost: newBlockHost(t, rex)}
	h.dial()
	return h
}

func (h *termHost) dial() {
	h.streams = streams{}
	for i := range h.peers {
		c, err := dialSocket(socketIn(h.dir))
		if err != nil {
			h.t.Fatal(err)
		}
		h.t.Cleanup(func() { c.Close() })
		if err := c.Call("session.attach", map[string]string{"session_id": h.session}, nil); err != nil {
			h.t.Fatal(err)
		}
		h.names[c.ID] = fmt.Sprint("client#", i)
		h.peers[i] = c
	}
}

func (h *termHost) screen() string { return h.block("screen", `{}`, true) }

var updatedAt = regexp.MustCompile(`"updated_at":"[^"]*"`)

// on calls a block's method.
func (h *termHost) on(id, method, args string) string {
	return method + " " + updatedAt.ReplaceAllString(h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":%q,"args":%s}`, h.session, id, method, args)), "") + "\n"
}

func (h *termHost) event(id, event string) string {
	return h.ask("block.event", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"event":%s}`, h.session, id, event)) + "\n"
}

func (h *termHost) print(id, data string) string {
	return h.on(id, "print", `{"data":`+jsonString(data)+`}`)
}

func (h *termHost) all(id string) string {
	out := ""
	for _, m := range []string{"format", "size", "title", "pwd", "process", "program_status"} {
		out += h.on(id, m, `{}`)
	}
	return out
}

// as calls a peer's method, or its stream's.
func (h *termHost) as(i int, method, args string) string {
	var a map[string]any
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		h.t.Fatal(err)
	}
	a["session_id"] = h.session
	var out any
	var err error
	if strings.HasPrefix(method, "stream.") {
		out, err = h.streams.call(h.peers[i], method, a)
	} else {
		err = h.peers[i].Call(method, a, &out)
	}
	if err != nil {
		return h.named("error "+err.Error()) + "\n"
	}
	b, _ := json.Marshal(out)
	return updatedAt.ReplaceAllString(h.named(variesByRun.ReplaceAllString(string(b), "")), "") + "\n"
}

func (h *termHost) peerOn(i int, id, method, args string) string {
	return h.as(i, "block.method", fmt.Sprintf(`{"block_id":%q,"method":%q,"args":%s}`, id, method, args))
}

type termStep struct {
	name string
	do   func(h *termHost) string
}

// onScreen is a step on a new terminal, sized, which it closes at the end.
func onScreen(name string, do func(h *termHost, id string) string) termStep {
	return obeyed(name, "", do)
}

// obeyed is onScreen with an order for the terminal's first start.
func obeyed(name, order string, do func(h *termHost, id string) string) termStep {
	return termStep{name, func(h *termHost) string {
		id := h.screen()
		if order != "" {
			h.order("terminal.open", order)
		}
		out := h.on(id, "resize", `{"columns":70,"rows":5}`)
		h.settle()
		h.order()
		return out + h.told() + do(h, id) + h.settle() + h.told() + h.shut(id)
	}}
}

func (h *termHost) shut(id string) string {
	defer h.gone(id)
	return h.ask("block.close", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, id))
}

// until waits until the terminal shows s, as what is not asked for, such as
// why a program ended, takes a moment.
func (h *termHost) until(id, s string) string {
	out := ""
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if out = h.on(id, "format", `{}`); strings.Contains(out, s) {
			return out
		}
	}
	return out + "never " + s
}

const again = "Press a key to start again."

// end ends the terminal's stream after printing data, with these members in
// the plugin's data.closed, $COUNT in them standing for the bytes it sent.
func (h *termHost) end(id, data, closed string) string {
	return h.on(id, "print", `{"data":`+jsonString(data)+`,"end":`+jsonString(closed)+`}`)
}

func (h *termHost) fail(id string) string {
	return h.end(id, "", `"count":$COUNT,"terminal_result":"failed","message":"why"`) + h.until(id, again)
}

// follows opens a peer's stream of the block, and reads until its theme.
func (h *termHost) follows(i int, id string) string {
	return h.as(i, "stream.open", `{"block_id":"`+id+`","until":"theme"}`)
}

func (h *termHost) reads(i int, id, until string) string {
	return h.as(i, "stream.read", `{"block_id":"`+id+`","until":`+jsonString(until)+`}`)
}

func (h *termHost) events(id string, events ...string) string {
	out := ""
	for _, e := range events {
		out += strings.SplitN(h.event(id, e), "json:", 2)[0]
	}
	return out
}

func (h *termHost) ofBlock(method, id, more string) string {
	return h.ask(method, fmt.Sprintf(`{"session_id":%q,"block_id":%q%s}`, h.session, id, more)) + "\n"
}

const (
	pressA  = `{"type":"key","payload":{"key":"key_a","text":"a","action":"press"}}`
	focusIn = `{"type":"focus","payload":{"action":"in"}}`
)

// throttles is longer than the server holds back an event that repeats.
func throttles() { time.Sleep(200 * time.Millisecond) }

func inputSteps() []termStep {
	return []termStep{
		{"nothing has a size yet", func(h *termHost) string {
			id := h.screen()
			out := h.all(id) + h.on(id, "modes", `{}`)
			for _, m := range []string{"reset", "clear", "set_theme", "blob_read", "clipboard_read", "input_mode", "ports", "list_dir", "upload_begin", "download_begin", "program_resume_records"} {
				out += h.on(id, m, `{}`)
			}
			out += h.on(id, "resize", `{"columns":0,"rows":5}`) + h.on(id, "resize", `{"columns":5,"rows":70000}`)
			out += h.events(id, focusIn, `{"type":"mouse","payload":{"action":"press","button":"left"}}`, `{"type":"wheel","payload":{"delta_y":1}}`)
			return out + h.settle() + h.told() + h.shut(id)
		}},
		{"started by a key", func(h *termHost) string {
			id := h.screen()
			return h.event(id, pressA) + h.settle() + h.told() + h.all(id) + h.shut(id)
		}},
		{"started by input", func(h *termHost) string {
			id := h.screen()
			return h.on(id, "input", `{"parts":[{"paste":"p"},{"key":"enter"}]}`) + h.settle() + h.told() + h.shut(id)
		}},
		{"started by a stream", func(h *termHost) string {
			id := h.screen()
			return h.follows(0, id) + h.reads(0, id, "80x24") + h.settle() + h.told() + h.shut(id)
		}},
		onScreen("sizes", func(h *termHost, id string) string {
			out := ""
			for _, s := range []string{`{"columns":70,"rows":5}`, `{"columns":70,"rows":5,"cell_width_px":9,"cell_height_px":17}`, `{"columns":71,"rows":6}`, `{"columns":1,"rows":1}`} {
				out += h.on(id, "resize", s) + h.on(id, "size", `{}`)
			}
			return out
		}),
		onScreen("input", func(h *termHost, id string) string {
			out := ""
			for _, p := range []string{`{"parts":[]}`, `{"parts":[{"text":"a","key":"b"}]}`, `{"parts":[{}]}`, `{"parts":[{"text":"a\u001b[A"},{"paste":"x\ny\u001b"},{"key":"ctrl+c"},{"key":"up"}]}`} {
				out += h.on(id, "input", p)
			}
			out += h.on(id, "write", `{"data":""}`) + h.on(id, "write", `{"data":"é\u0000"}`)
			out += h.print(id, "\x1b[?2004h\x1b[?1h\x1b[>1u\x1b[?1004h\x1b[?1000;1006h")
			out += h.on(id, "input", `{"parts":[{"paste":"x\ny"},{"key":"ctrl+c"},{"key":"up"}]}`)
			out += h.events(id, pressA, `{"type":"key","payload":{"key":"key_a","action":"release"}}`, `{"type":"paste","payload":{"text":"hi\nyou"}}`, `{"type":"mouse","payload":{"action":"press","button":"left","x":3,"y":2}}`,
				`{"type":"mouse","payload":{"action":"release","button":"left","x":3,"y":2}}`, `{"type":"wheel","payload":{"delta_y":1,"x":1,"y":1}}`, focusIn, `{"type":"focus","payload":{"action":"out"}}`, focusIn, `{"type":"mouse","payload":{"x":1.5}}`, `{"type":"nope"}`)
			out += h.ofBlock("client.key", id, `,"key":{"key":"key_b","text":"b","action":"press"}`)
			return out
		}),
		onScreen("a lot of input", func(h *termHost, id string) string {
			return h.on(id, "write", `{"data":"`+strings.Repeat("z", 200000)+`"}`)
		}),
		onScreen("questions", func(h *termHost, id string) string {
			return h.print(id, "\x1b[c\x1b[>c\x1b[=c\x1b[6n\x1b[14t\x1b[16t\x1b[18t\x1b]10;?\a\x1b]11;?\a\x1b]12;?\a\x1b]4;1;?\a\x1bP+q544e\x1b\\\x1b[?2026$p\x1b[?996n\x1b[?u\x1b[?2048h")
		}),
		onScreen("a selection and a link", func(h *termHost, id string) string {
			out := h.print(id, "\r\nhello world\r\n\x1b]8;;https://x.y/z\alink\x1b]8;;\a")
			for _, at := range [][3]string{{"press", "0", "2"}, {"motion", "4", "2"}, {"release", "4", "2"}, {"press", "1", "3"}, {"release", "1", "3"}} {
				out += h.event(id, fmt.Sprintf(`{"type":"mouse","payload":{"action":%q,"button":"left","x":%s,"y":%s}}`, at[0], at[1], at[2]))
			}
			return out
		}),
		onScreen("a creator's name for a method", func(h *termHost, id string) string {
			return h.ofBlock("com.superlogical.terminal.size", id, "")[:20] + updatedAt.ReplaceAllString(h.ofBlock("com.example.probe.size", id, ""), "") + h.on(id, "nope", `{}`)
		}),
		{"names the terminal reserves", func(h *termHost) string {
			var methods, events []string
			for name := range terminalMethods() {
				methods = append(methods, fmt.Sprintf(`%q:{"description":"Mine."}`, name))
			}
			for name := range terminalEvents() {
				events = append(events, fmt.Sprintf(`%q:{"type":"object"}`, name))
			}
			out := ""
			for _, api := range []string{fmt.Sprintf(`,"api":{"methods":{%s},"events":{%s}}`, strings.Join(methods, ","), strings.Join(events, ",")), `,"api":{"events":{"bell":{},"mine":{}}}`,
				`,"api":{"methods":{"write":{"description":"Mine."}}}`, `,"api":{"methods":{"download_begin":{"description":"Mine."}}}`, `,"api":{}`, ``} {
				welcome := fmt.Sprintf(`{"type":"welcome","api_revision":44,"version":"v1","creators":[{"name":"com.example.probe","title":"P","description":"D","flavors":[{"name":"screen","title":"S","description":"D","ui":["terminal"]}]%s}]}`, api)
				h.order("hello", `{"lines":[`+jsonString(welcome)+`]}`)
				h.ask("server.plugin_restart", `{"name":"probe"}`)
				time.Sleep(50 * time.Millisecond)
				h.settle()
				made := h.ask("session.new_block", fmt.Sprintf(`{"session_id":%q,"flavor":"com.example.probe.screen"}`, h.session))
				out += made + "\n"
				var b struct {
					ID string `json:"block_id"`
				}
				json.Unmarshal([]byte(h.last), &b)
				out += h.describes(b.ID) + h.on(b.ID, "size", `{}`) + h.on(b.ID, "get", `{}`)
			}
			h.order()
			h.ask("server.plugin_restart", `{"name":"probe"}`)
			time.Sleep(50 * time.Millisecond)
			return out
		}},
	}
}

func outputSteps() []termStep {
	return []termStep{
		onScreen("events", func(h *termHost, id string) string {
			out := h.print(id, "\a\x1b]9;note\a\x1b]777;notify;T;B\a\x1b]9;4;1;50\a\x1b]52;c;aGVsbG8=\a")
			throttles()
			for _, s := range []string{"\x1b]2;one\a\x1b]7;file:///a\a", "\x1b]2;one\a\x1b]7;file:///a\a", "\x1b]2;\a\x1b]7;\a", "\x1b]9;9;/p\a", "\x1b]1337;CurrentDir=/q\a", "\x1b]7;file://h/" + strings.Repeat("a", 2100) + "\a", "\x1b]7501;id=a;state=working\a\x1b]7577;x\a"} {
				out += h.print(id, s) + h.all(id)
				throttles()
			}
			return out + h.on(id, "clipboard_read", `{}`)
		}),
		onScreen("large copies and results", func(h *termHost, id string) string {
			out := h.print(id, "\x1b]52;c;"+strings.Repeat("aGVsbG8h", 9000)+"\a"+strings.Repeat("line\r\n", 300))
			throttles()
			return out + h.on(id, "clipboard_read", `{"max_bytes":10}`) + h.on(id, "format", `{"max_bytes":20}`) + h.on(id, "blob_read", `{"offset":20,"max_bytes":10}`) +
				h.on(id, "format", `{"format":"html"}`)[:200] + h.on(id, "format", `{"area":{"kind":"visible"}}`)
		}),
		onScreen("reset and clear", func(h *termHost, id string) string {
			out := h.print(id, "\x1b]2;one\a\x1b]7;file:///a\aa\r\nb\r\nc\r\nd\r\ne\r\nf\r\n$ ") + h.follows(0, id)
			throttles()
			out += h.on(id, "clear", `{}`) + h.on(id, "format", `{}`) + h.settle() + h.told()
			out += h.print(id, "\x1b[?1049hALT") + h.on(id, "clear", `{}`) + h.on(id, "format", `{}`) + h.on(id, "reset", `{}`) + h.all(id) + h.settle() + h.told()
			out += h.print(id, "\x1b]2;one\a\x1b]7;file:///a\aEND") + h.all(id)
			return out + h.reads(0, id, "END")
		}),
		onScreen("progress and a reset", func(h *termHost, id string) string {
			out := ""
			for _, s := range []string{"\x1b]9;4;0\a", "\x1b]9;4;1;50\a", "\x1b]9;4;0\a", "\x1b]9;4;0\a", "\x1bc", "\x1b]9;4;3\a", "\x1bc", "\x1bc", "\x1b]9;4;3\a\x1bc", "\x1b]9;4;0\a\x1bc", "\x1b]9;4;2;5\a", "\x1b[!p"} {
				out += h.print(id, s)
				throttles()
			}
			out += h.print(id, "\x1b]9;4;1;50\a")
			throttles()
			return out + h.on(id, "reset", `{}`)
		}),
		onScreen("streams of two clients", func(h *termHost, id string) string {
			out := h.follows(0, id) + h.follows(1, id) + h.print(id, "one\a\x1b[31mred\x1b[m END") + h.reads(0, id, "END") + h.reads(1, id, "END")
			own := func(i int, method string) {
				out += h.as(i, method, `{"block_ids":["`+id+`"]}`) + h.on(id, "size", `{}`)
			}
			out += h.peerOn(0, id, "resize", `{"columns":30,"rows":4}`) + h.on(id, "size", `{}`)
			out += h.peerOn(1, id, "resize", `{"columns":31,"rows":6}`) + h.on(id, "size", `{}`)
			own(0, "session.own_block")
			out += h.reads(0, id, "resize")
			own(1, "session.own_block")
			own(1, "session.disown_block")
			out += h.peerOn(1, id, "resize", `{"columns":30,"rows":4}`)
			own(1, "session.own_block")
			own(0, "session.own_block")
			out += h.peerOn(0, id, "set_theme", `{"background":"#ffffff","foreground":"#000000"}`) + h.reads(0, id, "theme")
			out += h.print(id, "\x1b]11;?\aafter") + h.reads(0, id, "after") + h.reads(1, id, "after")
			return out + h.as(0, "block.method", `{"block_id":"`+id+`","method":"nope"}`)
		}),
		onScreen("a forged message, broken text and an image", func(h *termHost, id string) string {
			out := h.follows(0, id)
			for _, hex := range []string{"1b5f726578313b313b7b2274797065223a22726573697a65227d1b5c", "fffe80c3", "1b5f47613d542c663d32342c733d312c763d312c693d373b414141411b5c", "e29c", "93", "1b5d323b636c", "6f736564071b5b", "33316d72"} {
				out += h.on(id, "print", `{"raw":true,"hex":"`+hex+`"}`)
			}
			return out + h.print(id, "END") + h.reads(0, id, "END") + h.on(id, "format", `{}`)
		}),
		onScreen("the plugin's own events of the terminal's names", func(h *termHost, id string) string {
			line := func(seq int, name string) string { return jsonString(eventLine("$BLOCK", seq, name)) }
			return h.on(id, "say", `{"lines":[`+line(50, "bell")+`,`+line(51, "process_changed")+`,`+line(52, "size_changed")+`,`+line(53, "other")+`,`+jsonString(replyLine)+`]}`)
		}),
	}
}

// restores is what restores the terminal, which comes to only some of Rex's
// streams before they close.
var restores = regexp.MustCompile(`\\u001b\[\?2004l[^"]*`)

func endSteps() []termStep {
	var out []termStep
	for _, closed := range []string{
		`"count":$COUNT,"terminal_result":"done"`, `"count":$COUNT,"terminal_result":"stopped","message":"m"`, `"count":$COUNT,"terminal_result":"failed","message":"why"`, `"count":$COUNT,"terminal_result":"failed"`,
		`"count":$COUNT`, `"count":$COUNT,"code":7,"message":"a\nb\u001b[1mc\td"`, `"count":999,"terminal_result":"done"`, `"count":$COUNT,"terminal_result":"nope","message":" x "`,
		`"count":$COUNT,"message":"` + strings.Repeat("long ", 3000) + `"`, `"count":$COUNT,"message":"x` + strings.Repeat("é", 2000) + `"`,
	} {
		out = append(out, termStep{"ends with " + closed[:min(len(closed), 60)], func(h *termHost) string {
			id := h.screen()
			out := h.on(id, "resize", `{"columns":70,"rows":5}`) + h.until(id, "70x5") + h.follows(0, id)
			h.end(id, "bye\x1b[?2004h\x1b]2;t\a", closed) // which may not be answered once the block closes
			out += h.settle() + h.told() + h.on(id, "format", `{}`)
			if strings.Contains(out, `"done"`) || strings.Contains(out, "not found") {
				h.gone(id)
				return out + restores.ReplaceAllString(h.reads(0, id, "never"), "")
			}
			return out + h.shut(id) + h.reads(0, id, "never")
		}})
	}
	for _, o := range [][2]string{{"refused", refusal("conflict")}, {"refused without a word", `{"lines":["{\"type\":\"reply\",\"id\":$ID,\"error\":{\"code\":\"internal\",\"message\":\"\"}}"]}`},
		{"answered without a connection", `{"lines":["{\"type\":\"reply\",\"id\":$ID}"]}`}, {"not answered", `{"lines":[]}`}, {"another's token", `"stranger"`}, {"connected and gone", `"gone"`}} {
		out = append(out, obeyed(o[0], o[1], func(h *termHost, id string) string {
			return h.until(id, again) + h.on(id, "resize", `{"columns":71,"rows":5}`) + h.settle() + h.told() + h.on(id, "write", `{"data":"x"}`) + h.until(id, "71x5")
		}))
	}
	out = append(out,
		obeyed("connected first", `"first"`, func(h *termHost, id string) string { return h.print(id, "ok") + h.all(id) }),
		obeyed("ended without a word", `"silent"`, func(h *termHost, id string) string {
			return h.end(id, "bye", "x") + h.until(id, again) + h.on(id, "write", `{"data":"x"}`)
		}),
		termStep{"the plugin exits as it starts", func(h *termHost) string {
			id := h.screen()
			h.settle()
			h.order("terminal.open", `"exit"`)
			out := h.follows(0, id)
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !strings.Contains(h.listed(), "plugin_"); {
				time.Sleep(time.Millisecond)
			}
			h.order()
			return out + h.until(id, "80x24") + h.settle() + h.told() + h.shut(id)
		}},
		obeyed("the last run is not ended", `"silent"`, func(h *termHost, id string) string {
			closed := func() string {
				return h.on(id, "say", `{"lines":["{\"type\":\"data.closed\",\"block_id\":\"$BLOCK\",\"stream_id\":$STREAM,\"count\":1}",`+jsonString(replyLine)+`]}`)
			}
			out := h.end(id, "bye", "x") + h.until(id, again) + h.on(id, "write", `{"data":"x"}`)
			since := time.Now()
			out += h.until(id, "not ended")
			out += fmt.Sprintln("waited", time.Since(since).Round(time.Second))
			out += h.on(id, "write", `{"data":"y"}`)
			time.Sleep(time.Second)
			return out + closed() + h.until(id, "70x5\\nError") + h.settle() + h.on(id, "format", `{}`)
		}),
		onScreen("said to be closed that is not", func(h *termHost, id string) string {
			say := func(line string) string {
				return h.on(id, "say", `{"lines":[`+jsonString(line)+`,`+jsonString(replyLine)+`]}`)
			}
			return say(`{"type":"data.closed","block_id":"$BLOCK","stream_id":99,"count":6,"terminal_result":"done"}`) +
				say(`{"type":"data.closed","block_id":"block:00000000-0000-7000-8000-000000000000","stream_id":2,"count":6,"terminal_result":"done"}`) + h.print(id, "alive") + h.on(id, "format", `{}`)
		}),
	)
	for name, do := range map[string]func(h *termHost, id string) string{
		"empty input": func(h *termHost, id string) string { return h.on(id, "write", `{"data":""}`) },
		"input":       func(h *termHost, id string) string { return h.on(id, "input", `{"parts":[{"key":"enter"}]}`) },
		"a stream":    func(h *termHost, id string) string { return h.follows(0, id) },
		"no size":     func(h *termHost, id string) string { return h.on(id, "resize", `{"columns":60,"rows":5}`) },
		"no reset":    func(h *termHost, id string) string { return h.on(id, "clear", `{}`) + h.on(id, "reset", `{}`) },
		"a key, which is not typed": func(h *termHost, id string) string {
			return h.events(id, `{"type":"key","payload":{"key":"key_a","action":"release"}}`, pressA, `{"type":"key","payload":{"key":"key_b","text":"b","action":"press"}}`)
		},
		"a modifier alone": func(h *termHost, id string) string {
			return h.event(id, `{"type":"key","payload":{"key":"shift_left","mods":"shift"}}`)
		},
		"an empty paste": func(h *termHost, id string) string { return h.event(id, `{"type":"paste","payload":{"text":""}}`) },
		"no wheel, mouse or focus": func(h *termHost, id string) string {
			return h.events(id, `{"type":"wheel","payload":{"delta_y":1}}`, `{"type":"mouse","payload":{"button":"left"}}`, focusIn)
		},
		"no restart of the plugin": func(h *termHost, id string) string { return restartProbe(h.blockHost) },
	} {
		out = append(out, onScreen("started again by "+name, func(h *termHost, id string) string {
			return h.fail(id) + h.settle() + h.told() + do(h, id) + h.settle() + h.told() + h.on(id, "format", `{}`)
		}))
	}
	slices.SortStableFunc(out, func(a, b termStep) int { return strings.Compare(a.name, b.name) })
	return out
}

// leftSteps are what a program that ends leaves of the terminal's modes.
func leftSteps(r *rand.Rand) []termStep {
	prints := []string{"\x1b[2;4r\x1b[3g\x1b[?6h", "\x1b(0\x1b[1;31m\x1b]8;;http://a\a\x1b[4 q\x1b[>4;2m\x1b[>5u", "\x1b]10;#ff0000\a\x1b]11;#00ff00\a", "\x1b]9;4;1;50\a", "abc\x1b]2;tit", "abc\x1b_Ga=T,f=24,s=1,v=1,i=7;AA", "abc\u00e9\x1b[1",
		"abc", "abc\r\n", "\x1b[?1049habc", "\x1b[?47habc", "prim\x1b[?1049h\x1b[2;3r\x1b[?25labc", "\x1b[42mhere", "\x1b[?1049h\x1b[?47h", "\x1b[?47h\x1b[?1049h\x1b[?47l", "\x1b[?1047h\x1b[?1049h\x1b[?1049l", "\x1b[?47h\x1b[?1047h\x1b[?1049h", "\x1b[?1049h\x1b[?1047l", "abc\x1b_G"}
	for range 12 {
		s := ""
		for range 1 + r.IntN(8) {
			m := modes[r.IntN(len(modes))]
			q := "?"
			if m.ansi {
				q = ""
			}
			s += fmt.Sprintf("\x1b[%s%d%s", q, m.number, []string{"h", "h", "l"}[r.IntN(3)])
		}
		prints = append(prints, s+[]string{"", "abc"}[r.IntN(2)])
	}
	var out []termStep
	for _, s := range prints {
		out = append(out, onScreen(fmt.Sprintf("left with %q", s), func(h *termHost, id string) string {
			out := h.follows(0, id) + h.on(id, "print", `{"raw":true,"data":`+jsonString(s)+`}`)
			throttles() // and what it asked is answered
			return out + h.fail(id) + h.reads(0, id, "again.\r\n") +
				h.on(id, "modes", `{}`) + h.on(id, "format", `{"format":"vt"}`) + h.on(id, "title", `{}`)
		}))
	}
	return out
}

// sorted puts lines of two sessions, which come in any order, into one.
func sorted(lines string) string {
	return strings.Join(slices.Sorted(strings.SplitSeq(lines, "\n")), "\n") + "\n"
}

func lifeSteps() []termStep {
	draws := func(h *termHost, id string) string {
		out := h.print(id, "\x1b]2;tit\a\x1b]7;/x\a\x1b[?2004hprimary\x1b[?1049hALT\x1b[1") + h.until(id, "ALT")
		throttles()
		return out + h.follows(0, id)
	}
	after := func(h *termHost, id string) string {
		return h.settle() + h.told() + h.all(id) + h.print(id, "BACK") + h.reads(0, id, "BACK")
	}
	return []termStep{
		onScreen("the plugin crashes", func(h *termHost, id string) string {
			out := draws(h, id)
			h.order("block.call order", `"exit"`)
			out += h.on(id, "order", `{}`) + h.settle()
			h.order()
			return out + after(h, id)
		}),
		onScreen("the plugin restarts", func(h *termHost, id string) string { return draws(h, id) + restartProbe(h.blockHost) + after(h, id) }),
		onScreen("the plugin fails the block", func(h *termHost, id string) string {
			out := draws(h, id) + h.on(id, "say", `{"lines":["{\"type\":\"block.fault\",\"block_id\":\"$BLOCK\",\"message\":\"bad\"}"]}`)
			out += h.settle() + h.told() + h.all(id) + h.on(id, "modes", `{}`)
			for _, m := range []string{"write", "input", "resize"} {
				out += h.on(id, m, map[string]string{"write": `{"data":"away"}`, "input": `{"parts":[{"text":"x"}]}`, "resize": `{"columns":72,"rows":5}`}[m])
			}
			for _, m := range []string{"clear", "set_theme", "get", "nope", "input_mode"} {
				out += h.on(id, m, `{}`)
			}
			out += h.events(id, pressA, focusIn, `{"type":"mouse","payload":{}}`, `{"type":"paste","payload":{"text":"p"}}`)
			return out + restartProbe(h.blockHost) + after(h, id)
		}),
		onScreen("the plugin goes and comes", func(h *termHost, id string) string {
			out := draws(h, id)
			h.conf("")
			h.ask("server.config_reload", `{}`)
			out += h.settle() + h.told() + h.all(id) + h.on(id, "write", `{"data":"away"}`)
			h.conf(h.lua())
			h.ask("server.config_reload", `{}`)
			return out + after(h, id)
		}),
		{"the plugin draws a block it did not, and then no longer", func(h *termHost) string {
			page, screen := h.block("page", `{}`, true), h.screen()
			h.order("hello", `{"lines":["{\"type\":\"welcome\",\"api_revision\":44,\"version\":\"v2\",\"creators\":[{\"name\":\"com.example.probe\",\"title\":\"P\",\"description\":\"P.\",\"flavors\":[{\"name\":\"screen\",\"title\":\"P\",\"description\":\"P.\"},{\"name\":\"page\",\"title\":\"P\",\"description\":\"P.\",\"ui\":[\"terminal\"]}],\"api\":{\"events\":{},\"methods\":{}}}]}"]}`)
			out := ""
			for _, again := range []func(){func() { restartProbe(h.blockHost) }, func() { h.again(); h.dial() }, func() { h.order(); h.again(); h.dial() }, func() { h.conf(""); h.again(); h.dial() }, func() { h.conf(h.lua()); h.ask("server.config_reload", `{}`) }} {
				again()
				h.settle()
				out += "after\n"
				for _, id := range []string{page, screen} {
					out += h.on(id, "resize", `{"columns":70,"rows":5}`) + h.on(id, "size", `{}`) + h.on(id, "nope", `{}`) + h.on(id, "get", `{}`) + h.event(id, pressA) + fmt.Sprintln(strings.Count(h.ofBlock("session.describe_block", id, ""), `"description"`))
				}
			}
			return out + h.shut(page) + h.shut(screen)
		}},
		onScreen("closed undoably", func(h *termHost, id string) string {
			out := draws(h, id) + h.ofBlock("block.close", id, `,"undoable_for_secs":30`) + h.reads(0, id, "never") + h.settle() + h.told()
			out += h.ask("client.undo_close", `{}`) + h.settle() + h.told() + h.all(id) + h.print(id, "after")
			return out + h.follows(0, id)
		}),
		onScreen("detached", func(h *termHost, id string) string {
			out := draws(h, id) + h.ofBlock("session.detach_block", id, "")
			return out + h.settle() + h.told() + h.print(id, "END") + h.reads(0, id, "END") + h.all(id)
		}),
		{"moved to another session", func(h *termHost) string {
			id := h.screen()
			out := h.on(id, "resize", `{"columns":70,"rows":5}`) + draws(h, id)
			two := h.make("session.create", `{"label":"two"}`, "session_id")
			h.c.call(h.t, "session.attach", `{"session_id":"`+two+`"}`)
			var list struct {
				Blocks []listedBlock `json:"blocks"`
			}
			h.peers[0].Call("session.list_blocks", map[string]string{"session_id": h.session}, &list)
			i := slices.IndexFunc(list.Blocks, func(b listedBlock) bool { return string(b.BlockID) == id })
			out += h.ask("session.transfer_window", fmt.Sprintf(`{"session_id":%q,"window_id":%q,"to_session_id":%q}`, h.session, list.Blocks[i].WindowID, two))
			out += h.reads(0, id, "never") + h.settle() + sorted(h.told())
			out += h.ask("block.method", fmt.Sprintf(`{"session_id":%q,"block_id":%q,"method":"format"}`, two, id))
			h.gone(id)
			return out + h.ask("session.destroy", fmt.Sprintf(`{"session_id":%q}`, two))
		}},
		{"an ordinary terminal moves", func(h *termHost) string {
			var made struct {
				WindowID string `json:"window_id"`
			}
			res, _ := h.c.call(h.t, "session.new_window", fmt.Sprintf(`{"session_id":%q,"layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,"command":["/bin/sh","-c","printf '\\033]2;tit\\007\\033]7;file:///x\\007'; sleep 30"]}}}}`, h.session))
			json.Unmarshal(res, &made)
			two := h.make("session.create", `{"label":"two"}`, "session_id")
			h.c.call(h.t, "session.attach", `{"session_id":"`+two+`"}`)
			time.Sleep(time.Second)
			h.settle()
			h.told()
			h.ask("session.transfer_window", fmt.Sprintf(`{"session_id":%q,"window_id":%q,"to_session_id":%q}`, h.session, made.WindowID, two))
			h.settle()
			return sorted(h.told()) + h.ask("session.destroy", fmt.Sprintf(`{"session_id":%q}`, two))
		}},
		onScreen("the server starts again", func(h *termHost, id string) string {
			out := draws(h, id) + h.on(id, "set_theme", `{"background":"#ffffff"}`)
			h.settle()
			h.told()
			h.again()
			h.dial()
			out += h.settle() + h.told() + h.all(id) + h.follows(0, id) + h.until(id, "80x24") + h.on(id, "resize", `{"columns":72,"rows":5}`)
			return out + h.settle() + h.told() + h.all(id) + h.on(id, "modes", `{}`)
		}),
		{"started before the server starts again", func(h *termHost) string {
			id := h.screen()
			h.settle()
			out := h.told()
			h.again()
			h.dial()
			return out + h.settle() + h.told() + h.event(id, pressA) + h.settle() + h.told() + h.all(id) + h.shut(id)
		}},
	}
}

// randomTermSteps are n steps on one terminal, each a thing somebody or its
// program does.
func randomTermSteps(r *rand.Rand, n int) []termStep {
	outputs := []string{"\x1b[?1049h", "\x1b[?1049l", "\x1b[?2004h", "\x1b[?1000;1006h", "\x1b[?1000l", "\x1b[>1u", "\x1b[<u", "\x1b[2J", "\x1b[H", "\r\n", "\x1b]2;t\a", "\x1b]7;/a\a", "\x1b[1", "\x1b]2;", "é", "漢🙂", "\x1bc", "\x1b[3;4H", "\x1b[41m", "\x1b_Ga=T,f=24,s=1,v=1,i=7,q=2;AAAA\x1b\\", "\x18"}
	inputs := []string{pressA, `{"type":"key","payload":{"key":"arrow_up","action":"press"}}`, `{"type":"key","payload":{"key":"key_a","action":"release"}}`, `{"type":"paste","payload":{"text":"p\nq"}}`, `{"type":"mouse","payload":{"action":"press","button":"left","x":2,"y":1}}`,
		`{"type":"mouse","payload":{"action":"release","button":"left","x":4,"y":1}}`, `{"type":"wheel","payload":{"delta_y":-1}}`, focusIn, `{"type":"focus","payload":{"action":"out"}}`}
	id := func(h *termHost) string { return h.at(0) }
	out := []termStep{{"random: opens", func(h *termHost) string {
		id := h.screen()
		return h.on(id, "resize", `{"columns":20,"rows":6}`) + h.follows(0, id)
	}}}
	for range n {
		var what string
		var do func(h *termHost) string
		switch r.IntN(10) {
		case 0, 1, 2, 3:
			for range 1 + r.IntN(5) {
				what += []string{outputs[r.IntN(len(outputs))], randomText(r)}[r.IntN(2)]
			}
			do = func(h *termHost) string { return h.on(id(h), "print", `{"raw":true,"data":`+jsonString(what)+`}`) }
		case 4, 5:
			what = inputs[r.IntN(len(inputs))]
			do = func(h *termHost) string { return h.event(id(h), what) }
		case 6:
			what = fmt.Sprintf(`{"columns":%d,"rows":%d}`, 1+r.IntN(100), 1+r.IntN(30))
			do = func(h *termHost) string { return h.on(id(h), "resize", what) }
		case 7:
			what = []string{"reset", "clear", "modes"}[r.IntN(3)]
			do = func(h *termHost) string { return h.on(id(h), what, `{}`) }
		case 8:
			what = "typed"
			do = func(h *termHost) string { return h.on(id(h), "write", `{"data":"typed"}`) }
		case 9:
			what = "fails"
			do = func(h *termHost) string { return h.end(id(h), "", `"count":$COUNT,"message":"why"`) }
		}
		out = append(out, termStep{fmt.Sprintf("random: %q", what), func(h *termHost) string {
			return do(h) + h.settle() + h.on(id(h), "format", `{"format":"vt"}`) + h.all(id(h))
		}})
	}
	return out
}

// describes is what a block says it has, but for the descriptions, which are
// in GoRex's own words.
func (h *termHost) describes(id string) string {
	res, err := h.c.call(h.t, "session.describe_block", fmt.Sprintf(`{"session_id":%q,"block_id":%q}`, h.session, id))
	var v any
	json.Unmarshal(res, &v)
	b, _ := json.MarshalIndent(withoutDescriptions(v), "", " ")
	return h.named(variesByRun.ReplaceAllString(string(b), "")) + fmt.Sprintln(err)
}

// clientSteps are done with Rex's and GoRex's own programs: each command
// line, which must say the same as the other, and the app's stream.
func clientSteps() []termStep {
	return []termStep{
		onScreen("the command line", func(h *termHost, id string) string {
			sock := socketIn(h.dir)
			clis := []func(args ...string) string{func(args ...string) string {
				out, errOut, err := rexCLI(h.t, sock, args...)
				return h.named(fmt.Sprintf("%s%s%v\n", out, errOut, err))
			}, func(args ...string) string {
				out, errOut, err := gorexCLI(h.t, sock, nil, "", args...)
				return h.named(fmt.Sprintf("%s%s%v\n", out, errOut, err))
			}}
			all := h.print(id, "\x1b]2;tit\a\x1b]7;file:///a\a\x1b[31mred\x1b[m\r\n")
			for _, args := range [][]string{{"capture", "-b", id}, {"capture", "-b", id, "--format", "vt"}, {"send", "-b", id, "typed"}, {"send-key", "-b", id, "ctrl+c", "up", "enter"},
				{"block", "call", "-b", id, "size"}, {"block", "call", "-b", id, "pwd"}, {"block", "call", "-b", id, "title"}, {"block", "call", "-b", id, "process"}, {"block", "call", "-b", id, "program_status"}, {"block", "call", "-b", id, "ports"},
				{"block", "call", "-b", id, "resize", `{"columns":60,"rows":6}`}, {"block", "call", "-b", id, "clear"}, {"block", "call", "-b", id, "get"}} {
				theirs, ours := clis[0](args...), clis[1](args...)
				if h.rex == "" && args[0] != "block" {
					// shortcut: to a server before API revision 47 no plugin's block has a terminal, says Rex's command; compare here too once GoRex advertises 47.
					if !strings.Contains(theirs, "which has no terminal") {
						h.t.Errorf("%q on GoRex: Rex's command says\n%s\nIt has the block's ui now: compare it", args, theirs)
					}
					clis[1](args...) // in its place
				} else if theirs != ours {
					h.t.Errorf("%q on %q: Rex's command says\n%s\nGoRex's says\n%s", args, h.rex, theirs, ours)
				}
				all += fmt.Sprintln(args) + ours
			}
			return strings.ReplaceAll(h.named(updatedAt.ReplaceAllString(all, "")), id[len(id)-6:], "ID")
		}),
		onScreen("describes", func(h *termHost, id string) string { return h.describes(id) }),
		{"the app's stream", func(h *termHost) string {
			id := h.screen()
			st := h.peers[0].Stream(h.session, id, 50, 9)
			defer st.Close()
			reads := func(until string) string {
				var out strings.Builder
				buf := make([]byte, 4096)
				late := time.AfterFunc(10*time.Second, func() { st.Close() })
				defer late.Stop()
				for !strings.Contains(out.String(), until) {
					n, err := st.Read(buf)
					out.Write(buf[:n])
					if err != nil {
						return fmt.Sprintf("%q, then %v", out.String(), err)
					}
				}
				return fmt.Sprintf("%q\n", out.String())
			}
			out := reads("50x9") + h.on(id, "size", `{}`)
			fmt.Fprint(st, "typed")
			st.Resize(51, 9)
			h.settle()
			out += h.told() + h.print(id, "\x1b[?1049hfull\x1b[31mEND") + reads("END") + h.on(id, "size", `{}`)
			h.fail(id)
			out += reads("again.")
			fmt.Fprint(st, "again")
			return out + reads("51x9") + h.settle() + h.told() + h.shut(id)
		}},
	}
}

// unlikeRex is what of a step varies from one run of Rex to the next, or
// between its versions: a stream's token and number, which of the ways it
// ended was seen first, a client's process, a host's ID, when other
// clients come and go, and whether a new block was saved before its plugin
// crashed, so that its restore has a dir.
var unlikeRex = regexp.MustCompile(`(?m)"token":"[^"]*",?|"stream_id":\d+,?|"cause":"[^"]*",?|"pid":\d+,?|"host_id": "[^"]*",?|"dir":"restore-",?|\\u001b\[5n|^  .*("client_(dis)?connected").*\n?|\n$`)

// TestPluginTerminalsMatchRex takes a throwaway Rex and a GoRex server
// through the same steps with the terminals of the same plugin's blocks, and
// compares after each what the clients were answered and read on the
// terminal's stream, what the plugin was sent and what the clients heard.
func TestPluginTerminalsMatchRex(t *testing.T) {
	// given
	// ... Rex and GoRex with the same plugin, and three clients each
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	bin := rexBinary(t)
	testHome(t)
	r := rand.New(rand.NewPCG(seed, 0))
	runs := map[string][]termStep{"random": randomTermSteps(r, 30)}
	for name, steps := range map[string][]termStep{"input": inputSteps(), "output": outputSteps(), "ends": endSteps(), "left": leftSteps(r), "life": lifeSteps(), "clients": clientSteps()} {
		i := 0
		for part := range slices.Chunk(steps, 5) { // each on servers of its own, as most of a step is waiting
			runs[fmt.Sprint(name, i)] = part
			i++
		}
	}
	says := map[string]*[2][]string{}
	var wg sync.WaitGroup
	for name, steps := range runs {
		said := &[2][]string{}
		says[name] = said
		for i, h := range []*termHost{newTermHost(t, bin), newTermHost(t, "")} {
			// when
			// ... each takes the steps
			wg.Go(func() {
				for _, step := range steps {
					out := step.do(h) + "\n" + h.settle() + "\n" + h.told()
					said[i] = append(said[i], unlikeRex.ReplaceAllString(briefly.ReplaceAllString(out, ""), ""))
				}
			})
		}
	}
	wg.Wait()

	// then
	// ... the same came of every step
	for name, steps := range runs {
		theirs, ours := says[name][0], says[name][1]
		if len(theirs) != len(steps) || len(ours) != len(steps) {
			t.Fatalf("of %d %s steps Rex took %d and GoRex %d", len(steps), name, len(theirs), len(ours))
		}
		for i, step := range steps {
			if theirs[i] != ours[i] {
				t.Errorf("%s step %d, %s: Rex (-) and GoRex (+):\n%s", name, i, step.name, lineDiff(strings.Split(theirs[i], "\n"), strings.Split(ours[i], "\n")))
			}
		}
	}
}
