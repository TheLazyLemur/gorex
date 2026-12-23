//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

// A terminal sends events of its own, which reach the clients as a
// block_event inside a session_event, as Rex wraps them. A block queues
// them as they happen, and the server's watch of the block sends them in
// that order.

type childExited struct {
	ExitCode int    `json:"exit_code" jsonschema:"The exit code, or -1 when it has none, as when a signal ended the program."`
	Error    string `json:"error,omitempty" jsonschema:"Why the program failed, such as exit status 1; left out when it succeeded."`
}

type titleChanged struct {
	Title string      `json:"title" jsonschema:"The title the program set."`
	Owner *processRef `json:"owner,omitempty" jsonschema:"The process that set it; left out when the server cannot tell."`
}

type pwdChanged struct {
	Pwd   string      `json:"pwd" jsonschema:"The directory reported: a file:// URL with OSC 7, a path with OSC 9 or OSC 1337."`
	Owner *processRef `json:"owner,omitempty" jsonschema:"The process that reported it; left out when the server cannot tell."`
}

type bellRung struct{}

type desktopNotification struct {
	Title string `json:"title" jsonschema:"The notification's title; empty with OSC 9, which gives only a body."`
	Body  string `json:"body" jsonschema:"The notification's text."`
}

type progressReport struct {
	State    string `json:"state" jsonschema:"set, indeterminate, pause, error, or remove to stop showing progress."`
	Progress *uint8 `json:"progress,omitempty" jsonschema:"How far along, in percent; left out when the program did not say."`
}

// copied is the payload of clipboard_written and selection_copied: the
// text, or the ID to read it by when it is too large for the event.
type copied struct {
	Text  string `json:"text,omitempty" jsonschema:"The text; left out when empty or too large for the event."`
	ID    uint64 `json:"id,omitempty" jsonschema:"The ID to read the text by, with clipboard_read or blob_read."`
	Bytes int    `json:"bytes,omitempty" jsonschema:"The text's length in bytes, whether or not it is included."`
}

type sizeChanged struct {
	Columns    uint32     `json:"columns" jsonschema:"Columns."`
	Rows       uint32     `json:"rows" jsonschema:"Rows."`
	CellWidth  uint32     `json:"cell_width_px" jsonschema:"A cell's width in pixels."`
	CellHeight uint32     `json:"cell_height_px" jsonschema:"A cell's height in pixels."`
	Owner      *string    `json:"owner" jsonschema:"The client whose size the terminal took, null when the server sized it."`
	Principal  *principal `json:"principal,omitempty" jsonschema:"Who called resize; left out when no call caused the change."`
}

type urlClicked struct {
	URL string `json:"url" jsonschema:"The link's URL, as the program wrote it."`
}

type processChanged struct {
	Generation uint64        `json:"generation" jsonschema:"Counts the terminal's process_changed events, from 1."`
	Foreground *processDesc  `json:"foreground" jsonschema:"The process in the foreground, as process describes it; null when there is none or it cannot be read."`
	Ancestors  []processDesc `json:"ancestors,omitempty" jsonschema:"The processes from the foreground's parent up to the terminal's program; left out when the foreground is the program."`
}

// terminalEvents are the schemas of the events a terminal sends, as
// block_creator.list lists them.
var terminalEvents = sync.OnceValue(func() map[string]any {
	event := func(s *jsonschema.Schema, description string) *jsonschema.Schema {
		s.Description = description
		return s
	}
	size := schemaOf[sizeChanged]()
	// Rex's schema says the owner is an object, though it sends its ID,
	// and the principal is never null.
	size.Properties["principal"].Type, size.Properties["principal"].Types = "object", nil
	size.Properties["owner"] = &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{},
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}}, Description: size.Properties["owner"].Description}
	return map[string]any{
		"child_exited":           event(schemaOf[childExited](), "Sent as the terminal's program exits, after the events of its last output."),
		"title_changed":          event(schemaOf[titleChanged](), "Sent when a program sets the terminal's title."),
		"pwd_changed":            event(schemaOf[pwdChanged](), "Sent when a program reports its working directory, as a shell does after cd."),
		"bell":                   event(schemaOf[bellRung](), "Sent when a program rings the bell."),
		"desktop_notification":   event(schemaOf[desktopNotification](), "Sent when a program asks for a desktop notification with OSC 9 or OSC 777; the client decides whether to show it."),
		"progress_report":        event(schemaOf[progressReport](), "Sent when a program reports its progress with OSC 9;4."),
		"clipboard_written":      event(schemaOf[copied](), "Sent when a program copies text to the clipboard with OSC 52; only the client can put it on the user's clipboard."),
		"selection_copied":       event(schemaOf[copied](), "Sent when the user finishes selecting text with the mouse, for the client to put on the clipboard."),
		"size_changed":           event(size, "Sent when the terminal's size changes, as a client resizes it or a new owner's size applies."),
		"url_clicked":            event(schemaOf[urlClicked](), "Sent when the user clicks a link a program printed; the server never opens it."),
		"process_changed":        event(schemaOf[processChanged](), "Sent when the foreground process changes or moves to another directory, as the program starts, and as a client starts receiving the terminal's output."),
		"program_status_changed": event(statusChangedSchema(), "Sent for each OSC 7501 report a program makes, even one that changes nothing but updated_at: it holds the whole record the report made or replaced."),
		"program_status_removed": event(statusRemovedSchema(), "Sent as records go, all those that go together for one reason in one event."),
		"ports_changed":          event(portsSchema(schemaOf[portsOut]()), "Sent when the TCP ports programs in the terminal listen on change, with the whole list as ports gives it, at most once a second, and once more as the program exits if the last listed ports."),
		"program_resume_changed": event(resumeChangedSchema(), "Sent when the terminal's Program Resume records change, as a program reports with OSC 7577 how to start it again; it holds the whole list, without the commands and variables, which can hold secrets."),
	}
})

// maxCopied is the largest payload of clipboard_written or
// selection_copied that carries its text, as in Rex.
const maxCopied = 48<<10 - 1

// copiedPayload is the payload for text copied: with its text when the
// event stays small enough, else with id alone, keep giving it.
func copiedPayload(text []byte, id uint64, keep func() uint64) copied {
	p := copied{Text: string(text), ID: id, Bytes: len(text)}
	if b, _ := json.Marshal(p); len(b) > maxCopied {
		p.Text = ""
		if p.ID == 0 {
			p.ID = keep()
		}
	}
	return p
}

// blockEvt is an event of a block's, waiting to go out.
type blockEvt struct {
	name    string
	payload any
}

// blockEventOut is the payload of block_event.
type blockEventOut struct {
	BlockID     string `json:"block_id"`
	CreatorName string `json:"creator_name"`
	Name        string `json:"name"`
	Payload     any    `json:"payload,omitempty"` // a plugin's event may have none
}

// throttled are the events a block sends at most once a throttle, as
// Rex does: one goes at once, and those that follow within the throttle
// wait for its end, the newest alone going then.
var throttled = map[string]bool{"title_changed": true, "pwd_changed": true, "progress_report": true, "bell": true, "clipboard_written": true}

const throttle = 100 * time.Millisecond

// held is a throttled event's state: when one last went, and the newest
// waiting for the throttle to end, if any.
type held struct {
	sent    time.Time
	waiting *blockEvt
}

// send queues an event of the block's; it may be called under b.mu.
func (b *block) send(name string, payload any) {
	b.evMu.Lock()
	defer b.evMu.Unlock()
	b.flushClearing()
	e := blockEvt{name, payload}
	if throttled[name] {
		if b.held == nil {
			b.held = map[string]*held{}
		}
		h := b.held[name]
		if h == nil {
			h = &held{}
			b.held[name] = h
		}
		if wait := throttle - time.Since(h.sent); h.waiting != nil || wait > 0 {
			if h.waiting == nil {
				time.AfterFunc(wait, func() { b.unhold(h) })
			}
			h.waiting = &e
			return
		}
		h.sent = time.Now()
	}
	b.queue(e)
}

// unhold queues the throttled event that waited for its throttle, if
// none sent it meanwhile.
func (b *block) unhold(h *held) {
	b.evMu.Lock()
	defer b.evMu.Unlock()
	if h.waiting != nil {
		h.sent = time.Now()
		b.queue(*h.waiting)
		h.waiting = nil
	}
}

// tellAgain sends what the clients of a session a terminal moved to have
// not heard: its process, title and directory, as Rex does.
func (b *block) tellAgain() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.vt == nil {
		return
	}
	b.reprocess.Store(true)
	if title, _ := b.vt.Title(); title != "" {
		b.send("title_changed", titleChanged{Title: title, Owner: b.titleBy})
	}
	if pwd, _ := b.vt.Pwd(); pwd != "" {
		b.send("pwd_changed", pwdChanged{Pwd: pwd, Owner: b.pwdBy})
	}
}

// sendLast queues a block's last event, after those its throttles hold.
func (b *block) sendLast(name string, payload any) {
	b.evMu.Lock()
	defer b.evMu.Unlock()
	for _, h := range b.held {
		if h.waiting != nil {
			b.queue(*h.waiting)
			h.waiting = nil
		}
	}
	b.queue(blockEvt{name, payload})
}

// queue puts an event in line for the watch, under evMu; a payload
// that is a function gives the payload then.
func (b *block) queue(e blockEvt) {
	if f, ok := e.payload.(func() any); ok {
		e.payload = f()
	}
	b.events = append(b.events, e)
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

// sendEvents sends the events a block queued to the clients that hear
// its session; a block that has left its session sends none.
func (s *Server) sendEvents(b *block) {
	s.mu.Lock() // first, so that events two goroutines send keep their order
	defer s.mu.Unlock()
	b.evMu.Lock()
	evs := b.events
	b.events = nil
	b.evMu.Unlock()
	if len(evs) == 0 || s.blocks[b.id] != b {
		return
	}
	for _, rs := range s.rsessions {
		if rs.hasBlock(b.id) {
			for _, e := range evs {
				s.emit(rs, "block_event", blockEventOut{BlockID: b.id, CreatorName: b.creator.name, Name: e.name, Payload: e.payload})
			}
			return
		}
	}
}

// processPoll is how often the server looks at a terminal's foreground.
const processPoll = 100 * time.Millisecond

// detectDelay is how long a program leads the foreground before a detect
// rule may name it, so that one that reports as it starts is not
// detected first, as in Rex, which names one 100 to 200 ms after it
// starts.
const detectDelay = 150 * time.Millisecond

// pollProcess sends process_changed when the foreground differs from
// what the last one said, or when force asks for it anyway. It runs on
// the block's watch alone.
func (b *block) pollProcess(force bool) {
	b.mu.Lock()
	exited := b.exited
	b.checkOwners()
	if len(b.fgChain) > 0 && time.Since(b.fgSince) >= detectDelay {
		b.detectForeground(b.fgChain[0])
	}
	b.mu.Unlock()
	if exited {
		return
	}
	ev := processChanged{}
	var gone bool
	_, ev.Foreground, ev.Ancestors, gone = b.processes()
	// A foreground that has exited but not been reaped is none, as Rex
	// has it, once it lasts a poll: as a command ends, its shell takes the
	// terminal back a moment later.
	if gone && !force && !b.procGone {
		b.procGone = true
		return
	}
	b.procGone = gone
	key, _ := json.Marshal(ev)
	changed := force || string(key) != b.procLast
	if changed {
		b.procLast = string(key)
		b.procGen++
		ev.Generation = b.procGen
		b.send("process_changed", ev)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var chain []processDesc
	// Once the terminal's own program is gone, its exit takes the
	// records away, as child_exited: on Windows the exit is told only
	// once the console's last output is read, a while after.
	if ev.Foreground != nil && processAlive(b.p.pid()) {
		chain = append([]processDesc{*ev.Foreground}, ev.Ancestors...)
		// A program can lead and leave between two polls, its records
		// going all the same, though the foreground looks unchanged.
		b.leftForeground(chain)
	}
	if !changed {
		return
	}
	// A new foreground, or one that ran another program in its place,
	// is looked at anew once it has led a while.
	b.fgSince, b.detectTried = time.Now(), 0
	b.fgChain = nil
	for _, p := range chain {
		b.fgChain = append(b.fgChain, p.PID)
	}
}
