//go:build darwin || freebsd || linux || windows

package rex

import (
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"go.mitchellh.com/libghostty"
)

// Programs report their status with OSC 7501, the Program Status
// Protocol (revision 0.4). libghostty parses and checks each report; the
// block keeps the records, one per id, and sends program_status_changed
// and program_status_removed as Rex does.

// maxStatusRecords is how many records a terminal keeps, as in Rex.
const maxStatusRecords = 64

// statusRecord is a program status record, as program_status lists it.
type statusRecord struct {
	ID           string      `json:"id,omitempty" jsonschema:"The record's ID, parent and child parted by a slash as in build/test; left out for the root record, which takes the reports that give none."`
	State        string      `json:"state" jsonschema:"idle, working, done, blocked (waiting for the user) or error; take a state you do not know as idle."`
	Kind         string      `json:"kind,omitempty" jsonschema:"What a blocked program waits for: permission, question or auth (a credential); left out when it did not say. Take a kind you do not know as left out."`
	Progress     *uint8      `json:"progress,omitempty" jsonschema:"How far along, in percent; only a working or blocked record has one, when its program said."`
	App          string      `json:"app,omitempty" jsonschema:"The program's name, such as cargo, as it reported it."`
	EffectiveApp string      `json:"effective_app,omitempty" jsonschema:"app, or else the app of the nearest parent record that has one; left out when none in the chain has."`
	Title        string      `json:"title,omitempty" jsonschema:"A short label for the record, from the program: show it as plain text."`
	Msg          string      `json:"msg,omitempty" jsonschema:"One line saying what the record is doing, from the program: show it as plain text, shortened if need be."`
	UpdatedAt    time.Time   `json:"updated_at" jsonschema:"When the report arrived, by the server's clock."`
	Owner        *processRef `json:"owner,omitempty" jsonschema:"The terminal's foreground process as the report arrived; left out when the server cannot tell."`
	// n orders the reports: Windows's clock gives reports at once the
	// same updated_at.
	n uint64
}

type statusChanged struct {
	ID     string       `json:"id" jsonschema:"The record's ID; the root record's is the empty string."`
	Reason string       `json:"reason" jsonschema:"Why the record changed: report, so far; apply the record whatever the reason."`
	Record statusRecord `json:"record" jsonschema:"The whole new record, which replaces the old one."`
}

type statusRemoved struct {
	IDs    []string `json:"ids" jsonschema:"The IDs of the records removed, never none; the root record's is the empty string."`
	Reason string   `json:"reason" jsonschema:"Why: clear, child_exited, reset, prompt, foreground or evicted; remove them whatever the reason."`
}

type programStatusOut struct {
	Records []statusRecord `json:"records" jsonschema:"Every record, by ID: the root record first, each parent before its children; empty when no program reported."`
}

var statusStates = map[libghostty.ProgramStatusState]string{
	libghostty.ProgramStatusStateIdle: "idle", libghostty.ProgramStatusStateWorking: "working", libghostty.ProgramStatusStateDone: "done",
	libghostty.ProgramStatusStateBlocked: "blocked", libghostty.ProgramStatusStateError: "error",
}

var statusKinds = map[libghostty.ProgramStatusKind]string{
	libghostty.ProgramStatusKindPermission: "permission", libghostty.ProgramStatusKindQuestion: "question", libghostty.ProgramStatusKindAuth: "auth",
}

// reportStatus applies a report, under b.mu.
func (b *block) reportStatus(r libghostty.ProgramStatus) {
	if r.State == libghostty.ProgramStatusStateClear {
		ids := b.dropStatus(func(id string, _ *statusRecord) bool {
			return r.ID == "" || id == r.ID || strings.HasPrefix(id, r.ID+"/")
		})
		// A full reset clears every record just before its reset callback,
		// which tells the reason; anything else that follows tells it was a
		// program's clear.
		if r.ID == "" && len(ids) > 0 {
			b.evMu.Lock()
			b.clearing = ids
			b.evMu.Unlock()
		} else if len(ids) > 0 {
			b.send("program_status_removed", statusRemoved{IDs: ids, Reason: "clear"})
		}
		return
	}
	if b.status == nil {
		b.status = map[string]*statusRecord{}
	}
	b.reports++
	if _, ok := b.status[r.ID]; !ok && len(b.status) >= maxStatusRecords {
		oldest := ""
		for id, rec := range b.status {
			if o := b.status[oldest]; o == nil || rec.n < o.n {
				oldest = id
			}
		}
		delete(b.status, oldest)
		b.send("program_status_removed", statusRemoved{IDs: []string{oldest}, Reason: "evicted"})
	}
	rec := &statusRecord{ID: r.ID, State: statusStates[r.State], Kind: statusKinds[r.Kind], App: r.App,
		Title: r.Title, Msg: r.Message, UpdatedAt: time.Now(), Owner: b.foregroundRef(), n: b.reports}
	if r.Progress >= 0 {
		p := uint8(r.Progress)
		rec.Progress = &p
	}
	b.status[r.ID] = rec
	b.send("program_status_changed", statusChanged{ID: r.ID, Reason: "report", Record: b.withApp(rec)})
}

// withApp returns a copy of a record with its effective app, under b.mu.
func (b *block) withApp(rec *statusRecord) statusRecord {
	out := *rec
	for id := rec.ID; out.EffectiveApp == ""; {
		if r := b.status[id]; r != nil {
			out.EffectiveApp = r.App
		}
		if id == "" {
			break
		}
		i := strings.LastIndex(id, "/")
		id = id[:max(i, 0)]
	}
	return out
}

// dropStatus removes the records drop picks, under b.mu, and returns
// their IDs, sorted.
func (b *block) dropStatus(drop func(id string, rec *statusRecord) bool) []string {
	var ids []string
	for id, rec := range b.status {
		if drop(id, rec) {
			ids = append(ids, id)
			delete(b.status, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// endStatus removes the records of work that ended, working and
// blocked, as the program exits or a prompt starts, under b.mu.
func (b *block) endStatus(reason string) {
	if ids := b.dropStatus(func(_ string, rec *statusRecord) bool {
		return rec.State == "working" || rec.State == "blocked"
	}); len(ids) > 0 {
		b.send("program_status_removed", statusRemoved{IDs: ids, Reason: reason})
	}
}

// leftForeground removes the records of work whose program is no
// longer the foreground or one of its parents, as after Ctrl+C, under
// b.mu; chain is the foreground and its parents.
func (b *block) leftForeground(chain []processDesc) {
	if ids := b.dropStatus(func(_ string, rec *statusRecord) bool {
		return (rec.State == "working" || rec.State == "blocked") && rec.Owner != nil &&
			!slices.ContainsFunc(chain, func(p processDesc) bool { return p.PID == rec.Owner.PID && p.Name == rec.Owner.Name })
	}); len(ids) > 0 {
		b.send("program_status_removed", statusRemoved{IDs: ids, Reason: "foreground"})
	}
}

// flushClearing sends the removal of a clear of every record that no
// reset followed, under evMu.
func (b *block) flushClearing() {
	if b.clearing != nil {
		b.queue(blockEvt{"program_status_removed", statusRemoved{IDs: b.clearing, Reason: "clear"}})
		b.clearing = nil
	}
}

func (s *Server) terminalProgramStatus(_ *ctrl, b *block, _ struct{}) (programStatusOut, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := programStatusOut{Records: []statusRecord{}}
	for _, rec := range b.status {
		out.Records = append(out.Records, b.withApp(rec))
	}
	slices.SortFunc(out.Records, func(a, b statusRecord) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// datedRecord gives a record's updated_at the date-time format Rex's
// schema has, which its Go type cannot say.
func datedRecord(s *jsonschema.Schema) { s.Properties["updated_at"].Format = "date-time" }

func statusChangedSchema() *jsonschema.Schema {
	s := schemaOf[statusChanged]()
	datedRecord(s.Properties["record"])
	return s
}

func statusRemovedSchema() *jsonschema.Schema {
	s := schemaOf[statusRemoved]()
	s.Properties["ids"].Type, s.Properties["ids"].Types = "array", nil
	return s
}

func programStatusMethod() *blockMethod {
	m := bdef("program_status", "List the status programs in the terminal reported with OSC 7501, such as working or blocked.", (*Server).terminalProgramStatus)
	rs := m.output.Properties["records"]
	rs.Type, rs.Types = "array", nil
	datedRecord(rs.Items)
	return m
}
