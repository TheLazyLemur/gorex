//go:build darwin || linux || windows

package rex

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gorex/internal/programresume"
	"gorex/internal/rexlua"

	"github.com/google/jsonschema-go/jsonschema"
)

// Programs tell their terminal how to start them again after a restart
// with OSC 7577 reports, Rex's Program Resume Protocol, each signed with
// the token the terminal gave them in OSC7577_TOKEN. The block keeps a
// record of each process's last report, at most maxResumeRecords, and
// the server's trust rules, from its configuration, say which of them a
// restart may run without asking.

// maxResumeRecords is how many records a terminal keeps, as in Rex.
const maxResumeRecords = 8

// ownerGrace is how long a record outlives its process, so that a
// program that exits a moment before its terminal at logout still
// resumes.
const ownerGrace = 2 * time.Second

// resumeRecord is a record of a program's report.
type resumeRecord struct {
	owner      processRef
	program    string
	cwd        string
	reportedAt time.Time
	argv       []string
	launch     programresume.Launch
	// exited is when the server found the owner gone, zero while it runs.
	exited time.Time
}

// resumeOut is a record as program_resume_records lists it; the event
// leaves out the command, reported command and variables.
type resumeOut struct {
	Owner           processRef `json:"owner" jsonschema:"The process the record belongs to; its name is empty when it exited before the server read it."`
	Program         string     `json:"program" jsonschema:"The last element of the command's program, such as claude, to name the record by."`
	Cwd             string     `json:"cwd,omitempty" jsonschema:"The directory the command runs in; left out when unknown, when it starts where a new shell would."`
	ReportedAt      time.Time  `json:"reported_at" jsonschema:"The time the report gave."`
	Source          string     `json:"source,omitempty" jsonschema:"Where the record came from, left out when the program reported it; take a value you do not know as a record no report set."`
	Chosen          bool       `json:"chosen,omitempty" jsonschema:"Set on the one record a restart of the terminal would resume."`
	Trusted         bool       `json:"trusted,omitempty" jsonschema:"Set when a trust rule lets a restart run the command without asking."`
	Rule            string     `json:"rule,omitempty" jsonschema:"The rule that trusts the record, when it is trusted."`
	UntrustedReason string     `json:"untrusted_reason,omitempty" jsonschema:"Why the record is not trusted, when the server can tell; take a value you do not know as not trusted."`
	Command         []string   `json:"command,omitzero" jsonschema:"The command that starts the program again, the one a restart runs for a trusted record; it can hold a secret, so do not log it."`
	ReportedCommand []string   `json:"reported_command,omitempty" jsonschema:"The command the report gave, when it differs from command; it can hold a secret."`
	Env             []string   `json:"env,omitempty" jsonschema:"The variables a restart sets for a trusted record, as NAME=value sorted by name; a value can hold a secret."`
}

type resumeRecordsOut struct {
	Records []resumeOut `json:"records" jsonschema:"The terminal's records, newest report first; empty when it has none."`
}

type resumeChanged struct {
	Records []resumeOut `json:"records" jsonschema:"The whole list, without commands or variables: replace yours with it."`
	Reason  string      `json:"reason" jsonschema:"Why it changed: report, clear, rejected, owner_exited or rules_changed; replace the list whatever the reason."`
}

// ruleSet is the trust rules in force, from the configuration the
// server loaded last.
type ruleSet struct {
	rules      []programresume.Rule
	incomplete bool
}

// setResumeRules makes the rules of the configuration c the ones in
// force, and tells each terminal whose records it changes.
func (s *Server) setResumeRules(c *rexlua.Config) {
	set := &ruleSet{incomplete: c.Failed}
	for _, r := range c.ResumeRules {
		rule, err := programresume.ParseRule(r.Name, r.Rule)
		if err != nil {
			log.Printf("rex: resume rule %s: %v", r.Name, err)
			continue
		}
		set.rules = append(set.rules, rule)
	}
	s.rules.Store(set)
	for _, b := range s.blocks {
		b.mu.Lock()
		b.rulesChanged()
		b.mu.Unlock()
	}
}

// rulesOf are the rules the block's server has in force.
func (b *block) rulesOf() *ruleSet {
	if b.rules == nil {
		return &ruleSet{}
	}
	if set := b.rules.Load(); set != nil {
		return set
	}
	return &ruleSet{}
}

// scanResume finds the OSC 7577 reports in what the program printed,
// under b.mu, and applies them. A report may come in pieces.
func (b *block) scanResume(p []byte) {
	if b.token == "" {
		return
	}
	data := append(b.resumeTail, p...)
	b.resumeTail = nil
	for len(data) > 0 {
		if b.resumeSeq == nil {
			i := bytes.Index(data, []byte(programresume.Prefix))
			if i < 0 {
				// The start of a prefix may end this piece.
				for n := min(len(data), len(programresume.Prefix)-1); n > 0; n-- {
					if strings.HasPrefix(programresume.Prefix, string(data[len(data)-n:])) {
						b.resumeTail = append([]byte(nil), data[len(data)-n:]...)
						break
					}
				}
				return
			}
			b.resumeSeq, data = []byte{}, data[i+len(programresume.Prefix):]
			continue
		}
		seq := append(b.resumeSeq, data...)
		end, skip := len(seq), 0
		if i := bytes.IndexByte(seq, '\a'); i >= 0 {
			end, skip = i, 1
		}
		if i := bytes.Index(seq, []byte("\x1b\\")); i >= 0 && i < end {
			end, skip = i, 2
		}
		if skip == 0 {
			b.resumeSeq = seq
			if len(seq) > programresume.MaxSequence {
				b.resumeSeq = nil
			}
			return
		}
		b.resumeSeq = nil
		b.report(string(seq[:end]))
		data = seq[end+skip:]
	}
}

// report applies the body of a report, under b.mu.
func (b *block) report(body string) {
	r, err := programresume.Parse(body, b.token, time.Now())
	switch {
	case errors.Is(err, programresume.ErrIgnored):
		return
	case err != nil:
		if b.dropResume(func(rec *resumeRecord) bool { return rec.owner.PID == r.PID }) {
			b.resumeChanged("rejected")
		}
		return
	}
	i := slices.IndexFunc(b.resume, func(rec *resumeRecord) bool { return rec.owner.PID == r.PID })
	if i >= 0 && r.Time.Before(b.resume[i].reportedAt) {
		return
	}
	if r.Clear {
		if i >= 0 {
			b.resume = slices.Delete(b.resume, i, i+1)
			b.resumeChanged("clear")
		}
		return
	}
	owner, wrapped, ok := b.inTerminal(r.PID)
	if !ok {
		if i >= 0 {
			b.resume = slices.Delete(b.resume, i, i+1)
			b.resumeChanged("rejected")
		}
		return
	}
	rec := &resumeRecord{owner: processRef{PID: r.PID, Name: owner.name}, program: filepath.Base(r.Argv[0]), cwd: r.Cwd,
		reportedAt: r.Time, argv: r.Argv}
	if rec.cwd == "" {
		rec.cwd = owner.dir
	}
	rec.launch = programresume.Launch{Args: owner.args, Env: owner.env, Wrapped: wrapped, Names: launchNames(owner)}
	if i >= 0 {
		b.resume = slices.Delete(b.resume, i, i+1)
	} else if len(b.resume) >= maxResumeRecords {
		b.resume = b.resume[:len(b.resume)-1]
	}
	b.resume = slices.Insert(b.resume, 0, rec)
	b.resumeChanged("report")
}

// shells are the programs whose children are not wrapped: running the
// command alone leaves nothing of theirs out.
var shells = []string{"sh", "bash", "zsh", "fish", "nu", "dash", "ksh", "mksh", "tcsh", "csh", "login", "pwsh", "powershell", "cmd"}

// inTerminal finds the process pid in the terminal: it or one of its
// parents is the terminal's program. It reports the process, and whether
// its parent is a program other than a shell, which running its command
// alone would leave out.
func (b *block) inTerminal(pid int) (p procInfo, wrapped, ok bool) {
	child := b.p.pid()
	p = inspect(pid)
	for up, n := pid, 0; up > 1 && n < 64; n++ {
		if up == child {
			ok = true
			break
		}
		up = inspect(up).ppid
	}
	if !ok || pid == child {
		return p, false, ok
	}
	parent := inspect(p.ppid)
	return p, !slices.Contains(shells, strings.TrimPrefix(parent.programName(), "-")), true
}

// launchNames are the names a process goes by: its own, and the base of
// the path it was started by and of its first argument.
func launchNames(p procInfo) []string {
	names := []string{p.name, p.programName(), filepath.Base(p.invoked)}
	if len(p.args) > 0 {
		names = append(names, strings.TrimPrefix(filepath.Base(p.args[0]), "-"))
	}
	return names
}

// dropResume removes the records drop picks, under b.mu, and reports
// whether there were any.
func (b *block) dropResume(drop func(*resumeRecord) bool) bool {
	n := len(b.resume)
	b.resume = slices.DeleteFunc(b.resume, drop)
	return len(b.resume) != n
}

// resumeChanged sends program_resume_changed with the list as it is
// now, under b.mu.
func (b *block) resumeChanged(reason string) {
	list := b.resumeList(false)
	b.resumeSent = summaryKey(list)
	b.send("program_resume_changed", resumeChanged{Records: list, Reason: reason})
}

func summaryKey(list []resumeOut) string {
	k, _ := json.Marshal(list)
	return string(k)
}

// resumeList is the records as the method lists them, or as the event
// does, without commands, under b.mu.
func (b *block) resumeList(commands bool) []resumeOut {
	set := b.rulesOf()
	home, _ := os.UserHomeDir()
	out := []resumeOut{}
	chosen := b.pickResume()
	for _, rec := range b.resume {
		v := programresume.Judge(set.rules, rec.argv, rec.launch, rec.cwd, home, set.incomplete)
		o := resumeOut{Owner: rec.owner, Program: rec.program, Cwd: rec.cwd, ReportedAt: rec.reportedAt, Chosen: rec == chosen,
			Trusted: v.Trusted, Rule: v.Rule, UntrustedReason: v.Reason}
		if commands {
			o.Command = rec.argv
			if v.Trusted {
				o.Command, o.Env = v.Command, v.Env
				if !slices.Equal(v.Command, rec.argv) {
					o.ReportedCommand = rec.argv
				}
			}
		}
		out = append(out, o)
	}
	return out
}

// pickResume is the record a restart resumes, under b.mu: of those whose
// process has no running parent with a record of its own, the one of the
// foreground or one of its parents, else the newest.
func (b *block) pickResume() *resumeRecord {
	var left []*resumeRecord
	for _, rec := range b.resume {
		hidden := false
		for up, n := inspect(rec.owner.PID).ppid, 0; up > 1 && n < 64 && !hidden; up, n = inspect(up).ppid, n+1 {
			hidden = slices.ContainsFunc(b.resume, func(o *resumeRecord) bool { return o.owner.PID == up && o.exited.IsZero() })
		}
		if !hidden {
			left = append(left, rec)
		}
	}
	if len(left) == 0 {
		return nil
	}
	for _, rec := range left {
		if slices.Contains(b.fgChain, rec.owner.PID) {
			return rec
		}
	}
	return left[0]
}

// checkOwners marks the records whose process exited and removes those
// gone for longer than ownerGrace, under b.mu.
func (b *block) checkOwners() {
	now := time.Now()
	for _, rec := range b.resume {
		if rec.exited.IsZero() && (!processAlive(rec.owner.PID) || inspect(rec.owner.PID).zombie) {
			rec.exited = now
		}
	}
	if b.dropResume(func(rec *resumeRecord) bool { return !rec.exited.IsZero() && now.Sub(rec.exited) >= ownerGrace }) {
		b.resumeChanged("owner_exited")
	}
}

// rulesChanged tells the block's clients when new rules change a
// record's verdict, under b.mu.
func (b *block) rulesChanged() {
	if len(b.resume) > 0 && summaryKey(b.resumeList(false)) != b.resumeSent {
		b.resumeChanged("rules_changed")
	}
}

func (s *Server) terminalProgramResumeRecords(_ *ctrl, b *block, _ struct{}) (resumeRecordsOut, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return resumeRecordsOut{Records: b.resumeList(true)}, nil
}

// resumeRecordsMethod is program_resume_records, its times date-times
// and its arrays never null, as Rex's schema has them.
func resumeRecordsMethod() *blockMethod {
	m := bdef("program_resume_records", "List the commands programs in the terminal reported with OSC 7577 to start them again after a restart; the one a restart would use is chosen. Commands and variables can hold secrets.", (*Server).terminalProgramResumeRecords)
	resumeSchema(m.output)
	items := m.output.Properties["records"].Items
	items.Required = append(items.Required, "command")
	return m
}

// resumeChangedSchema is program_resume_changed's, whose records have
// no commands or variables.
func resumeChangedSchema() *jsonschema.Schema {
	s := schemaOf[resumeChanged]()
	resumeSchema(s)
	for _, name := range []string{"command", "reported_command", "env"} {
		delete(s.Properties["records"].Items.Properties, name)
	}
	return s
}

// resumeSchema gives a list of records Rex's schema.
func resumeSchema(s *jsonschema.Schema) {
	rs := s.Properties["records"]
	rs.Type, rs.Types = "array", nil
	rs.Items.Properties["reported_at"].Format = "date-time"
	for _, name := range []string{"command", "reported_command", "env"} {
		if p := rs.Items.Properties[name]; p != nil {
			p.Type, p.Types = "array", nil
		}
	}
}

// resumeToSave is the block's chosen record when a trust rule lets a
// restart run it, as the saved sessions keep it.
func (b *block) resumeToSave() *savedResume {
	b.mu.Lock()
	defer b.mu.Unlock()
	chosen := b.pickResume()
	if chosen == nil {
		return nil
	}
	set := b.rulesOf()
	home, _ := os.UserHomeDir()
	v := programresume.Judge(set.rules, chosen.argv, chosen.launch, chosen.cwd, home, set.incomplete)
	if !v.Trusted {
		return nil
	}
	return &savedResume{Program: chosen.program, Rule: v.Rule, Command: v.Command, Cwd: chosen.cwd, Env: v.Env}
}
