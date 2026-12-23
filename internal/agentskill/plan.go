package agentskill

import (
	"os"
	"slices"
)

// An item's states, as rex skill status reports them.
const (
	Current     = "current"
	Outdated    = "outdated"
	Missing     = "missing"
	Foreign     = "foreign"
	Unreadable  = "unreadable"
	Unsupported = "unsupported"
)

// A step's changes, as rex skill setup and remove report them.
const (
	Created   = "created"
	Updated   = "updated"
	Unchanged = "unchanged"
	Replaced  = "replaced"
	Conflict  = "conflict"
	Removed   = "removed"
	Absent    = "absent"
	Kept      = "kept"
	Skipped   = "skipped"
	Failed    = "failed"
)

// The kinds of item.
const (
	Skill = "skill"
	Hook  = "hook"
)

// Item is a skill or hook of an agent and its state.
type Item struct {
	Kind  string `json:"kind"`
	Path  string `json:"path,omitempty"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// AgentStatus is what an agent has installed.
type AgentStatus struct {
	ID       string `json:"id"`
	Detected bool   `json:"detected"`
	// SessionNaming is what the installed skill tells the agent, when it
	// is current.
	SessionNaming *bool  `json:"session_naming,omitempty"`
	Items         []Item `json:"items"`
}

// Status is rex skill status's report.
type Status struct {
	Scope     string        `json:"scope"`
	Harnesses []AgentStatus `json:"harnesses"`
}

// Step is a change a plan makes, or would, to one path, for the agents
// that read it.
type Step struct {
	Harnesses []string `json:"harnesses"`
	Kind      string   `json:"kind"`
	Path      string   `json:"path,omitempty"`
	Change    string   `json:"change"`
	Reason    string   `json:"reason,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Result is what rex skill setup or remove did, or would do.
type Result struct {
	DryRun bool   `json:"dry_run"`
	Action string `json:"action"`
	Scope  string `json:"scope"`
	Steps  []Step `json:"steps"`
}

// Options are setup's and remove's.
type Options struct {
	// Agents are the agents' IDs to act on; none for those found, or, for
	// remove, every one.
	Agents        []string
	Project       bool
	DryRun, Force bool
	SessionNaming *bool
}

// Report reports, for every agent, whether it is on this machine and
// what of the skill and hook it has.
func Report(e Env, project bool) Status {
	s := scopeOf(e, project)
	st := Status{Scope: s.String()}
	namingOf := namings(e, s, nil)
	for _, a := range agents {
		as := AgentStatus{ID: a.id, Detected: a.detected(e)}
		p := a.skillPath(e, s)
		state, naming, err := skillState(p)
		if state == Current {
			as.SessionNaming = naming
		}
		as.Items = append(as.Items, item(Skill, p, state, err))
		// An older copy is listed when it is one setup installed.
		if old := a.oldSkillPath(e, s); old != "" {
			if state, _, _ := skillState(old); state == Current || state == Outdated {
				as.Items = append(as.Items, item(Skill, old, state, nil))
			}
		}
		as.Items = append(as.Items, hookItems(e, s, a, namingOf[a.id])...)
		st.Harnesses = append(st.Harnesses, as)
	}
	return st
}

func item(kind, path, state string, err error) Item {
	it := Item{Kind: kind, Path: path, State: state}
	if err != nil {
		it.Error = err.Error()
	}
	return it
}

// hookItems are the items of a's hooks, one for each kind.
func hookItems(e Env, s scope, a *agent, naming bool) []Item {
	path, none := a.setupPath(e, s)
	var items []Item
	var d *hookDoc
	var err error
	if none == "" {
		d, err = readHooks(path)
	}
	for _, k := range hookKinds {
		switch {
		case none != "":
			items = append(items, Item{Kind: Hook, State: Unsupported})
		case err != nil:
			items = append(items, item(Hook, path, Unreadable, err))
		default:
			items = append(items, Item{Kind: Hook, Path: path, State: d.state(k, a, naming)})
		}
	}
	return items
}

// Setup installs the skill and hook into the agents o names, else those
// found, else the skill alone into the shared directory.
func Setup(e Env, o Options) (Result, error) {
	targets, err := chosen(e, o.Agents, true)
	if err != nil {
		return Result{}, err
	}
	s := scopeOf(e, o.Project)
	r := Result{DryRun: o.DryRun, Action: "install", Scope: s.String()}
	hooks := len(targets) > 0
	if !hooks {
		for _, a := range agents {
			if !a.ownSkill {
				targets = append(targets, a)
			}
		}
	}
	naming := namings(e, s, o.SessionNaming)
	for _, st := range skillSteps(e, s, targets) {
		on := naming[st.Harnesses[0]]
		state, _, err := skillState(st.Path)
		switch {
		case state == Missing:
			st.Change = Created
		case state == Unreadable:
			st.Change, st.Error = Failed, err.Error()
		case state == Foreign && !o.Force:
			st.Change = Conflict
		case state == Foreign:
			st.Change = Replaced
		case stub(on) == read(skillFile(st.Path)):
			st.Change = Unchanged
		default:
			st.Change = Updated
		}
		if !o.DryRun && slices.Contains([]string{Created, Replaced, Updated}, st.Change) {
			if err := writeSkill(st.Path, on); err != nil {
				st.Change, st.Error = Failed, err.Error()
			}
		}
		r.Steps = append(r.Steps, st)
	}
	for _, a := range targets {
		if !hooks {
			break
		}
		steps := make([]Step, len(hookKinds))
		path, none := a.setupPath(e, s)
		var d *hookDoc
		var err error
		if none == "" {
			d, err = readHooks(path)
		}
		for i, k := range hookKinds {
			steps[i] = Step{Harnesses: []string{a.id}, Kind: Hook, Path: path}
			switch {
			case none != "":
				steps[i].Change, steps[i].Reason = Skipped, none
			case err == nil:
				steps[i].Change, err = d.install(k, a, naming[a.id])
			}
		}
		if err == nil && none == "" && !o.DryRun && slices.ContainsFunc(steps, func(st Step) bool { return st.Change != Unchanged }) {
			err = d.write()
		}
		for i := range steps {
			if err != nil {
				steps[i].Change, steps[i].Error = Failed, err.Error()
			}
		}
		r.Steps = append(r.Steps, steps...)
	}
	return r, nil
}

// Remove takes away the skill, older copies of it, and the hook from the
// agents o names, else from every agent.
func Remove(e Env, o Options) (Result, error) {
	targets, err := chosen(e, o.Agents, false)
	if err != nil {
		return Result{}, err
	}
	s := scopeOf(e, o.Project)
	r := Result{DryRun: o.DryRun, Action: "remove", Scope: s.String()}
	steps := skillSteps(e, s, targets)
	for _, a := range targets {
		if old := a.oldSkillPath(e, s); old != "" {
			steps = append(steps, Step{Harnesses: []string{a.id}, Kind: Skill, Path: old})
		}
	}
	for _, st := range steps {
		state, _, err := skillState(st.Path)
		switch state {
		case Missing:
			st.Change = Absent
		case Unreadable:
			st.Change, st.Error = Failed, err.Error()
		case Foreign:
			st.Change = Kept
		default:
			st.Change = Removed
			if !o.DryRun {
				if err := removeSkill(st.Path); err != nil {
					st.Change, st.Error = Failed, err.Error()
				}
			}
		}
		r.Steps = append(r.Steps, st)
	}
	for _, a := range targets {
		steps := make([]Step, len(hookKinds))
		path, none := a.hookPath(e, s)
		var d *hookDoc
		var err error
		if none == "" {
			d, err = readHooks(path)
		}
		found := false
		for i, k := range hookKinds {
			steps[i] = Step{Harnesses: []string{a.id}, Kind: Hook, Path: path, Change: Absent}
			switch {
			case none != "":
				steps[i].Change, steps[i].Reason = Skipped, none
			case err == nil && len(d.owned[k]) > 0:
				steps[i].Change, found = Removed, true
			}
		}
		if found {
			if err = d.uninstall(); err == nil && !o.DryRun {
				err = d.write()
			}
		}
		for i := range steps {
			if err != nil {
				steps[i].Change, steps[i].Error = Failed, err.Error()
			}
		}
		r.Steps = append(r.Steps, steps...)
	}
	return r, nil
}

// chosen are the agents ids names, once each, in their order; with none,
// those found, when found, else every agent.
func chosen(e Env, ids []string, found bool) ([]*agent, error) {
	var out []*agent
	for _, id := range ids {
		a, err := lookup(id)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(ids) > 0 || !found {
		if len(ids) == 0 {
			out = agents
		}
		return out, nil
	}
	for _, a := range agents {
		if a.detected(e) {
			out = append(out, a)
		}
	}
	return out, nil
}

// skillSteps are the steps for the skill directories of targets, one for
// each, shared by the agents that read it.
func skillSteps(e Env, s scope, targets []*agent) []Step {
	var steps []Step
	for _, a := range targets {
		p := a.skillPath(e, s)
		if i := slices.IndexFunc(steps, func(st Step) bool { return st.Path == p }); i >= 0 {
			steps[i].Harnesses = append(steps[i].Harnesses, a.id)
			continue
		}
		steps = append(steps, Step{Harnesses: []string{a.id}, Kind: Skill, Path: p})
	}
	return steps
}

// namings is whether each agent is to name the session: as set, else as
// the skill setup installed, by this rex or another, tells it, else as
// every agent set up agrees, else not. A hook alone, as an older setup
// left, decides nothing.
func namings(e Env, s scope, set *bool) map[string]bool {
	known := map[string]bool{}
	for _, a := range agents {
		if _, on, _ := skillState(a.skillPath(e, s)); on != nil {
			known[a.id] = *on
		}
	}
	agreed := false
	for _, on := range known {
		agreed = on
	}
	for _, on := range known {
		if on != agreed {
			agreed = false
		}
	}
	out := map[string]bool{}
	for _, a := range agents {
		on, ok := known[a.id]
		switch {
		case set != nil:
			on = *set
		case !ok:
			on = agreed
		}
		out[a.id] = on
	}
	return out
}

// read is the text of the file at path, or nothing.
func read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}
