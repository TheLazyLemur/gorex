// Package agentskill installs, reports and removes GoRex's skill and
// SessionStart and prompt hooks in the coding agents Rex's rex skill knows (Claude
// Code, Codex, OpenCode, Pi), in the same files and the same shapes as
// Rex's, so that either app's rex command keeps the other's install. The
// CLI's rex skill and the app's Install Rex for Agents both run it.
package agentskill

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// Env is where an install goes: the account's home, the working
// directory a project is found from, and how variables and programs are
// looked up.
type Env struct {
	Home, Dir string
	Getenv    func(string) string
	LookPath  func(string) (string, error)
}

// ThisAccount is the Env of the running process.
func ThisAccount() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return Env{}, err
	}
	return Env{Home: home, Dir: dir, Getenv: os.Getenv, LookPath: exec.LookPath}, nil
}

// agent is a coding agent: where it keeps its configuration, whether it
// reads the shared skill directory, and its hook file, when it runs
// command hooks.
type agent struct {
	id, name, program string
	// dir is the agent's configuration directory.
	dir func(e Env) string
	// ownSkill is set for an agent that reads its skill from its own
	// directory rather than the shared ~/.agents.
	ownSkill bool
	// projectDir holds an older copy of the skill in a project, as dir
	// holds one for the account.
	projectDir string
	// hookFile is the hook file in dir, and projectHookFile in a project;
	// none for an agent without command hooks.
	hookFile, projectHookFile string
	// noHooks and noProjectHooks say why an agent takes no hook, and
	// noWindowsHooks why setup installs none on Windows.
	noHooks, noProjectHooks, noWindowsHooks string
	// statusMessage and promptMessage are shown by the agent as the
	// SessionStart and the prompt hook run, when it shows one.
	statusMessage, promptMessage string
	// invocation is how the agent's user calls up a skill named rex.
	invocation string
	// shared is the subcommand that starts the agent as a background
	// process serving several panes, when it has one.
	shared string
}

// agents are the agents GoRex installs into, in Rex's order.
var agents = []*agent{
	{
		id: "claude", name: "Claude Code", program: "claude",
		dir:      func(e Env) string { return orHome(e, "CLAUDE_CONFIG_DIR", ".claude") },
		ownSkill: true, hookFile: "settings.json", projectHookFile: filepath.Join(".claude", "settings.local.json"),
		invocation: "/rex",
	},
	{
		id: "codex", name: "Codex", program: "codex",
		dir:        func(e Env) string { return orHome(e, "CODEX_HOME", ".codex") },
		projectDir: ".codex", hookFile: "hooks.json",
		noProjectHooks: "Codex runs a project's hooks only once the user trusts the project and each hook; set the hook up for the account instead",
		noWindowsHooks: "Codex can only run hooks through a shell, and on Windows Rex's hooks run without one",
		statusMessage:  "Reading the GoRex terminal's context",
		promptMessage:  "Checking which GoRex app is in use",
		invocation:     "$rex",
		shared:         "app-server",
	},
	{
		id: "opencode", name: "OpenCode", program: "opencode",
		dir: func(e Env) string {
			if d := e.Getenv("OPENCODE_CONFIG_DIR"); d != "" {
				return d
			}
			return filepath.Join(orHome(e, "XDG_CONFIG_HOME", ".config"), "opencode")
		},
		projectDir: ".opencode", noHooks: "OpenCode takes no command hooks",
	},
	{
		id: "pi", name: "Pi", program: "pi",
		dir:        func(e Env) string { return orHome(e, "PI_CODING_AGENT_DIR", filepath.Join(".pi", "agent")) },
		projectDir: ".pi", noHooks: "Pi takes no command hooks",
	},
}

// orHome is the directory variable names, else name in the home.
func orHome(e Env, variable, name string) string {
	if d := e.Getenv(variable); d != "" {
		return d
	}
	return filepath.Join(e.Home, name)
}

// lookup is the agent id names, in any case.
func lookup(id string) (*agent, error) {
	for _, a := range agents {
		if strings.EqualFold(a.id, id) {
			return a, nil
		}
	}
	return nil, fmt.Errorf("no agent is called %q: the agents are %s", id, strings.Join(IDs(), ", "))
}

// IDs are the agents' IDs, in Rex's order.
func IDs() []string {
	var ids []string
	for _, a := range agents {
		ids = append(ids, a.id)
	}
	return ids
}

// Name is the name of the agent id, or id itself when no agent has it.
func Name(id string) string {
	if a, err := lookup(id); err == nil {
		return a.name
	}
	return id
}

// detected reports whether the agent is on this machine: its program on
// PATH, or its configuration directory there.
func (a *agent) detected(e Env) bool {
	if _, err := e.LookPath(a.program); err == nil {
		return true
	}
	fi, err := os.Stat(a.dir(e))
	return err == nil && fi.IsDir()
}

// scope is where a plan installs: the account, or the project the
// working directory is in.
type scope struct {
	project bool
	// root is the home, or the project's top: the nearest directory
	// holding .git, else the working directory.
	root string
}

func scopeOf(e Env, project bool) scope {
	if !project {
		return scope{root: e.Home}
	}
	for d := e.Dir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return scope{project: true, root: d}
		}
		if d == filepath.Dir(d) {
			return scope{project: true, root: e.Dir}
		}
	}
}

func (s scope) String() string {
	if s.project {
		return "project"
	}
	return "user"
}

// skillPath is the directory the agent reads the rex skill from.
func (a *agent) skillPath(e Env, s scope) string {
	switch {
	case a.ownSkill && s.project:
		return filepath.Join(s.root, ".claude", "skills", "rex")
	case a.ownSkill:
		return filepath.Join(a.dir(e), "skills", "rex")
	}
	return filepath.Join(s.root, ".agents", "skills", "rex")
}

// oldSkillPath is where an older Rex put the agent's skill, which remove
// takes away too; none for an agent whose skill never moved.
func (a *agent) oldSkillPath(e Env, s scope) string {
	switch {
	case a.ownSkill:
		return ""
	case s.project:
		return filepath.Join(s.root, a.projectDir, "skills", "rex")
	}
	return filepath.Join(a.dir(e), "skills", "rex")
}

// setupPath is the hook file setup installs into, or why it installs
// none here: as hookPath, but on Windows, where a hook runs without a
// shell, none for an agent that needs one. Remove still looks for one.
func (a *agent) setupPath(e Env, s scope) (path, none string) {
	if runtime.GOOS == "windows" && a.noWindowsHooks != "" {
		return "", a.noWindowsHooks
	}
	return a.hookPath(e, s)
}

// hookPath is the agent's hook file, or why it has none here.
func (a *agent) hookPath(e Env, s scope) (path, none string) {
	switch {
	case a.noHooks != "":
		return "", a.noHooks
	case s.project && a.noProjectHooks != "":
		return "", a.noProjectHooks
	case s.project:
		return filepath.Join(s.root, a.projectHookFile), ""
	}
	return filepath.Join(a.dir(e), a.hookFile), ""
}

// interpreters are the programs, of any version, that run an agent from
// the script their first argument names, as Rex knows them.
var interpreters = []string{"node", "nodejs", "bun", "python", "ruby", "perl", "php"}

// sharedProcess reports whether a command line is the agent's shared
// background process: the agent's program, itself or a script an
// interpreter runs, given its shared subcommand first.
func (a *agent) sharedProcess(argv []string) bool {
	if a.shared == "" || len(argv) < 2 {
		return false
	}
	program := filepath.Base(argv[0])
	if runtime.GOOS == "windows" {
		// As Rex's there, where a program's file ends in .exe.
		program = strings.TrimSuffix(program, ".exe")
	}
	if program == a.program {
		return argv[1] == a.shared
	}
	name := strings.TrimRight(strings.TrimSuffix(strings.ToLower(filepath.Base(argv[0])), ".exe"), "0123456789.")
	return slices.Contains(interpreters, name) && len(argv) > 2 && filepath.Base(argv[1]) == a.program && argv[2] == a.shared
}
