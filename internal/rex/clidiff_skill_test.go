//go:build darwin || freebsd || linux || windows

package rex

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// skillAgents are the programs rex skill looks for on PATH. A case puts
// stand-ins for them, which run nothing, in its home's bin; PATH holds
// that and the system's directories alone, so no agent of this account's
// is ever found, let alone started.
var skillAgents = []string{"claude", "codex", "opencode", "pi"}

// skillCases are unit 5.3's cases for rex skill and the commands the
// files it installs run, each CLI in homes of its own. What each leaves
// behind is compared as agents and either CLI read it: every file and
// directory with its mode, a skill by its frontmatter, marker and command,
// a hook file whole, but for the words an agent shows as the hook runs.
func skillCases() []cliCase {
	var home string
	fresh := func(programs ...string) func(*testing.T, *Client) {
		return func(t *testing.T, _ *Client) {
			dir, err := filepath.EvalSymlinks(testDir(t))
			if err != nil {
				t.Fatal(err)
			}
			home = dir
			for _, p := range programs {
				writeMode(t, filepath.Join(home, "bin", p), "#!/bin/sh\nexit 1\n", 0o755)
			}
		}
	}
	path := func() string { return filepath.Join(home, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin" }
	in := func(more ...func() string) func() []string {
		return func() []string {
			env := []string{"HOME=" + home, "PATH=" + path()}
			for _, m := range more {
				env = append(env, m())
			}
			return env
		}
	}
	at := func(name, value string) func() string {
		return func() string { return name + "=" + strings.ReplaceAll(value, "<home>", home) }
	}
	write := func(files ...string) func(*testing.T, *Client) {
		return func(t *testing.T, _ *Client) {
			for i := 0; i < len(files); i += 2 {
				writeMode(t, filepath.Join(home, files[i]), files[i+1], 0o644)
			}
		}
	}
	link := func(name, target string) func(*testing.T, *Client) {
		return func(t *testing.T, _ *Client) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(home, target), filepath.Join(home, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	both := func(fs ...func(*testing.T, *Client)) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			for _, f := range fs {
				f(t, c)
			}
		}
	}
	left := func(*testing.T, *Client) string { return agentFiles(home) }
	all := skillAgents
	words := skillWords
	return []cliCase{
		// No agent here: the shared skill alone.
		{args: []string{"skill", "status"}, setup: fresh(), env: in(), prose: words},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup", "--dry-run"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--dry-run"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "remove"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status"}, env: in(), prose: words},

		// Every agent: install, again, session naming either way, an
		// edited skill, someone else's, --force, and removal.
		{args: []string{"skill", "status"}, setup: fresh(all...), env: in(), prose: words},
		{args: []string{"skill", "setup", "--dry-run"}, env: in(), prose: words},
		{args: []string{"skill", "setup"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status"}, env: in(), prose: words},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup", "--session-naming"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--session-naming=false", "--json"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status"}, before: appendTo(&home, ".agents/skills/rex/SKILL.md", "\nmore\n"), env: in(), prose: words},
		{args: []string{"skill", "setup"}, before: write(".claude/skills/rex/SKILL.md", "---\nname: rex\ndescription: mine\n---\nmine\n", ".claude/skills/rex/extra.txt", "extra\n"), env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup", "--force", "--json"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--agent", "claude"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status"}, env: in(), prose: words},
		{args: []string{"skill", "remove"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--json"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},

		// An agent set up with session naming, and one found later.
		{args: []string{"skill", "setup", "--session-naming"}, setup: fresh("claude"), env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--json"}, before: func(t *testing.T, _ *Client) {
			writeMode(t, filepath.Join(home, "bin", "codex"), "#!/bin/sh\nexit 1\n", 0o755)
		}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, env: in(), prose: words},

		// Agents found by their directories.
		{args: []string{"skill", "status"}, setup: fresh(), before: write(".claude/x", "", ".codex/x", "", ".config/opencode/x", "", ".pi/x", ""), env: in(), prose: words},
		{args: []string{"skill", "setup", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "status"}, setup: fresh(), before: write(".pi/agent/x", ""), env: in(), prose: words},
		{args: []string{"skill", "status"}, setup: fresh(), before: write(".claude/skills/x", "", ".agents/x", ""), env: in(), prose: words},

		// The agents' variables.
		{args: []string{"skill", "status", "--json"}, setup: fresh(all...), env: in(at("CLAUDE_CONFIG_DIR", "<home>/cfg/claude"), at("CODEX_HOME", "<home>/cfg/codex"), at("OPENCODE_CONFIG_DIR", "<home>/cfg/opencode"), at("PI_CODING_AGENT_DIR", "<home>/cfg/pi")), prose: words},
		{args: []string{"skill", "setup"}, env: in(at("CLAUDE_CONFIG_DIR", "<home>/cfg/claude"), at("CODEX_HOME", "<home>/cfg/codex"), at("OPENCODE_CONFIG_DIR", "<home>/cfg/opencode"), at("PI_CODING_AGENT_DIR", "<home>/cfg/pi")), prose: words, check: left},
		{args: []string{"skill", "remove", "--dry-run", "--json"}, env: in(at("CLAUDE_CONFIG_DIR", "<home>/cfg/claude"), at("CODEX_HOME", "<home>/cfg/codex"), at("OPENCODE_CONFIG_DIR", "<home>/cfg/opencode"), at("PI_CODING_AGENT_DIR", "<home>/cfg/pi")), prose: words},
		{args: []string{"skill", "remove", "--dry-run", "--json"}, env: in(at("XDG_CONFIG_HOME", "<home>/cfg/xdg")), prose: words},

		// A project: its top found from below, or none, and older copies.
		{args: []string{"skill", "status", "--project", "--json"}, setup: fresh(all...), before: write("proj/.git/HEAD", "", "proj/sub/x", "", "nogit/x", ""), env: in(at("PWD", "<home>/proj/sub")), prose: words},
		{args: []string{"skill", "status", "--project"}, env: in(at("PWD", "<home>/proj/sub")), prose: words},
		{args: []string{"skill", "setup", "--project", "--dry-run"}, env: in(at("PWD", "<home>/proj/sub")), prose: words},
		{args: []string{"skill", "setup", "--project"}, env: in(at("PWD", "<home>/proj/sub")), prose: words, check: left},
		{args: []string{"skill", "status", "--project"}, env: in(at("PWD", "<home>/proj/sub")), prose: words},
		{args: []string{"skill", "remove", "--project", "--dry-run", "--json"}, env: in(at("PWD", "<home>/proj/sub")), prose: words},
		{args: []string{"skill", "remove", "--project"}, env: in(at("PWD", "<home>/proj/sub")), prose: words, check: left},
		{args: []string{"skill", "status", "--project", "--json"}, env: in(at("PWD", "<home>/nogit")), prose: words},
		{args: []string{"skill", "setup", "--project", "--dry-run", "--json"}, env: in(at("PWD", "<home>/nogit")), prose: words},
		{args: []string{"skill", "remove", "--project", "--dry-run", "--json"}, before: write("wt/.git", "gitdir: elsewhere\n", "wt/a/x", "", "wt/.codex/skills/rex/SKILL.md", skillMarked, "wt/.claude/settings.json", `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"rex __internal session-start --agent claude"}]}]}}`), env: in(at("PWD", "<home>/wt/a")), prose: words},
		{args: []string{"skill", "status", "--project", "--json"}, env: in(at("PWD", "<home>/wt/a")), prose: words},
		{args: []string{"skill", "setup", "--project", "--agent", "pi", "--json"}, env: in(at("PWD", "<home>/wt/a")), prose: words, check: left},

		// Settings an agent already has, laid out every way.
		{args: []string{"skill", "status"}, setup: fresh(all...), before: write(".claude/settings.json", fourSpaces), env: in(), prose: words},
		{args: []string{"skill", "setup", "--agent", "claude"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--agent", "claude"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--agent", "claude"}, before: write(".claude/settings.json", jsoncTabs), env: in(), prose: words, check: left},
		{args: []string{"skill", "status"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--agent", "claude"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--agent", "claude"}, before: write(".claude/settings.json", jsoncSpaces), env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--agent", "claude"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--agent", "codex"}, before: write(".codex/hooks.json", `{"hooks":{"Stop":[]},"x":1}`), env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--agent", "codex"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--agent", "codex"}, before: write(".codex/hooks.json", "{\n\t\"a\": [1, {\"b\": 2}]\n}\n"), env: in(), prose: words, check: left},
		{args: []string{"skill", "setup", "--agent", "claude", "--agent", "codex"}, setup: fresh(all...), before: both(write("dot/claude.json", "{\n  \"a\": 1\n}\n", "dot/skills/x", ""), link(".claude/settings.json", "dot/claude.json"), link(".agents", "dot/skills")), env: in(), prose: words, check: left},
		{args: []string{"skill", "remove"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, setup: fresh(all...), before: write(".claude/settings.json", "{ not json", ".codex/hooks.json", "[]"), env: in(), prose: words},
		{args: []string{"skill", "setup", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "setup"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "remove", "--json"}, env: in(), prose: words, check: left},
		{args: []string{"skill", "status", "--json"}, setup: fresh(all...), before: write(".agents/skills/rex", "a file\n", ".claude/skills/rex/x", ""), env: in(), prose: words},
		{args: []string{"skill", "setup", "--dry-run", "--json"}, env: in(), prose: words},

		// Which skill is setup's: by its marker alone.
		{args: []string{"skill", "status", "--json"}, setup: fresh(all...), before: write(".claude/skills/rex/SKILL.md", "---\nname: rex\nmetadata:\n  rex-stub: \"2\"\n---\nmine\n", ".agents/skills/rex/SKILL.md", skillMarked, ".codex/skills/rex/SKILL.md", "---\nname: rex\nmetadata:\n  rex-stub: \"1\"\n---\nold\n", ".pi/agent/skills/rex/SKILL.md", skillMarked), env: in(), prose: words},
		{args: []string{"skill", "status"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "remove"}, env: in(), prose: words, check: left},

		// Flags and commands.
		{args: []string{"skill", "setup", "--agent", "bogus"}, setup: fresh(), env: in()},
		{args: []string{"skill", "setup", "--agent", "claude,codex", "--dry-run"}, env: in()},
		{args: []string{"skill", "setup", "--agent", "Claude", "--dry-run"}, env: in(), prose: words},
		{args: []string{"skill", "setup", "--agent", "codex", "--agent", "claude", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--agent", "pi", "--agent", "pi", "--dry-run", "--json"}, env: in(), prose: words},
		{args: []string{"skill", "remove", "--agent", "claude"}, env: in(), prose: words},
		{args: []string{"skill", "status", "extra"}, env: in()},
		{args: []string{"skill", "status", "--agent", "claude"}, env: in()},
		{args: []string{"skill", "bogus"}, env: in()},
		{args: []string{"skill", "show", "extra"}, env: in()},
		{args: []string{"skill"}, env: in(), exitOnly: true},
		{args: []string{"skill", "show"}, env: in(), exitOnly: true},
		{args: []string{"skill", "setup", "--help"}, env: in(), exitOnly: true},
		{args: []string{"__internal", "skill"}, env: in(), exitOnly: true},
		{args: []string{"__internal", "skill", "--feature-session-naming=false"}, env: in(), exitOnly: true},
		{args: []string{"__internal", "bogus"}, env: in()},
		{args: []string{"__internal"}, env: in()},

		// The SessionStart hook, in a terminal and out of one.
		{args: []string{"__internal", "session-start", "--agent", "claude"}, env: in(), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "claude"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "codex"}, env: in(at("REX_BLOCK", "block:"+noID)), stdin: `{"session_id":"s","hook_event_name":"SessionStart","source":"startup"}`, prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "opencode"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "claude", "--feature-session-naming=false"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "bogus"}, env: in(at("REX_BLOCK", "block:"+noID), at("REX_SESSION", "x")), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "claude"}, env: in(at("REX_BLOCK", "block:\x1b]0;x\x07")), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent"}, env: in(at("REX_BLOCK", "block:"+noID))},

		// The hook over a skill setup installed for another session naming,
		// the same, and one edited since.
		{args: []string{"skill", "setup", "--agent", "claude", "--session-naming=false"}, env: in(), prose: words, check: left},
		{args: []string{"__internal", "session-start", "--agent", "claude"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "claude", "--feature-session-naming=false"}, env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
		{args: []string{"__internal", "session-start", "--agent", "claude", "--feature-session-naming=false"}, before: appendTo(&home, ".claude/skills/rex/SKILL.md", "\nmore\n"), env: in(at("REX_BLOCK", "block:"+noID)), prose: hookShape},
	}
}

// skillMarked is a skill setup installed, as an older one wrote it.
const skillMarked = "---\nname: rex\n---\n<!-- Installed by \"rex skill setup\". Remove it with \"rex skill remove\". -->\n\nRun `rex __internal skill` and follow it.\n"

// fourSpaces, jsoncTabs and jsoncSpaces are settings files with other
// hooks and settings, and an older setup's hook.
const (
	fourSpaces = `{
    "model": "opus",
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [ { "type": "command", "command": "echo pre" } ]
            }
        ],
        "SessionStart": [
            { "hooks": [ { "type": "command", "command": "echo other" } ] },
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "/bin/sh -c 'rex __internal session-start --agent claude 2>/dev/null || true'",
                        "timeout": 5
                    }
                ]
            }
        ]
    },
    "zeta": [1, 2.50, "x"]
}
`
	jsoncTabs   = "{\n\t// mine\n\t\"model\": \"opus\", // trailing\n\t\"list\": [1, 2,],\n\t\"hooks\": {\n\t\t\"SessionStart\": [\n\t\t\t{\"hooks\": [{\"type\": \"command\", \"command\": \"echo a\"}, {\"type\": \"command\", \"command\": \"/bin/sh -c 'rex __internal session-start --agent claude 2>/dev/null || true'\", \"timeout\": 9}]},\n\t\t\t{\"hooks\": [{\"type\": \"command\", \"command\": \"rex __internal session-start --agent claude\"}]},\n\t\t],\n\t},\n}\n"
	jsoncSpaces = "{\n  /* block */\n  \"permissions\": {\"allow\": [\"Bash(ls)\"]},\n}\n"
)

// writeMode writes text to path, its directories made, with mode.
func writeMode(t *testing.T, path, text string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// appendTo adds text to the file name in the home *home holds.
func appendTo(home *string, name, text string) func(*testing.T, *Client) {
	return func(t *testing.T, _ *Client) {
		f, err := os.OpenFile(filepath.Join(*home, name), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	// skillRowParts is a row of rex skill's: its kind and state or change,
	// and its path or the words that say why.
	skillRowParts = regexp.MustCompile(`^(  \S+ +(\S+) *)(.*)$`)
	// skillWordsJSON is a reason or error in rex skill's JSON.
	skillWordsJSON = regexp.MustCompile(`("(?:reason|error)": )"(?:[^"\\]|\\.)*"`)
	// hookVariable is a terminal variable the hook gives as data.
	hookVariable = regexp.MustCompile(`^REX_[A-Z_]+=`)
	// statusMessage is what an agent shows as the hook runs.
	statusMessage = regexp.MustCompile(`("statusMessage": *)"(?:[^"\\]|\\.)*"`)
)

// skillWords is rex skill's output without what each CLI says in its own
// words: of text, the agents' names and the rows under them, each row's
// reason or error left out, the notes after them dropped; of JSON, the
// reasons and errors.
func skillWords(out string) string {
	if strings.HasPrefix(out, "{") {
		return skillWordsJSON.ReplaceAllString(out, `${1}"<words>"`)
	}
	lines := strings.Split(out, "\n")
	var kept []string
	for i, l := range lines {
		switch m := skillRowParts.FindStringSubmatch(l); {
		case m != nil && (m[2] == "failed" || m[2] == "skipped"):
			kept = append(kept, m[1]+"<words>")
		case m != nil:
			kept = append(kept, l)
		case i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  "):
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

// hookShape is what the SessionStart hook tells an agent that it reads as
// data: the terminal's variables, which invocation of the skill it names,
// whether it asks for the session to be named, and whether it says the
// setup is out of date.
func hookShape(out string) string {
	var kept []string
	for _, l := range strings.Split(out, "\n") {
		if hookVariable.MatchString(l) || strings.HasPrefix(l, "```") {
			kept = append(kept, l)
		}
	}
	for _, w := range []string{"(/rex)", "($rex)", "`rex session rename", "`rex skill setup`"} {
		kept = append(kept, fmt.Sprintf("%s: %v", w, strings.Contains(out, w)))
	}
	return strings.Join(kept, "\n")
}

// agentFiles is what a home holds that rex skill wrote or read, as agents
// and the CLIs read it: each directory, file and link with its mode, a
// skill setup installed by its frontmatter, marker and command, any other
// file whole, hook files' status messages aside.
func agentFiles(home string) string {
	var b strings.Builder
	filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(home, p)
		switch {
		case err != nil:
			fmt.Fprintf(&b, "%s: %v\n", rel, err)
			return nil
		case rel == "bin":
			return filepath.SkipDir
		}
		fi, _ := os.Lstat(p)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			fmt.Fprintf(&b, "%s -> %s\n", rel, strings.ReplaceAll(target, home, "<home>"))
		case d.IsDir():
			fmt.Fprintf(&b, "%s/ %v\n", rel, fi.Mode().Perm())
		default:
			data, _ := os.ReadFile(p)
			fmt.Fprintf(&b, "%s %v\n%s\n", rel, fi.Mode().Perm(), agentFileText(filepath.Base(p), string(data)))
		}
		return nil
	})
	return b.String()
}

// agentFileText is a file as agentFiles compares it: whole, a skill
// setup installed too, which both apps read, but for the words of a hook
// file's status message.
func agentFileText(name, text string) string {
	if strings.HasSuffix(name, ".json") {
		return statusMessage.ReplaceAllString(text, `${1}"<words>"`)
	}
	return text
}

// TestSkillInstallsAgree checks that each CLI's rex skill status calls
// what the other's setup installed current, the session named or not, so
// that neither app, nor an agent the hook tells, runs setup again.
func TestSkillInstallsAgree(t *testing.T) {
	// given
	// ... homes with every agent, each set up by one CLI
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	bins := map[string]string{"Rex's": rexBin, "GoRex's": gorexCLIBin(t)}
	sock := filepath.Join(testDir(t), "server.sock")
	envs := map[string][]string{}
	for name, bin := range bins {
		for _, naming := range []string{"--session-naming", "--session-naming=false"} {
			home, err := filepath.EvalSymlinks(testDir(t))
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range skillAgents {
				writeMode(t, filepath.Join(home, "bin", p), "#!/bin/sh\nexit 1\n", 0o755)
			}
			env := []string{"HOME=" + home, "PATH=" + filepath.Join(home, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin"}
			if _, stderr, err := guardedCLI(t, bin, sock, env, "", "skill", "setup", naming); err != nil {
				t.Fatalf("%s rex skill setup %s: %v\n%s", name, naming, err, stderr)
			}
			envs[name+" setup "+naming] = env
		}
	}

	// when
	// ... each CLI tells each home's status
	statuses := map[string]string{}
	for setup, env := range envs {
		for name, bin := range bins {
			out, stderr, err := guardedCLI(t, bin, sock, env, "", "skill", "status")
			statuses[setup+", "+name+" status"] = fmt.Sprint(out, stderr, err)
		}
	}

	// then
	// ... none calls a skill or hook outdated or missing
	for which, status := range statuses {
		if strings.Contains(status, "outdated") || strings.Contains(status, "missing") || !strings.HasSuffix(status, "<nil>") {
			t.Errorf("%s:\n%s", which, status)
		}
	}
}

// TestHookUnderSharedProcess checks that each CLI's SessionStart hook,
// run by Codex's app-server, a background process that serves several
// panes, names no pane, as Rex's does.
func TestHookUnderSharedProcess(t *testing.T) {
	// given
	// ... the resumer as codex app-server, which runs each CLI's hook as
	// an agent runs its SessionStart hook
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	sock := filepath.Join(testDir(t), "server.sock")
	home, err := filepath.EvalSymlinks(testDir(t))
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "REX_BLOCK=block:" + noID}
	codex := filepath.Join(resumer(t), "codex")
	underAppServer := func(bin string) string {
		cmd := guardedCmd(t, bin, sock, env, "__internal", "session-start", "--agent", "codex")
		var hook []string
		for _, a := range cmd.Args {
			hook = append(hook, ShellQuoted(a))
		}
		cmd.Path, cmd.Args = codex, []string{codex, "app-server"}
		cmd.Env = append(cmd.Env, "HOOK="+strings.Join(hook, " "))
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := finish(t, cmd, cmd.Args, nil); err != nil {
			t.Fatalf("%s under codex app-server: %v", bin, err)
		}
		return out.String()
	}

	// when
	// ... each CLI's hook runs for Codex under it
	rexs, gorexs := underAppServer(rexBin), underAppServer(gorexCLIBin(t))

	// then
	// ... both name no pane, and tell the rest alike
	if hookShape(rexs) != hookShape(gorexs) || strings.Contains(rexs, "REX_BLOCK=") {
		t.Errorf("Rex's hook said:\n%s\nGoRex's:\n%s", rexs, gorexs)
	}
}
