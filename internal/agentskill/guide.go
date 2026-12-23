package agentskill

import (
	_ "embed"
	"html"
	"slices"
	"strings"
	"unicode"
)

//go:embed guide.md
var guide string

// The guide's section on the session's label: name it unasked, or only
// when the user asks.
const (
	namingOn = "## Name the session\n\n" +
		"Give the session a label for the user's task, as part of handling the\n" +
		"first request that shows what the work is, without being asked. A greeting\n" +
		"or an empty message does not show it yet.\n\n" +
		"```sh\n" +
		"rex session inspect --json | jq -r '.label'\n" +
		"rex session rename 'fix-login-redirect'\n" +
		"```\n\n" +
		"- Two to four lowercase words joined by hyphens, naming the task or the\n" +
		"  project, such as `checkout-flaky-tests`; never a bare `claude` or `session`.\n" +
		"- Replace a made-up or generic label; keep one that already fits the work,\n" +
		"  whoever set it. Rename again when the task changes.\n" +
		"- Mention the rename in a few words at most. If it fails, carry on with the task.\n" +
		"- A label the user asks for wins."
	namingOff = "## Name the session\n\n" +
		"Rename the session only when the user asks, with their label or one that\n" +
		"names the task:\n\n" +
		"```sh\n" +
		"rex session rename 'fix-login-redirect'\n" +
		"```"
)

// Guide is what the rex skill teaches an agent, naming the session
// unasked when naming is set.
func Guide(naming bool) string {
	section := namingOff
	if naming {
		section = namingOn
	}
	return strings.Replace(guide, "{{naming}}", section, 1)
}

// SessionStart is what the SessionStart hook of the agent id tells it,
// from its terminal's variables and the command lines of the programs
// that run the hook: nothing outside a GoRex terminal, or when a variable
// holds a control character; no pane, nor the session's naming, when one
// is the agent's background process serving several panes, whose
// variables may be another pane's; and that the setup is out of date when
// the account's skill, as setup installed it, is not the one setup would
// install for naming.
func SessionStart(e Env, id string, naming bool, callers [][]string) string {
	server, block := e.Getenv("REX_SERVER"), e.Getenv("REX_BLOCK")
	if block == "" || strings.ContainsFunc(server+block, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return ""
	}
	a, _ := lookup(id)
	var b strings.Builder
	shared := a != nil && slices.ContainsFunc(callers, a.sharedProcess)
	if shared {
		b.WriteString("GoRex cannot tell which pane you are in. This session runs in a background\n" +
			"process that may serve several panes, so `REX_BLOCK` and `rex whoami` may\n" +
			"describe another pane. Give rex commands `-s` and `-b` targets, or ask the\n" +
			"user which session and pane to use.\n\n")
	} else {
		b.WriteString("This is a GoRex terminal.\n\n```text\n")
		if server != "" {
			b.WriteString("REX_SERVER=" + server + "\n")
		}
		b.WriteString("REX_BLOCK=" + block + "\n```\n\n")
		b.WriteString("REX_BLOCK names your pane, and your shell has it set.\n\n" +
			"rex commands act on the session holding your pane unless you give `-s` or\n" +
			"set `REX_SESSION`. A full block ID will do wherever a session is asked for:\n" +
			"it stands for the session holding that block.\n\n" +
			"When a target is not found, or you need your session, window or block IDs,\n" +
			"run `rex whoami --json`.\n\n")
	}
	b.WriteString("The `rex` command makes sessions, opens tabs, splits panes, runs programs and\n" +
		"reads what a terminal shows. In its words a tab is a window and a pane is a\n" +
		"block.\n\n")
	skill := "The rex skill"
	if a != nil && a.invocation != "" {
		skill += " (" + a.invocation + ")"
	}
	b.WriteString(skill + " has the details and worked examples. Without the skill,\n" +
		"`rex skill show` prints the same guide.\n")
	if naming && !shared {
		b.WriteString("\nLabel the session once the first request shows what the work is: run\n" +
			"`rex session rename <label>` then, before loading the skill and without\n" +
			"waiting to be asked. Use two to four lowercase words joined by hyphens, such\n" +
			"as `fix-login-redirect`, naming the task or project. Keep a label that\n" +
			"already fits the work.\n")
	}
	if a != nil && e.Home != "" {
		if s := read(skillFile(a.skillPath(e, scopeOf(e, false)))); strings.Contains(s, marker) && s != stub(naming) {
			b.WriteString("\nThis agent's GoRex setup is out of date. Suggest the user runs\n" +
				"`rex skill setup` to update it.\n")
		}
	}
	return b.String()
}

// PromptBlock is the pane the UserPromptSubmit hook of the agent id asks
// the server about: REX_BLOCK, or none outside a GoRex terminal, when the
// variable holds a control character, or when the hook runs in the
// agent's background process, whose variables may be another pane's.
func PromptBlock(e Env, id string, callers [][]string) string {
	block := e.Getenv("REX_BLOCK")
	if strings.ContainsFunc(block, unicode.IsControl) {
		return ""
	}
	if a, _ := lookup(id); a != nil && slices.ContainsFunc(callers, a.sharedProcess) {
		return ""
	}
	return block
}

// platforms are the platforms a client line names; any other is "other".
var platforms = []string{"macos", "ios", "windows", "linux", "web"}

// ClientLine is the line the UserPromptSubmit hook gives an agent, naming
// the app that owns its pane: the label, the platform, the app's name and
// version, and the client's ID. The values come from the app's device, so,
// as Rex does, each loses its control characters, which keeps the line one
// line, and is escaped, which keeps it one tag; an empty one is left out.
func ClientLine(label, platform, app, id string) string {
	if !slices.Contains(platforms, platform) {
		platform = "other"
	}
	attr := func(name, v string) string {
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, v)
		if v == "" {
			return ""
		}
		return " " + name + `="` + html.EscapeString(v) + `"`
	}
	return "<rex-client" + attr("label", label) + attr("platform", platform) + attr("app", app) + attr("id", id) + "/>\n"
}
