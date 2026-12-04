package agentskill

import (
	_ "embed"
	"strings"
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
// from its terminal's variables: nothing outside a GoRex terminal, or
// when a variable holds a control character.
// shortcut: it always knows the agent's pane, where Rex tells apart an agent's background process that serves several panes; find which agents run hooks so, and say so then.
// shortcut: it never says the agent's setup is out of date, as Rex's does: GoRex's skill is in its own words, so each app would call the other's install outdated, and an agent told so in every session would keep asking the user to run setup.
func SessionStart(id string, naming bool, getenv func(string) string) string {
	server, block := getenv("REX_SERVER"), getenv("REX_BLOCK")
	if block == "" || strings.ContainsFunc(server+block, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return ""
	}
	var b strings.Builder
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
		"run `rex whoami --json`.\n\n" +
		"The `rex` command makes sessions, opens tabs, splits panes, runs programs and\n" +
		"reads what a terminal shows. In its words a tab is a window and a pane is a\n" +
		"block.\n\n")
	skill := "The rex skill"
	if a, err := lookup(id); err == nil && a.invocation != "" {
		skill += " (" + a.invocation + ")"
	}
	b.WriteString(skill + " has the details and worked examples. Without the skill,\n" +
		"`rex skill show` prints the same guide.\n")
	if naming {
		b.WriteString("\nLabel the session once the first request shows what the work is: run\n" +
			"`rex session rename <label>` then, before loading the skill and without\n" +
			"waiting to be asked. Use two to four lowercase words joined by hyphens, such\n" +
			"as `fix-login-redirect`, naming the task or project. Keep a label that\n" +
			"already fits the work.\n")
	}
	return b.String()
}
