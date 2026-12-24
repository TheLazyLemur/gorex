package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/agentskill"
	"gorex/internal/rex"
	"gorex/internal/rexlua"
)

// skillCmd is rex skill: GoRex's skill and hooks in the
// coding agents, as Rex's installs its own.
func skillCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "skill",
		Short: "Teach coding agents such as Claude Code and Codex to drive GoRex",
		Long: `Teach coding agents such as Claude Code and Codex to drive GoRex.

Each agent gets a skill, which tells it where to read GoRex's guide, and,
where the agent runs command hooks, a SessionStart hook that tells it at the
start of each session which GoRex terminal and pane it runs in, and a prompt
hook that tells it with each prompt which app the user is working from.

Both ask the installed rex for their text, so a newer GoRex brings a newer
guide without a new setup. Every subcommand can be run again safely.`,
	}
	cmd.AddCommand(skillStatusCmd(), skillSetupCmd(), skillRemoveCmd(), &cobra.Command{
		Use:   "show",
		Short: "Print the guide the skill gives agents",
		Long: `Print the guide the skill gives agents.

An agent with the skill reads it through the skill; one without can run this
to read the same guide.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), agentskill.Guide(false))
			return err
		},
	})
	return cmd
}

// agentEnv is this account's, failing as a command does.
func agentEnv() (agentskill.Env, error) {
	e, err := agentskill.ThisAccount()
	if err != nil {
		return e, fail(exitFailed, "%v", err)
	}
	return e, nil
}

func skillStatusCmd() *cobra.Command {
	var project, asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show whether each agent has GoRex's skill and hook",
		Long: `Show, for each agent GoRex knows, whether it was found here and whether it
has GoRex's skill and hook. Nothing is changed.

Each item is one of:

  current      installed, as this rex would install it
  outdated     installed by another or older rex, or edited since
  missing      not installed
  foreign      a skill of that name that setup did not install
  unreadable   its file could not be read
  unsupported  the agent cannot take the item here`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := agentEnv()
			if err != nil {
				return err
			}
			st := agentskill.Report(e, project)
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, st)
			}
			printSkillStatus(w, e.Home, st)
			return nil
		},
	}
	cmd.Flags().BoolVar(&project, "project", false, "report on the repository you are in, not the account")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return cmd
}

// printSkillStatus writes the report as Rex's does: an agent a group, an
// item a row.
func printSkillStatus(w io.Writer, home string, st agentskill.Status) {
	hint := false
	for i, h := range st.Harnesses {
		if i > 0 {
			fmt.Fprintln(w)
		}
		found := "not found"
		if h.Detected {
			found = "found"
		}
		fmt.Fprintf(w, "%s (%s)\n", agentskill.Name(h.ID), found)
		for _, it := range h.Items {
			skillRow(w, it.Kind, it.State, tilde(home, it.Path))
			hint = hint || (h.Detected && (it.State == agentskill.Missing || it.State == agentskill.Outdated))
		}
	}
	if hint {
		project := ""
		if st.Scope == "project" {
			project = " --project"
		}
		fmt.Fprintf(w, "\nTo install the skill or bring it up to date, run \"rex skill setup%s\".\n", project)
	}
}

// skillRow is a row of an item: its kind, state or change, and path or
// why.
func skillRow(w io.Writer, kind, state, rest string) {
	fmt.Fprintln(w, strings.TrimRight(fmt.Sprintf("  %-6s %-12s %s", kind, state, rest), " "))
}

// tilde is path with the home written ~.
func tilde(home, path string) string {
	if rest, ok := strings.CutPrefix(path, home+string(filepath.Separator)); ok && home != "" {
		return "~" + string(filepath.Separator) + rest
	}
	return path
}

// agentFlags are setup's and remove's flags.
type agentFlags struct {
	agents                []string
	project, dryRun, json bool
}

func (f *agentFlags) register(cmd *cobra.Command, what string) {
	cmd.Flags().Var((*agentList)(&f.agents), "agent", "only AGENT: "+strings.Join(agentskill.IDs(), ", ")+"; again for more")
	cmd.Flags().BoolVar(&f.project, "project", false, what+" the repository you are in, not the account")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "say what would change, changing nothing")
}

// agentList is --agent's value: an agent's ID, checked as it is given.
type agentList []string

func (l *agentList) String() string { return strings.Join(*l, ",") }
func (l *agentList) Type() string   { return "AGENT" }
func (l *agentList) Set(v string) error {
	for _, id := range agentskill.IDs() {
		if strings.EqualFold(id, v) {
			*l = append(*l, id)
			return nil
		}
	}
	return fmt.Errorf("no agent is called %q: the agents are %s", v, strings.Join(agentskill.IDs(), ", "))
}

func skillSetupCmd() *cobra.Command {
	var f agentFlags
	var force, naming bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Install GoRex's skill and hook into agents",
		Long: `Install GoRex's skill and hook into the agents found on this machine, or those
--agent names. With no agent found, the skill alone goes into ~/.agents/skills,
which most agents read.

The skill goes into each agent's skill directory, once for the agents that
share one. The hook goes into each agent's settings, with the rest of the file
kept as it was. Some agents run a new hook only once you approve it; the
output says which.

An agent's files go into the directory its variable names, as
CLAUDE_CONFIG_DIR for Claude Code and CODEX_HOME for Codex, else its usual
one. For an agent with several configuration directories, run setup once with
the variable set to each.

--session-naming has agents label the session after their task. A first setup
leaves it off; a later one keeps each agent's choice, and a newly found agent
takes the others' when they agree. Give --session-naming or
--session-naming=false to set it for every agent.

A skill called rex that setup did not install is left alone and reported as a
conflict; --force replaces it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := agentEnv()
			if err != nil {
				return err
			}
			o := agentskill.Options{Agents: f.agents, Project: f.project, DryRun: f.dryRun, Force: force}
			if cmd.Flags().Changed("session-naming") {
				o.SessionNaming = &naming
			}
			r, err := agentskill.Setup(e, o)
			if err != nil {
				return err
			}
			return printSkillResult(cmd.OutOrStdout(), e.Home, r, f.json)
		},
	}
	f.register(cmd, "set up")
	cmd.Flags().BoolVar(&force, "force", false, "replace a skill called rex that setup did not install")
	cmd.Flags().BoolVar(&naming, "session-naming", false, "have agents label the session after their task (left out: keep the installed choice)")
	cmd.Flags().BoolVar(&f.json, "json", false, "print the result as JSON")
	return cmd
}

func skillRemoveCmd() *cobra.Command {
	var f agentFlags
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove GoRex's skill and hook from agents",
		Long: `Remove the skill and hook setup installed from every agent GoRex knows, or
from those --agent names, found here or not, so that nothing is left behind.

Only what setup installed goes, older copies of the skill in other directories
an agent reads included; other skills, hooks and settings stay as they were.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := agentEnv()
			if err != nil {
				return err
			}
			r, err := agentskill.Remove(e, agentskill.Options{Agents: f.agents, Project: f.project, DryRun: f.dryRun})
			if err != nil {
				return err
			}
			return printSkillResult(cmd.OutOrStdout(), e.Home, r, f.json)
		},
	}
	f.register(cmd, "remove from")
	cmd.Flags().BoolVar(&f.json, "json", false, "print the result as JSON")
	return cmd
}

// printSkillResult writes what setup or remove did, as Rex's does, and
// fails when a step failed or met a conflict.
func printSkillResult(w io.Writer, home string, r agentskill.Result, asJSON bool) error {
	var unfinished []string
	changed, codex := false, false
	var conflicts []string
	for _, st := range r.Steps {
		switch st.Change {
		case agentskill.Failed, agentskill.Conflict:
			for _, id := range st.Harnesses {
				if name := agentskill.Name(id); !slices.Contains(unfinished, name) {
					unfinished = append(unfinished, name)
				}
			}
			if st.Change == agentskill.Conflict {
				conflicts = append(conflicts, tilde(home, st.Path))
			}
		case agentskill.Created, agentskill.Updated, agentskill.Replaced:
			changed = true
			codex = codex || (st.Kind == agentskill.Hook && st.Harnesses[0] == "codex")
		}
	}
	if asJSON {
		if err := printJSON(w, r); err != nil {
			return err
		}
	} else {
		printSkillSteps(w, home, r)
		if r.Action == "install" {
			if codex {
				fmt.Fprintln(w, "\nCodex runs a new or changed hook only once you approve it: open /hooks in Codex and approve GoRex's, or Codex leaves it out.")
			}
			for _, p := range conflicts {
				fmt.Fprintf(w, "\n%s was not installed by setup, so it was left as it is. Run setup again with --force to replace it.\n", p)
			}
			if changed && !r.DryRun {
				fmt.Fprintln(w, "\nThe skill and hook take effect in agent sessions started from now on in a GoRex terminal.")
			}
		}
	}
	if len(unfinished) > 0 {
		return fail(exitFailed, "%s left unfinished for %s", map[string]string{"install": "setup", "remove": "remove"}[r.Action], strings.Join(unfinished, ", "))
	}
	return nil
}

// printSkillSteps writes the steps a group each, those that found nothing
// to remove left out.
func printSkillSteps(w io.Writer, home string, r agentskill.Result) {
	first := true
	if r.DryRun {
		fmt.Fprintln(w, "Dry run: what would change, with nothing written.")
		first = false
	}
	for _, st := range r.Steps {
		if st.Change == agentskill.Absent {
			continue
		}
		if !first {
			fmt.Fprintln(w)
		}
		first = false
		var names []string
		for _, id := range st.Harnesses {
			names = append(names, agentskill.Name(id))
		}
		fmt.Fprintln(w, strings.Join(names, ", "))
		rest := tilde(home, st.Path)
		switch {
		case st.Error != "":
			rest = st.Error
		case st.Reason != "":
			rest = st.Reason
		}
		skillRow(w, st.Kind, st.Change, rest)
	}
}

// internalCmd is rex __internal: the commands the files rex skill setup
// installs run. Hidden, and silent for a command it does not have, as
// Rex's.
func internalCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "__internal",
		Short:  "Commands the files rex skill setup installs run",
		Hidden: true,
		Args:   cobra.ArbitraryArgs,
		RunE:   func(*cobra.Command, []string) error { return nil },
	}
	var agent string
	var naming bool
	start := &cobra.Command{
		Use:   "session-start",
		Short: "Print what the SessionStart hook tells an agent",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if st, err := os.Stdin.Stat(); err == nil && st.Mode()&os.ModeCharDevice == 0 {
				rex.RelayResume(agent, os.Stdin, os.Getenv)
			}
			// Not agentEnv: a hook prints what it can, even in a directory since removed.
			home, _ := os.UserHomeDir()
			e := agentskill.Env{Home: home, Getenv: os.Getenv}
			_, err := io.WriteString(cmd.OutOrStdout(), agentskill.SessionStart(e, agent, naming, rex.HookCallers()))
			return err
		},
	}
	start.Flags().StringVar(&agent, "agent", "", "the ID of the agent whose hook runs")
	start.Flags().BoolVar(&naming, "feature-session-naming", true, "tell the agent to label the session after its task")
	prompt := &cobra.Command{
		Use:   "prompt-submit",
		Short: "Print what the UserPromptSubmit hook tells an agent",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			block := agentskill.PromptBlock(agentskill.Env{Getenv: os.Getenv}, agent, rex.HookCallers())
			if block == "" {
				return nil
			}
			// A hook that cannot tell says nothing, and ends before the agent's
			// timeout: a server that does not answer is no reason to hold the prompt.
			line := make(chan string, 1)
			go func() {
				l, _ := g.appLine(block)
				line <- l
			}()
			select {
			case l := <-line:
				_, err := io.WriteString(cmd.OutOrStdout(), l)
				return err
			case <-time.After(4 * time.Second):
				return nil
			}
		},
	}
	prompt.Flags().StringVar(&agent, "agent", "", "the ID of the agent whose hook runs")
	var guideNaming bool
	skill := &cobra.Command{
		Use:   "skill",
		Short: "Print the guide the skill gives agents",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), agentskill.Guide(guideNaming))
			return err
		},
	}
	skill.Flags().BoolVar(&guideNaming, "feature-session-naming", true, "tell the agent to label the session after its task")
	cmd.AddCommand(start, prompt, skill, dialStdioCmd(g), askpassCmd(), sshTunnelCmd(), luaPluginCmd())
	return cmd
}

// appLine is the line that names the app owning block, or nothing when
// no server runs, the block has no owner, or the server does not know it.
func (g *globals) appLine(block string) (string, error) {
	s, err := g.running()
	if err != nil {
		return "", err
	}
	defer s.Close()
	answers, err := s.lookup([]string{"block"}, nil, block)
	if err != nil || answers[0].Status != "resolved" {
		return "", err
	}
	owner, err := s.blockOwner(rexlua.Scope{SessionID: answers[0].Target.SessionID, BlockID: answers[0].Target.BlockID})
	if err != nil || owner == "" {
		return "", err
	}
	var list struct {
		Clients []clientInfo `json:"clients"`
	}
	if err := s.call("client.list", map[string]any{}, &list); err != nil {
		return "", err
	}
	i := slices.IndexFunc(list.Clients, func(c clientInfo) bool { return c.ClientID == owner })
	if i < 0 {
		return "", nil
	}
	c := list.Clients[i]
	return agentskill.ClientLine(c.Info.Label, c.Info.Platform, c.program(), c.ClientID), nil
}
