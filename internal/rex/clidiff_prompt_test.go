//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"path/filepath"
	"regexp"
	"testing"
)

// hookPromptCases are rex __internal prompt-submit, the UserPromptSubmit hook
// of rex skill: the line naming the app that owns the terminal's pane,
// told by an app of each kind that owns a block, and nothing for a pane
// without an owner or none.
func hookPromptCases() []cliCase {
	// owned are the blocks the apps own, by the label each app has.
	owned := map[string]string{}
	app := func(label string, info clientInfo) func(*testing.T, *Client) {
		return func(t *testing.T, c *Client) {
			ctx, cancel := context.WithTimeout(context.Background(), helloTimeout)
			defer cancel()
			a, err := sayHello(ctx, c.hc, socketBase, info, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Close() })
			session, block := catSession(t, a, label)
			must(t, a, "session.attach", map[string]any{"session_id": session}, nil)
			must(t, a, "session.own_block", map[string]any{"session_id": session, "block_ids": []string{block}}, nil)
			owned[label] = block
		}
	}
	in := func(label string) func() []string {
		return func() []string { return []string{"REX_BLOCK=" + owned[label]} }
	}
	hook := func(agent, label string) cliCase {
		return cliCase{args: []string{"__internal", "prompt-submit", "--agent", agent}, env: in(label), prose: clientLine}
	}
	return []cliCase{
		withSetup(hook("claude", "phone"), app("phone", clientInfo{Kind: "app", Platform: "ios", Name: "Rex", Version: "1.2.0", Label: "iPhone"})),
		withSetup(hook("codex", "bare"), app("bare", clientInfo{Kind: "app", Platform: "macos", Name: "Rex", Version: "1.2.0"})),
		withSetup(hook("claude", "odd"), app("odd", clientInfo{Kind: "app", Platform: "plan9", Name: "Rex", Version: "1.2.0", Label: `a "b" <c> & d`})),
		// control characters are taken out, and an app with no name has no app
		withSetup(hook("claude", "control"), app("control", clientInfo{Kind: "app", Platform: "ios", Name: "R\tx\x1b", Version: "1\n2\u009b"})),
		withSetup(hook("claude", "nameless"), app("nameless", clientInfo{Kind: "app", Platform: "ios", Name: "\x01"})),
		// no owner: a block made without an app, one that is no block, and no pane
		{args: []string{"__internal", "prompt-submit", "--agent", "claude"}, env: func() []string { return []string{"REX_BLOCK=block:" + noID} }},
		{args: []string{"__internal", "prompt-submit", "--agent", "claude"}},
		{args: []string{"__internal", "prompt-submit"}, env: in("phone"), prose: clientLine},
		{args: []string{"__internal", "prompt-submit", "--agent", "bogus"}, env: in("phone"), prose: clientLine},
	}
}

// clientLine is the line the hook prints with the client's ID, which
// each server makes of its own, taken out.
func clientLine(out string) string {
	return clientID.ReplaceAllString(out, `id="<id>"`)
}

var clientID = regexp.MustCompile(`id="client:[^"]*"`)

// hookFileCases are rex skill setup and remove over hook files whose
// hooks are not the shapes setup writes: a null is as absent, any other
// wrong type is left for the user to mend, and remove takes only what
// setup's hooks leave empty. --agent keeps each to the agents both CLIs
// know.
func hookFileCases() []cliCase {
	var home string
	env := func() []string { return []string{"HOME=" + home, "PATH=" + pathOf()} }
	left := func(*testing.T, *Client) string { return agentFiles(home) }
	ours := `{"type":"command","command":"rex __internal session-start --agent claude"}`
	var out []cliCase
	for _, settings := range []string{
		`{"hooks":null}`,
		`{"hooks":[]}`,
		`{"hooks":{"UserPromptSubmit":null}}`,
		`{"hooks":{"UserPromptSubmit":{"matcher":"x"}}}`,
		`{"hooks":{"SessionStart":{}}}`,
		`{"hooks":{"UserPromptSubmit":[],"SessionStart":[{"hooks":[` + ours + `]}]}}`,
		`{"hooks":{"UserPromptSubmit":[{"hooks":[]}],"SessionStart":[{"hooks":[]},{"hooks":[` + ours + `]}]}}`,
	} {
		write := func(t *testing.T, _ *Client) {
			dir, err := filepath.EvalSymlinks(testDir(t))
			if err != nil {
				t.Fatal(err)
			}
			home = dir
			writeMode(t, filepath.Join(home, ".claude", "settings.json"), settings, 0o644)
		}
		for _, verb := range []string{"setup", "remove"} {
			out = append(out, cliCase{args: []string{"skill", verb, "--agent", "claude", "--json"}, setup: write, env: env, prose: skillWords, check: left})
		}
	}
	return out
}

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"hook-prompt", hookPromptCases}, struct {
		name  string
		cases func() []cliCase
	}{"hook-files", hookFileCases})
}
