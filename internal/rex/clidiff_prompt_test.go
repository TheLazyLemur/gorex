//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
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

func init() {
	cliRuns = append(cliRuns, struct {
		name  string
		cases func() []cliCase
	}{"hook-prompt", hookPromptCases})
}
