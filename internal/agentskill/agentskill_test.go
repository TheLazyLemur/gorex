package agentskill

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestSetupKeepsAnotherRexsNaming checks that setup over a skill another
// rex installed, in words of its own, keeps the session naming that skill
// asks for, as setup keeps an agent's choice.
func TestSetupKeepsAnotherRexsNaming(t *testing.T) {
	// given
	// ... Claude Code, found, with a skill Rex installed that names the session
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "skills", "rex")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rexs := "---\nname: rex\n---\n" + marker + "\n\nRun `rex __internal skill` and follow the guide it prints.\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(rexs), 0o644); err != nil {
		t.Fatal(err)
	}
	e := Env{Home: home, Dir: home, Getenv: func(string) string { return "" }, LookPath: func(p string) (string, error) {
		if p == "claude" {
			return "/bin/claude", nil
		}
		return "", errors.New("not found")
	}}

	// when
	// ... setup runs without --session-naming
	r, err := Setup(e, Options{})

	// then
	// ... the skill is updated to GoRex's, still naming the session
	b, _ := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil || r.Steps[0].Change != Updated || string(b) != stub(true) || strings.Contains(string(b), noNaming) {
		t.Errorf("setup gave %+v, %v, and the skill:\n%s", r.Steps, err, b)
	}
}

// TestSharedProcess checks which command lines are Codex's app-server,
// as Rex's hook tells them: by the program's name, or a script's an
// interpreter of any version runs, then the subcommand first; on
// Windows, the program's name without .exe.
func TestSharedProcess(t *testing.T) {
	// given
	// ... command lines, and whether Rex's hook takes each for the app-server
	codex, _ := lookup("codex")
	lines := map[string]bool{
		"/usr/local/bin/codex app-server":          true,
		"codex app-server --listen stdio://":       true,
		"node /opt/bin/codex app-server":           true,
		"python3.12 codex app-server":              true,
		"node.exe codex app-server":                true,
		"codex --profile x app-server":             false,
		"codex exec app-server":                    false,
		"node --inspect /opt/bin/codex app-server": false,
		"node /opt/bin/codex.js app-server":        false,
		"node-22 codex app-server":                 false,
		"deno codex app-server":                    false,
		"codex.exe app-server":                     runtime.GOOS == "windows",
		"CODEX app-server":                         false,
		"codex":                                    false,
	}

	// when
	// ... each is judged
	got := map[string]bool{}
	for l := range lines {
		got[l] = codex.sharedProcess(strings.Fields(l))
	}

	// then
	// ... as Rex's hook judges it
	if !maps.Equal(got, lines) {
		t.Errorf("judged %v, want %v", got, lines)
	}
}

// TestPromptBlock checks that the prompt hook asks about REX_BLOCK's pane,
// but not when the agent runs it in its shared background process, whose
// variables may be another pane's.
func TestPromptBlock(t *testing.T) {
	// given
	// ... a terminal's variable, and the command lines the hook may run under
	e := Env{Getenv: func(k string) string { return map[string]string{"REX_BLOCK": "block:x"}[k] }}
	shell := [][]string{{"codex", "exec"}}
	appServer := [][]string{{"codex", "app-server"}}

	// when
	// ... the hook of Codex runs under each
	own, shared := PromptBlock(e, "codex", shell), PromptBlock(e, "codex", appServer)

	// then
	// ... only the first names the pane
	if own != "block:x" || shared != "" {
		t.Errorf("got %q and %q, want block:x and none", own, shared)
	}
}
