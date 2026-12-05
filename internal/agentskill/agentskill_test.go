package agentskill

import (
	"errors"
	"os"
	"path/filepath"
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
