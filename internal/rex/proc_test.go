package rex

import "testing"

// TestProgramNameOfNodeWithOptions checks that a program npm installed,
// which node runs with options before its script, goes by the script's
// name, from a Windows path as from a Unix one.
func TestProgramNameOfNodeWithOptions(t *testing.T) {
	for _, script := range []string{
		`C:\Users\u\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js`,
		"/usr/lib/node_modules/@openai/codex/bin/codex.js",
	} {
		// given
		// ... node started with options, then an installed script
		p := procInfo{name: "node.exe", args: []string{"node", "--enable-source-maps", "--max-old-space-size=4096", script}}

		// when
		// ... the process is named
		name := p.programName()

		// then
		// ... it is the script's program
		if name != "codex" {
			t.Errorf("%s is named %q, not codex", script, name)
		}
	}
}
