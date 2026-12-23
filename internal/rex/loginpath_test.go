//go:build unix

package rex

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoginShellPath reads the PATH each shell the account may have sets in
// the startup files it reads as a login shell (#332). Nushell is left out:
// block.go starts a command directly where nushell runs no trampoline, as
// the nushell here, 0.112.2, does not.
func TestLoginShellPath(t *testing.T) {
	home := testHome(t)
	for _, tc := range []struct {
		shell string
		files map[string]string
	}{
		{"zsh", map[string]string{".zshenv": "export PATH=\"/rexprobe/zsh:$PATH\"\n", ".zprofile": "echo noise\n"}},
		{"bash", map[string]string{".bash_profile": "export PATH=\"/rexprobe/bash:$PATH\"\necho noise\n"}},
		{"fish", map[string]string{".config/fish/config.fish": "set -gx PATH /rexprobe/fish $PATH\necho noise\n"}},
	} {
		t.Run(tc.shell, func(t *testing.T) {
			sh, err := exec.LookPath(tc.shell)
			if err != nil {
				t.Skipf("no %s on PATH", tc.shell)
			}
			for name, text := range tc.files {
				writeFile(t, filepath.Join(home, name), text)
			}

			// when
			// ... the login shell is asked for its PATH
			path, err := loginShellPath(sh)

			// then
			// ... it is the PATH after its startup files, whatever else they print
			if err != nil {
				t.Fatal(err)
			}
			// ... which macOS's path_helper may reorder
			if !strings.Contains(":"+path+":", ":/rexprobe/"+tc.shell+":") {
				t.Errorf("PATH = %q, want /rexprobe/%s in it", path, tc.shell)
			}
		})
	}
}
