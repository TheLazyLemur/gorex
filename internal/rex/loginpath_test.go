//go:build unix

package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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

// TestLoginShellPathBackground reads the PATH of a shell whose startup
// files leave a program running that holds its output open.
func TestLoginShellPathBackground(t *testing.T) {
	// given
	// ... a login file that starts a program in the background
	home := testHome(t)
	writeFile(t, filepath.Join(home, ".bash_profile"), "export PATH=\"/rexprobe/bash:$PATH\"\nsleep 3 &\n")

	// when
	// ... the login shell is asked for its PATH
	path, err := loginShellPath("/bin/bash")

	// then
	// ... it is the PATH, the program notwithstanding
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(":"+path+":", ":/rexprobe/bash:") {
		t.Errorf("PATH = %q, want /rexprobe/bash in it", path)
	}
}

// TestLoginShellPathHangs kills what a login shell that runs past the
// timeout started, as well as the shell.
func TestLoginShellPathHangs(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the shell to time out")
	}
	// given
	// ... a login file that starts a program and waits for it
	home := testHome(t)
	writeFile(t, filepath.Join(home, ".bash_profile"), "sleep 100 &\necho $! >\"$HOME/pid\"\nwait\n")

	// when
	// ... the login shell is asked for its PATH
	_, err := loginShellPath("/bin/bash")

	// then
	// ... the lookup fails, and the program is gone
	if err == nil {
		t.Fatal("a shell that hangs gave a PATH")
	}
	b, rerr := os.ReadFile(filepath.Join(home, "pid"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	pid, rerr := strconv.Atoi(strings.TrimSpace(string(b)))
	if rerr != nil {
		t.Fatal(rerr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for processAlive(pid) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if processAlive(pid) {
		t.Errorf("the program the shell started, %d, still runs", pid)
	}
}
