//go:build unix

package rex

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// fsCase is rex do running testdata/scripts/lua/fs.lua over a folder of
// each kind of file, made in the directory of the server's socket; rex.fs
// (#328).
func fsCase() cliCase {
	return cliCase{args: []string{"do", "testdata/scripts/lua/fs.lua", "fx=<dir>/fx"}, prepare: func(t *testing.T, dir string) {
		fx := filepath.Join(dir, "fx")
		for _, d := range []string{"dir/sub", "dir/.hidden", "noaccess", "readonly"} {
			if err := os.MkdirAll(filepath.Join(fx, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for name, mode := range map[string]os.FileMode{"file.txt": 0o644, "dir/a.txt": 0o755, "dir/b.txt": 0o644, "dir/.dot": 0o644, "unreadable": 0o000, "noaccess/f": 0o644, "readonly/f": 0o644} {
			writeFile(t, filepath.Join(fx, name), "hello")
			if err := os.Chmod(filepath.Join(fx, name), mode); err != nil {
				t.Fatal(err)
			}
		}
		writeFile(t, filepath.Join(fx, "dir.lua"), "return rex.fs.script_dir()")
		big, err := os.Create(filepath.Join(fx, "big.bin"))
		if err != nil {
			t.Fatal(err)
		}
		defer big.Close()
		if err := big.Truncate(20 << 20); err != nil {
			t.Fatal(err)
		}
		for link, target := range map[string]string{"link": "file.txt", "dlink": "dir", "dangling": "nowhere"} {
			if err := os.Symlink(target, filepath.Join(fx, link)); err != nil {
				t.Fatal(err)
			}
		}
		if err := syscall.Mkfifo(filepath.Join(fx, "fifo"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(fx, "file.txt"), filepath.Join(fx, "hard")); err != nil {
			t.Fatal(err)
		}
		// Made last, and made removable again for the test's cleanup.
		if err := os.Chmod(filepath.Join(fx, "noaccess"), 0o000); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(fx, "readonly"), 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			os.Chmod(filepath.Join(fx, "noaccess"), 0o755)
			os.Chmod(filepath.Join(fx, "readonly"), 0o755)
		})
	}}
}
