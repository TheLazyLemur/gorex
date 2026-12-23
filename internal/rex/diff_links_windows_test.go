package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// junctions makes junctions in linkFolder's dir and returns their names:
// to a directory, a junction, a symlink, a file and nowhere, and round
// in circles, and a symlink to a junction.
func junctions(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	for _, l := range [][2]string{{"junction", "dir"}, {"jjunction", "junction"}, {"jdlink", "dlink"}, {"jfile", "file"}, {"jdangling", "nowhere"}, {"jself", "jself"}, {"j1", "j2"}, {"j2", "j1"}} {
		// Only mklink makes them; it takes a target that is not there.
		cmd := exec.Command("cmd.exe")
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /c mklink /J "` + filepath.Join(dir, l[0]) + `" "` + filepath.Join(dir, l[1]) + `"`}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s %s: %v\n%s", l[0], l[1], err, out)
		}
		names = append(names, l[0])
	}
	if err := os.Symlink("junction", filepath.Join(dir, "sjunction")); err != nil {
		t.Fatal(err)
	}
	return append(names, "sjunction")
}
