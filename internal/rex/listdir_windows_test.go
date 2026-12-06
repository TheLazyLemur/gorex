package rex

import (
	"os"
	"path/filepath"
	"testing"
)

// TestListDirWindowsPaths checks list_dir's Windows path forms, each
// resolved and described as Rex's server on Windows does: /C:/x is C:\x,
// a path rooted without a drive is on the working directory's drive, ~\x
// is under the home directory, /C:x is no drive at all, a path through a
// file is not a directory, and a badly formed one is missing.
func TestListDirWindowsPaths(t *testing.T) {
	// given
	// ... a server with a block whose shell works in a directory holding a file
	dir, err := filepath.EvalSymlinks(testDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f1"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	vol := filepath.VolumeName(dir)
	c, _ := serve(t, testDir(t))
	home, _ := os.UserHomeDir() // the test's, which serve gives it
	defer c.Shutdown()
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{testShell}, Dir: dir}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	cases := []struct{ path, want, status string }{
		{"/" + filepath.ToSlash(dir), dir, "ok"},
		{"/" + vol, vol + `\`, "ok"},
		{"/" + vol + `\Windows`, vol + `\Windows`, "ok"},
		{dir[len(vol):], dir, "ok"},
		{`\`, vol + `\`, "ok"},
		{"/", vol + `\`, "ok"},
		{`~\`, home, "ok"},
		{"/" + vol + "x", vol + `\` + vol + "x", "missing"},
		{"f1", filepath.Join(dir, "f1"), "not_dir"},
		{`f1\x`, filepath.Join(dir, `f1\x`), "not_dir"},
		{`nope\x`, filepath.Join(dir, `nope\x`), "missing"},
		{vol, filepath.Join(dir, vol), "missing"},
	}

	for _, tc := range cases {
		// when
		// ... list_dir is asked for the path
		var out listDirOut
		must(t, c, TerminalCreator+".list_dir", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"path": tc.path}}, &out)

		// then
		// ... it lists the directory Rex's server would, or says why not as Rex's does
		if out.Path != tc.want || out.Status != tc.status {
			t.Errorf("%q: listed %q, %s; want %q, %s", tc.path, out.Path, out.Status, tc.want, tc.status)
		}
	}
}
