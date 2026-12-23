//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// resumeShells gives the test a PATH of the resumer stand-ins and the
// system's directories alone, so that no real agent can start, and
// startup files of its own for every shell: a home, ZDOTDIR and XDG
// directories in directories it made.
func resumeShells(t *testing.T) {
	t.Helper()
	bin := resumer(t)
	testHome(t)
	t.Setenv("PATH", pathOf(bin))
	for _, name := range []string{"ZDOTDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		t.Setenv(name, testDir(t))
	}
}

// resumeRecords waits until the block's records are as ok wants them,
// and returns them.
func resumeRecords(t *testing.T, c *Client, sid, block string, ok func([]resumeOut) bool) []resumeOut {
	t.Helper()
	var out resumeRecordsOut
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err := c.Call(TerminalCreator+".program_resume_records", map[string]any{"session_id": sid, "block_id": block}, &out)
		if err == nil && ok(out.Records) {
			return out.Records
		}
		if time.Now().After(deadline) {
			t.Fatalf("records %+v: %v", out.Records, err)
		}
	}
}

func trustedOne(rs []resumeOut) bool { return len(rs) == 1 && rs[0].Trusted && rs[0].Chosen }

// TestResumeAfterRestart checks that a program a trust rule trusts, run
// at a shell's prompt, starts again after a restart as that shell's
// first job, in its directory, with the variables the rule keeps, from
// the file its name found when it started, whatever PATH finds then,
// however long its command line is: Claude Code's, as /restart starts
// it, is far longer than a terminal's line.
func TestResumeAfterRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("its shells are Unix's, its command line runs env, which Windows lacks, and its paths are Unix's; TestDifferentialResumeWindows resumes a program after a restart in Git Bash, cmd.exe, PowerShell and nushell")
	}
	for _, kind := range []string{"zsh", "bash", "fish"} {
		t.Run(kind, func(t *testing.T) {
			// given
			// ... a server, and a shell of the test's own that runs a stand-in claude with a variable the claude rule keeps, which reported
			shell, err := exec.LookPath(kind)
			if err != nil {
				t.Skipf("no %s: %v", kind, err)
			}
			resumeShells(t)
			dir, work := testDir(t), testDir(t)
			work, _ = filepath.EvalSymlinks(work)
			c, done := serveAt(t, dir)
			no := false
			// The report is short, as Claude Code's is: a report is at most 2048 bytes. The stand-in starts itself again with the long arguments, as a line that long cannot be typed.
			dirs := slices.Repeat([]string{"/usr/lib/" + strings.Repeat("d", 200)}, 40)
			typed := "env CLAUDE_CONFIG_DIR=/tmp/ccd REPORT_ARGV='claude|--resume|" + resumeSession + "' LONG_ARGS=40 claude --resume " + resumeSession + " --model opus --continue\n"
			sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
				Options: &BlockOptions{Shell: shell, Login: &no, Dir: work, InitialInput: typed}}})
			must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
			before := resumeRecords(t, c, sid, blocks[0], trustedOne)

			// when
			// ... the server stops, PATH finds another claude first, and the server starts again
			c.Shutdown()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			decoy := testDir(t)
			writeFile(t, filepath.Join(decoy, "claude"), "#!/bin/sh\necho DECOY\nexec sleep 600\n")
			os.Chmod(filepath.Join(decoy, "claude"), 0o755)
			t.Setenv("PATH", pathOf(decoy, resumer(t)))
			c, _ = serveAt(t, dir)
			defer c.Shutdown()
			must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

			// then
			// ... the shell runs the claude it ran before again as its job, as the rule builds its command, long arguments and all
			waitForeground(t, c, sid, blocks[0], "claude")
			var p processOut
			must(t, c, TerminalCreator+".process", map[string]any{"session_id": sid, "block_id": blocks[0]}, &p)
			var screen struct {
				Content string `json:"content"`
			}
			must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"format": "text"}}, &screen)
			jobs, _ := os.ReadDir(filepath.Join(dir, "terminal", "resume-jobs"))
			text := strings.ReplaceAll(screen.Content, "\n", "")
			want := append([]string{"claude", "--resume", resumeSession, "--model", "opus", "--add-dir"}, dirs...)
			if !slices.Equal(before[0].Command, want) || before[0].Cwd != work || strings.Count(text, dirs[0]) != len(dirs) || p.Child.Name != kind || p.Child.PID == p.Foreground.PID ||
				!strings.Contains(text, "CCD:/tmp/ccd") || !strings.Contains(text, "CWD:"+work) || len(jobs) != 0 ||
				!strings.Contains(text, `ARGV:["`+filepath.Join(resumer(t), "claude")+`"`) {
				t.Errorf("after the restart: records %+v, processes %+v, jobs left %v, screen:\n%s", before, p, jobs, screen.Content)
			}
		})
	}
}

// TestRestartStartsShells checks that a block whose program no rule
// resumes comes back after a restart as a shell, in the directory its
// program was in, its command not run again, as in Rex.
func TestRestartStartsShells(t *testing.T) {
	// given
	// ... a server, and a block that runs a command in a directory
	resumeShells(t)
	dir, work := testDir(t), testDir(t)
	work, _ = filepath.EvalSymlinks(work)
	c, done := serveAt(t, dir)
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
		Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("cd", work, "touch", filepath.Join(dir, "moved"), "sleep", "600")}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	waitFile(filepath.Join(dir, "moved"))

	// when
	// ... the server stops and starts again
	c.Shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, _ = serveAt(t, dir)
	defer c.Shutdown()
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// then
	// ... the block runs the default shell, the account's on Unix, named after its executable, in that directory
	sh, _, _, err := defaultCommand(work, append(os.Environ(), "SHELL="+loginShell()))
	if err != nil {
		t.Fatal(err)
	}
	shell, _ := filepath.EvalSymlinks(sh)
	waitForeground(t, c, sid, blocks[0], filepath.Base(shell))
	var p processOut
	must(t, c, TerminalCreator+".process", map[string]any{"session_id": sid, "block_id": blocks[0]}, &p)
	if p.Foreground.CWD != work {
		t.Errorf("after the restart %+v, not a shell in %s", p.Foreground, work)
	}
}

// TestRestartDropsBlocksThatCannotStart checks that a block whose shell
// is gone by a restart leaves its window's layout, the other side of its
// split taking its place, or the window when it was alone there.
func TestRestartDropsBlocksThatCannotStart(t *testing.T) {
	// given
	// ... a session with a window split between a shell and a block of a copied shell, that block focused, and a window of that copy alone, active
	dir := testDir(t)
	sh, err := exec.LookPath(testShell)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(sh)
	if err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(testDir(t), "gone"+filepath.Ext(sh))
	if err := os.WriteFile(gone, b, 0o755); err != nil {
		t.Fatal(err)
	}
	goneBlock := func() *LayoutNode {
		return &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: gone, Login: new(bool), Dir: testWork}}}
	}
	c, done := serveAt(t, dir)
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal", Ratio: 0.5, Before: shellBlock(), After: goneBlock()}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	must(t, c, "session.focus_block", map[string]any{"session_id": sid, "block_id": blocks[1]}, nil)
	must(t, c, "session.new_window", map[string]any{"session_id": sid, "layout": goneBlock()}, nil)

	// when
	// ... the copied shell is removed, and the server stops and starts again
	c.Shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	c, _ = serveAt(t, dir)
	defer c.Shutdown()
	var v SessionView
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	must(t, c, "session.view", map[string]any{"session_id": sid}, &v)

	// then
	// ... one window is left, active, the shell alone in it with the focus
	if len(v.Windows) != 1 || v.Windows[0].Layers[0].Layout.BlockID != ID(blocks[0]) || v.Windows[0].FocusedBlockID != ID(blocks[0]) || v.ActiveWindowID != v.Windows[0].WindowID {
		t.Errorf("after the restart %+v, not one active window of block %s with its focus", v, blocks[0])
	}
}

// TestResumeDetectedRun checks that a program that never reports, which
// a detect rule with run names, starts again after a restart as run's
// command, the first job of its shell.
func TestResumeDetectedRun(t *testing.T) {
	needBash(t)
	// given
	// ... a server whose rule names vim and runs claude in its place, and a shell of the test's own running a stand-in vim that never reports
	resumeShells(t)
	dir := testDir(t)
	writeFile(t, filepath.Join(dir, "init.lua"), `rex.set("resume.trust.vim", {command = {"vim"}, detect = true, run = {"claude", "--resume", "`+resumeSession+`"}})`)
	c, done := serveAt(t, dir)
	no := false
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
		Options: &BlockOptions{Shell: bash, Login: &no, Dir: testWork, InitialInput: "NO_REPORT=1 vim\n"}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	resumeRecords(t, c, sid, blocks[0], trustedOne)

	// when
	// ... the server stops and starts again
	c.Shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, _ = serveAt(t, dir)
	defer c.Shutdown()
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// then
	// ... the shell runs claude as its job, which reports its command
	waitForeground(t, c, sid, blocks[0], "claude")
	rs := resumeRecords(t, c, sid, blocks[0], trustedOne)
	if want := []string{"claude", "--resume", resumeSession}; !slices.Equal(rs[0].Command, want) || rs[0].Source != "" {
		t.Errorf("after the restart: records %+v", rs)
	}
}
