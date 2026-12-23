package rex

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestDifferentialResumeWindows checks that a program a rule trusts, run
// in cmd.exe, PowerShell, Git Bash or nushell, comes back after a restart
// as on a throwaway Rex: from the same command line, as the same program
// with the same arguments, or not at all where Rex's does not resume it.
func TestDifferentialResumeWindows(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	nu, _ := exec.LookPath("nu.exe")
	// Git's bin holds a launcher of the MSYS bash in its usr\bin.
	git := os.Getenv("ProgramFiles") + `\Git`
	gitBash, usrBash := git+`\bin\bash.exe`, git+`\usr\bin\bash.exe`
	resumeShells(t)
	root := os.Getenv("SystemRoot")
	t.Setenv("PATH", strings.Join([]string{resumer(t), root + `\System32`, root, root + `\System32\WindowsPowerShell\v1.0`}, ";"))
	// The servers add to a terminal's PATH differently, so the program is given its own.
	path := resumer(t) + ";" + root + `\System32`
	keep := `rex.set("resume.trust.claude", {command = {"claude", "--resume", rex.match.uuid}, flags = {["--resume"] = {"drop", values = 1}, ["--add-dir"] = {"keep", values = "many"}}, env = {AA = "keep", BB = "keep", PATH = "keep"}})`
	ps := "$env:REPORT_ARGV='claude|--resume|" + resumeSession + "'; "
	cmd := `set "REPORT_ARGV=claude|--resume|` + resumeSession + `" & `
	// A batch file of the same name, found first in its PATH, runs the stand-in with its arguments, saying so in CLAUDE_CONFIG_DIR.
	bat := testDir(t)
	writeFile(t, filepath.Join(bat, "claude.cmd"), "@set CLAUDE_CONFIG_DIR=batch\r\n@\""+filepath.Join(resumer(t), "claude.exe")+"\" %*\r\n")
	batch := ps + "$env:PATH='" + bat + ";" + path + "'; & '" + filepath.Join(resumer(t), "claude.exe") + "' --% --resume " + resumeSession
	// Programs in directories, and under names, the shells read something in.
	odd, spaced, upper := filepath.Join(testDir(t), "it's $x %y% é"), filepath.Join(testDir(t), "a b"), testDir(t)
	exe, err := os.ReadFile(filepath.Join(resumer(t), "claude.exe"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(odd, "claude.exe"), filepath.Join(spaced, "claude.exe"), filepath.Join(upper, "CLAUDE.EXE")} {
		writeFile(t, f, string(exe))
	}
	inBash := func(path string) string { return "/" + path[:1] + filepath.ToSlash(path[2:]) }
	kept := "AA BB PATH"
	keepAB := strings.Replace(keep, ", PATH = \"keep\"", "", 1)
	sh := `REPORT_ARGV='claude|--resume|` + resumeSession + `' `
	nuEnv := `$env.REPORT_ARGV = 'claude|--resume|` + resumeSession + `'; `
	cases := []struct{ name, shell, lua, show, typed string }{
		{"powershell kept variables", "powershell.exe", keep, kept, ps + `$env:AA='C:\a b&c'; $env:BB='%x%"y'; $env:PATH='` + path + `'; claude --resume ` + resumeSession},
		{"powershell quoted words", "powershell.exe", "", "", ps + `$env:T="a` + "`t" + `b"; claude --% --resume ` + resumeSession +
			` --add-dir "a b" x\"y tr\\\"q p%q% a^b "a&b" "<x>" !x back\slash\ "" (x) 's a,b;c x=y z~ "%T%" "end\\"`},
		{"powershell word with a line break", "powershell.exe", "", "", ps + `$env:N="a` + "`n" + `b"; claude --% --resume ` + resumeSession + ` --add-dir "%N%"`},
		{"powershell batch file", "powershell.exe", keep, kept, batch + ` --add-dir "a b" x\"y p%q% a^b "a&b" "<x>" !x back\slash\ "" a,b;c x=y`},
		{"powershell batch file and a line break", "powershell.exe", keep, kept, `$env:N="a` + "`n" + `b"; ` + batch + ` --add-dir "%N%"`},
		{"cmd kept variables", "cmd.exe", keep, kept, cmd + `set "AA=C:\a b&c^d|e<f>g(h)%i%" & set "BB=x=y;z" & set "PATH=` + path + `" & claude --resume ` + resumeSession},
		{"cmd quoted words", "cmd.exe", "", "", cmd + `claude --resume ` + resumeSession +
			` --add-dir a=b a;b a,b a\b a%b% "" "a b" z\"z "a\" b" "a b\\" #$*+-./:?@[]_` + "`" + `{}~`},
		{"cmd word it reads", "cmd.exe", "", "", cmd + `claude --resume ` + resumeSession + ` --add-dir "z&z"`},
		{"cmd variable it reads", "cmd.exe", keep, kept, cmd + `set "AA=x!y" & claude --resume ` + resumeSession},
		{"git bash kept variables", gitBash, keepAB, "AA BB", sh + `AA='C:\a b&c' BB='%x%"y;a:b' claude --resume ` + resumeSession},
		{"git bash quoted words", gitBash, "", "", sh + `claude --resume ` + resumeSession +
			` --add-dir 'a b' 'x"y' 'p%q%' 'a^b' 'a&b' '<x>' '!x' '' '(x)' "'s" 'a,b;c' x=y 'z~' $'a\tb' 'a:b' '$x' '*' 'é'`},
		{"git bash word with a line break", gitBash, "", "", sh + `claude --resume ` + resumeSession + ` --add-dir $'a\nb'`},
		{"git bash word with a slash", gitBash, "", "", sh + `claude --resume ` + resumeSession + ` --add-dir 'a/b'`},
		{"git bash word with a backslash", gitBash, "", "", sh + `claude --resume ` + resumeSession + ` --add-dir 'a\b'`},
		{"git bash variable with a slash", gitBash, keepAB, "AA BB", sh + `AA='a/b' claude --resume ` + resumeSession},
		{"git bash kept PATH", gitBash, keep, kept, sh + `AA=x claude --resume ` + resumeSession},
		{"git bash from usr/bin", usrBash, keepAB, "AA BB", sh + `AA='a b' claude --resume ` + resumeSession + ` --add-dir 'a b'`},
		{"git bash codex", gitBash, "", "", `REPORT_ARGV='codex|resume|` + resumeSession + `' codex resume ` + resumeSession},
		{"git bash reported path", usrBash, "", "", `REPORT_ARGV='` + filepath.Join(resumer(t), "claude.exe") + `|--resume|` + resumeSession + `' claude --resume ` + resumeSession},
		{"git bash odd directory", usrBash, "", "", sh + `PATH='` + strings.ReplaceAll(inBash(odd), "'", `'\''`) + `':"$PATH" claude --resume ` + resumeSession},
		{"git bash name in capitals", usrBash, "", "", sh + `PATH='` + inBash(upper) + `':"$PATH" claude --resume ` + resumeSession},
		{"cmd spaced directory", "cmd.exe", "", "", cmd + `set "PATH=` + spaced + `;%PATH%" & claude --resume ` + resumeSession},
		{"nu kept variables", nu, keepAB, "AA BB", nuEnv + `with-env {AA: 'C:\a b&c', BB: '%x%"y;a:b'} { claude --resume ` + resumeSession + ` }`},
		{"nu quoted words", nu, "", "", nuEnv + `claude --resume ` + resumeSession +
			` --add-dir 'a b' 'x"y' 'tr\"q' 'p%q%' 'a^b' 'a&b' '<x>' '!x' 'back\slash\' '' '(x)' "'s" 'a,b;c' x=y 'z~' "a\tb" 'end\\'`},
		{"nu word with a line break", nu, "", "", nuEnv + `claude --resume ` + resumeSession + ` --add-dir "a\nb"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath(tc.shell); err != nil {
				t.Skip(err)
			}
			// given
			// ... the shell, and a stand-in claude run in it that shows the variables a rule keeps, on Rex and on GoRex
			t.Setenv("SHOW_VARS", tc.show)
			work := testDir(t)
			servers := map[string]func(dir string) (*Client, func()){
				"Rex": func(dir string) (*Client, func()) {
					stop := runRex(t, bin, dir, "--restore=true")
					c, err := dialSocket(socketIn(dir))
					if err != nil {
						t.Fatal(err)
					}
					return c, func() { c.Close(); rexSaved(dir, time.Now()); stop() }
				},
				"GoRex": func(dir string) (*Client, func()) {
					c, done := serveAt(t, dir)
					return c, func() { c.Shutdown(); <-done }
				},
			}

			// when
			// ... each server stops and starts again
			got := map[string]winResumed{}
			for server, start := range servers {
				got[server] = resumeInWindows(t, tc.shell, tc.lua, work, tc.typed, start)
			}

			// then
			// ... GoRex started the shell as Rex did, and it ran the same program with the same arguments, variables and directory, or none
			if got["GoRex"] != got["Rex"] {
				t.Errorf("GoRex:\n%+v\nRex:\n%+v", got["GoRex"], got["Rex"])
			}
		})
	}
}

// rexSaved waits a while for Rex in dir to save its sessions after since:
// one stopped mid-save, as is common with a Git Bash block, can lose them.
func rexSaved(dir string, since time.Time) {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		saved, _ := filepath.Glob(filepath.Join(dir, "state", "servers", "*", "snapshot", "snapshot.db-wal"))
		for _, f := range saved {
			if fi, err := os.Stat(f); err == nil && fi.ModTime().After(since) {
				return
			}
		}
	}
}

// winResumed is what a restart brought back in a Windows shell: the
// shell's command line, less the script it was given, which is each
// server's own, and what the program said it was started with, if it
// started within a while.
type winResumed struct {
	line, argv string
}

// resumeInWindows runs typed in a block of shell in work, on a server
// start starts in a directory of its own with the trust rules lua sets,
// and once a rule trusts the program it runs, restarts the server and
// returns what came back.
func resumeInWindows(t *testing.T, shell, lua, work, typed string, start func(dir string) (*Client, func())) winResumed {
	t.Helper()
	dir := testDir(t)
	writeFile(t, filepath.Join(dir, "init.lua"), lua)
	c, stop := start(dir)
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{
		Shell: shell, Login: new(bool), Dir: work, Size: &TerminalSize{Columns: 1000, Rows: 30}, InitialInput: typed + "\r"}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	resumeRecords(t, c, sid, blocks[0], trustedOne)
	stop()
	c, stop = start(dir)
	defer stop()
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var screen struct {
		Content string `json:"content"`
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && !strings.Contains(screen.Content, "ARGV:"); time.Sleep(100 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"format": "text"}}, &screen)
	}
	var p processOut
	must(t, c, TerminalCreator+".process", map[string]any{"session_id": sid, "block_id": blocks[0]}, &p)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.Child.PID))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	line := regexp.MustCompile(`(?s) (-EncodedCommand|--execute|-c) .*`).ReplaceAllString(processCommandLine(h), " $1 …")
	return winResumed{line, regexp.MustCompile(`ARGV:.*`).FindString(screen.Content)}
}
