package rex

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// TestDifferentialResumeWindows checks that a program a rule trusts, run
// in cmd.exe or PowerShell, comes back after a restart as on a throwaway
// Rex: from the same command line, as the same program with the same
// arguments, or not at all where Rex's does not resume it.
func TestDifferentialResumeWindows(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	resumeShells(t)
	root := os.Getenv("SystemRoot")
	t.Setenv("PATH", strings.Join([]string{resumer(t), root + `\System32`, root, root + `\System32\WindowsPowerShell\v1.0`}, ";"))
	// The servers add to a terminal's PATH differently, so the program is given its own.
	path := resumer(t) + ";" + root + `\System32`
	keep := `rex.set("resume.trust.claude", {command = {"claude", "--resume", rex.match.uuid}, env = {AA = "keep", BB = "keep", PATH = "keep"}})`
	ps := "$env:REPORT_ARGV='claude|--resume|" + resumeSession + "'; "
	cmd := `set "REPORT_ARGV=claude|--resume|` + resumeSession + `" & `
	cases := []struct{ name, shell, lua, typed string }{
		{"powershell kept variables", "powershell.exe", keep, ps + `$env:AA='C:\a b&c'; $env:BB='%x%"y'; $env:PATH='` + path + `'; claude --resume ` + resumeSession},
		{"powershell quoted words", "powershell.exe", "", ps + `$env:T="a` + "`t" + `b"; claude --% --resume ` + resumeSession +
			` --add-dir "a b" x\"y tr\\\"q p%q% a^b "a&b" "<x>" !x back\slash\ "" (x) 's a,b;c x=y z~ "%T%" "end\\"`},
		{"powershell word a batch file cannot take", "powershell.exe", "", ps + `$env:N="a` + "`n" + `b"; claude --% --resume ` + resumeSession + ` --add-dir "%N%"`},
		{"cmd kept variables", "cmd.exe", keep, cmd + `set "AA=C:\a b&c^d|e<f>g(h)%i%" & set "BB=x=y;z" & set "PATH=` + path + `" & claude --resume ` + resumeSession},
		{"cmd quoted words", "cmd.exe", "", cmd + `claude --resume ` + resumeSession +
			` --add-dir a=b a;b a,b a\b a%b% "" "a b" z\"z "a\" b" "a b\\" #$*+-./:?@[]_` + "`" + `{}~`},
		{"cmd word it reads", "cmd.exe", "", cmd + `claude --resume ` + resumeSession + ` --add-dir "z&z"`},
		{"cmd variable it reads", "cmd.exe", keep, cmd + `set "AA=x!y" & claude --resume ` + resumeSession},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// given
			// ... the shell, and a stand-in claude run in it, on Rex and on GoRex
			work := testDir(t)
			servers := map[string]func(dir string) (*Client, func()){
				"Rex": func(dir string) (*Client, func()) {
					stop := runRex(t, bin, dir, "--restore=true")
					c, err := dialSocket(socketIn(dir))
					if err != nil {
						t.Fatal(err)
					}
					return c, func() { c.Close(); stop() }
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
			// ... GoRex started the shell with the command line Rex did, and it ran the same program, or none
			if got["GoRex"] != got["Rex"] {
				t.Errorf("GoRex:\n%+v\nRex:\n%+v", got["GoRex"], got["Rex"])
			}
		})
	}
}

// winResumed is what a restart brought back in a Windows shell: the
// shell's command line, an encoded command decoded, and what the program
// said it was started with, if it started within a while.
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
		Shell: shell, Login: new(bool), Dir: work, Size: &TerminalSize{Columns: 400, Rows: 30}, InitialInput: typed + "\r"}}})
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
	line := regexp.MustCompile(`-EncodedCommand \S+`).ReplaceAllStringFunc(processCommandLine(h), func(s string) string {
		b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "-EncodedCommand "))
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		return "-EncodedCommand <<\n" + string(utf16.Decode(u)) + "\n>>"
	})
	return winResumed{line, regexp.MustCompile(`ARGV:.*`).FindString(screen.Content)}
}
