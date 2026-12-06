//go:build darwin || freebsd || linux || windows

package rex

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRexVariables checks that a terminal's Rex variables name GoRex's own
// server and CLI, not those of the Rex the server was started from, the
// CLI's directory first on PATH, and that TERM_PROGRAM is Rex's.
func TestRexVariables(t *testing.T) {
	// given
	// ... a GoRex server started from inside a Rex terminal in another terminal app, with GoRex's CLI in bin, and a block that prints its Rex variables, TERM_PROGRAM and the first directory on its PATH
	t.Setenv("TERM_PROGRAM", "iTerm.app")
	t.Setenv("REX_SERVER", "unix:///elsewhere/rex/server.sock")
	t.Setenv("REX_SESSION", "session:rex")
	t.Setenv("REX_CLIENT", "client:rex")
	t.Setenv("REX_BIN_DIR", "/elsewhere/rex/bin")
	dir := testDir(t)
	testHome(t)
	o := DefaultOptions(dir)
	o.BinDir = filepath.Join(dir, "bin")
	c, _ := serveWith(t, o)
	defer c.Shutdown()
	script := `env | grep -e '^REX_' -e '^TERM_PROGRAM=' | sort; echo "PATH=${PATH%%:*}"; echo END; sleep 600`
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}, Dir: testWork}}}
	sid, blocks := newSession(t, c, layout)
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

	// when
	// ... the block's screen is read once it has printed them
	var out formatOut
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.Content, "END") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &out)
	}

	// then
	// ... only REX_BIN_DIR, REX_BLOCK and REX_SERVER are set, REX_BIN_DIR naming GoRex's CLI's directory, first on PATH, REX_SERVER GoRex's socket as a unix:// URL, and TERM_PROGRAM is rex
	sock := "unix://" + (&url.URL{Path: filepath.Join(dir, "server.sock")}).EscapedPath()
	bin := filepath.Join(dir, "bin")
	want := "REX_BIN_DIR=" + bin + "\nREX_BLOCK=" + blocks[0] + "\nREX_SERVER=" + sock + "\nTERM_PROGRAM=rex\nPATH=" + bin + "\nEND"
	if got := strings.TrimSpace(out.Content); got != want {
		t.Errorf("variables\n%s\nwant\n%s", got, want)
	}
}

// TestDifferentialStartEnv checks that a server rex server start starts
// gives its terminals the variables of the starting shell Rex's does,
// and not the rest of that shell's.
func TestDifferentialStartEnv(t *testing.T) {
	// given
	// ... a starting shell with variables Rex's server keeps, on some systems or all, and others it drops, the outer terminal's among them, and for each CLI a socket no server listens on yet
	testHome(t)
	probe := map[string]string{"ODD_VAR": "odd", "EDITOR": "ed", "MAIL": "/nowhere", "LC_MESSAGES": "C", "TZ": "UTC", "all_proxy": "socks5://127.0.0.1:9",
		"DISPLAY": ":9", "WAYLAND_DISPLAY": "w", "XAUTHORITY": "/nowhere", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nowhere",
		"OneDrive": "od", "SESSIONNAME": "sn", "JAVA_HOME": "jh", "VCPKG_ROOT": "vr", "PROCESSOR_LEVEL": "99", "PROCESSOR_ZZ": "pz", "CLIENTNAME": "cn", "PROMPT": "pr",
		"LC_TERMINAL": "lt", "LC_TERMINAL_VERSION": "3"}
	for k, v := range probe {
		t.Setenv(k, v)
	}
	// The terminfo variables, which no CLI the tests run is given, go as the terminal's options.
	options := []string{"--env", "TERMINFO=/nowhere/terminfo", "--env", "TERMINFO_DIRS=/nowhere/dirs"}
	probe["TERMINFO"], probe["TERMINFO_DIRS"] = "/nowhere/terminfo", "/nowhere/dirs"
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	bins := map[string]string{"Rex": rexBin, "GoRex": gorexCLIBin(t)}

	// when
	// ... each CLI starts its server, and a terminal there that runs no shell writes its environment to a file
	got := map[string][]string{}
	for name, bin := range bins {
		dir := testDir(t)
		sock, env := socketIn(dir), filepath.Join(dir, "env")
		t.Cleanup(func() { stopAt(sock) })
		dump := map[bool][]string{false: {"/bin/sh", "-c", `env > "$0.tmp"; mv "$0.tmp" "$0"; sleep 600`, env},
			true: {"cmd.exe", "/c", "set > " + env + ".tmp && move /y " + env + ".tmp " + env + " >nul && ping -n 600 127.0.0.1 >nul"}}[runtime.GOOS == "windows"]
		for _, args := range [][]string{{"server", "start", "--restore=false"}, slices.Concat([]string{"new", "env", "--shell=none"}, options, []string{"--"}, dump)} {
			if _, stderr, err := guardedCLI(t, bin, sock, nil, "", args...); err != nil {
				t.Fatalf("%s's rex %q: %v: %s", name, args, err, stderr)
			}
		}
		var b []byte
		for deadline := time.Now().Add(10 * time.Second); len(b) == 0 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			b, _ = os.ReadFile(env)
		}
		for line := range strings.Lines(string(b)) {
			if k, v, _ := strings.Cut(strings.TrimSpace(line), "="); probe[k] == v {
				got[name] = append(got[name], k)
			}
		}
		slices.Sort(got[name])
	}

	// then
	// ... the terminals of both have the same of them, and some
	if !slices.Equal(got["GoRex"], got["Rex"]) || len(got["Rex"]) == 0 {
		t.Errorf("GoRex's terminal has %q of the starting shell's variables, Rex's %q", got["GoRex"], got["Rex"])
	}
}

// TestLoginShell checks that a terminal starts the account's login shell
// as the account database holds it, and names it in SHELL, whatever SHELL
// the server was started with, as Rex does after a chsh; and that SHELL
// names it in a terminal running another shell too, as in Rex.
func TestLoginShell(t *testing.T) {
	// given
	// ... the account's login shell, read as Rex reads it, and a GoRex server started, as before a chsh, with SHELL naming another
	out, err := exec.Command("/bin/sh", "-c", `if command -v dscl >/dev/null; then dscl . -read "/Users/$(id -un)" UserShell | sed 's/^UserShell: //'; else getent passwd "$(id -u)" | cut -d: -f7; fi`).Output()
	if err != nil {
		t.Fatal(err)
	}
	account := strings.TrimSpace(string(out))
	t.Setenv("SHELL", "/nonexistent/sh")
	testHome(t)
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()

	// when
	// ... a block that names no shell, and one that runs /bin/sh, print their SHELL and the name they were started under
	typed := `echo "SHELL=$SHELL ARG0=$0"` + "\n"
	sid, blocks := newSession(t, c, &LayoutNode{Split: &LayoutSplit{Direction: "horizontal",
		Before: &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Dir: testWork, InitialInput: typed}}},
		After:  &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "/bin/sh", Dir: testWork, InitialInput: typed}}}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	printed := regexp.MustCompile(`SHELL=/\S* ARG0=\S+`)
	got := make([]string, len(blocks))
	for i, id := range blocks {
		var screen formatOut
		for deadline := time.Now().Add(5 * time.Second); !printed.MatchString(screen.Content) && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": id, "args": map[string]any{"trim": true}}, &screen)
		}
		got[i] = printed.FindString(screen.Content)
	}

	// then
	// ... the first is the account's shell, started as a login shell, and both name it in SHELL
	want := []string{"SHELL=" + account + " ARG0=-" + filepath.Base(account), "SHELL=" + account + " ARG0=-sh"}
	if !slices.Equal(got, want) {
		t.Errorf("the shells printed %q, want %q", got, want)
	}
}

// TestBrowser checks that terminals get BROWSER=rex-open, as Rex's do,
// when GoRex's CLI has rex-open beside it, unless BROWSER is set already
// or the server's REX_BROWSER is off.
func TestBrowser(t *testing.T) {
	cases := []struct {
		name, rexOpen, serverBrowser, rexBrowser string
		env                                      EnvVars
		want                                     string
	}{
		{"rex-open beside the CLI", "rex-open", "", "", nil, "BROWSER=rex-open"},
		{"no rex-open beside the CLI", "other", "", "", nil, "BROWSER="},
		{"BROWSER set in the server's environment", "rex-open", "firefox", "", nil, "BROWSER=firefox"},
		{"BROWSER set by the block's options", "rex-open", "", "", EnvVars{"BROWSER": new("lynx")}, "BROWSER=lynx"},
		{"REX_BROWSER off", "rex-open", "", "off", nil, "BROWSER="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// given
			// ... a GoRex server whose CLI's directory holds tc.rexOpen, started with BROWSER and REX_BROWSER as the case gives them
			t.Setenv("BROWSER", tc.serverBrowser)
			t.Setenv("REX_BROWSER", tc.rexBrowser)
			dir := testDir(t)
			testHome(t)
			o := DefaultOptions(dir)
			o.BinDir = filepath.Join(dir, "bin")
			writeFile(t, filepath.Join(o.BinDir, tc.rexOpen), "#!/bin/sh\n")
			if err := os.Chmod(filepath.Join(o.BinDir, tc.rexOpen), 0o755); err != nil {
				t.Fatal(err)
			}
			c, _ := serveWith(t, o)
			defer c.Shutdown()

			// when
			// ... a block made with the case's variables prints its BROWSER
			script := `echo "BROWSER=$BROWSER"; echo END; sleep 600`
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: []string{"/bin/sh", "-c", script}, Dir: testWork, Env: tc.env}}}
			sid, blocks := newSession(t, c, layout)
			must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
			var out formatOut
			for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.Content, "END") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				must(t, c, TerminalCreator+".format", map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"trim": true}}, &out)
			}

			// then
			// ... BROWSER is what the case wants
			if got := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(out.Content), "END")); got != tc.want {
				t.Errorf("printed %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDifferentialNushellArgs checks that a command run through nushell
// gets its arguments as given, true, null and flags too, on a throwaway
// Rex and a GoRex server: through Rex's trampoline where nushell runs it,
// else started directly.
func TestDifferentialNushellArgs(t *testing.T) {
	// given
	// ... a throwaway Rex and a GoRex server, and nushell
	nu, err := exec.LookPath("nu")
	if err != nil {
		t.Skip("no nu on PATH")
	}
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	c, _ := serveAt(t, ourDir)
	defer c.Shutdown()
	rex, err := dialSocket(socketIn(rexDir))
	if err != nil {
		t.Fatal(err)
	}
	defer rex.Close()
	args := []string{"true", "false", "null", "--flag", "-x", "a b", "", "$HOME", "x*", "1.5", "[1]"}

	// when
	// ... each runs, through nushell, a program that writes its arguments to a file
	got := map[string]string{}
	for name, srv := range map[string]*Client{"Rex": rex, "GoRex": c} {
		out := filepath.Join(testDir(t), "args")
		cmd := append([]string{"/bin/sh", "-c", `f=$1; shift; printf '[%s]' "$@" > "$f.tmp"; mv "$f.tmp" "$f"; sleep 600`, "sh", out}, args...)
		newSession(t, srv, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: nu, Login: new(bool), Command: cmd, Dir: testWork}}})
		for deadline := time.Now().Add(10 * time.Second); got[name] == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			b, _ := os.ReadFile(out)
			got[name] = string(b)
		}
	}

	// then
	// ... each got them unchanged
	want := "[true][false][null][--flag][-x][a b][][$HOME][x*][1.5][[1]]"
	for _, name := range []string{"Rex", "GoRex"} {
		if got[name] != want {
			t.Errorf("%s's program got %s, want %s", name, got[name], want)
		}
	}
}
