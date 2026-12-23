//go:build darwin || freebsd || linux || windows

package rex

import (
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
// server and CLI, not those of the Rex the server was started from, as
// Rex's do, with the CLI's directory first on PATH, and that TERM_PROGRAM
// is Rex's.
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
	out := filepath.Join(dir, "env")
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("env", out, "sleep", "600"), Dir: testWork}}}
	_, blocks := newSession(t, c, layout)

	// when
	// ... the block has written its environment
	env := envWritten(out)

	// then
	// ... REX_BIN_DIR names GoRex's CLI's directory, first on PATH, REX_SERVER GoRex's socket's URL, REX_SESSION is gone, REX_CLIENT is passed on, and TERM_PROGRAM is rex
	named := []string{"REX_BIN_DIR", "REX_BLOCK", "REX_CLIENT", "REX_SERVER", "REX_SESSION", "TERM_PROGRAM"}
	got := slices.DeleteFunc(slices.Clone(env), func(kv string) bool { k, _, _ := strings.Cut(kv, "="); return !slices.Contains(named, k) })
	slices.Sort(got)
	bin := filepath.Join(dir, "bin")
	want := []string{"REX_BIN_DIR=" + bin, "REX_BLOCK=" + blocks[0], "REX_CLIENT=client:rex", "REX_SERVER=" + Endpoint(socketIn(dir)), "TERM_PROGRAM=rex"}
	if first, _, _ := strings.Cut(envValue(env, "PATH"), string(os.PathListSeparator)); !slices.Equal(got, want) || first != bin {
		t.Errorf("variables %q and PATH %s, want %q and %s first", got, envValue(env, "PATH"), want, bin)
	}
}

// TestDifferentialStartEnv checks that a server rex server start starts
// gives its terminals the variables of the starting shell Rex's does,
// Rex's own among them, and not the rest of that shell's.
func TestDifferentialStartEnv(t *testing.T) {
	// given
	// ... a starting shell with variables Rex's server keeps, on some systems or all, and others it drops, the outer terminal's and Rex's own among them, and for each CLI a socket no server listens on yet
	testHome(t)
	probe := map[string]string{"ODD_VAR": "odd", "EDITOR": "ed", "MAIL": "/nowhere", "LC_MESSAGES": "C", "TZ": "UTC", "all_proxy": "socks5://127.0.0.1:9",
		"DISPLAY": ":9", "WAYLAND_DISPLAY": "w", "XAUTHORITY": "/nowhere", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nowhere",
		"OneDrive": "od", "SESSIONNAME": "sn", "JAVA_HOME": "jh", "VCPKG_ROOT": "vr", "PROCESSOR_LEVEL": "99", "PROCESSOR_ZZ": "pz", "CLIENTNAME": "cn", "PROMPT": "pr",
		"LC_TERMINAL": "lt", "LC_TERMINAL_VERSION": "3"}
	for k, v := range probe {
		t.Setenv(k, v)
	}
	// The terminfo variables, which no CLI the tests run is given, go as the terminal's options, as does a REX_SERVER, which an option sets in Rex.
	options := []string{"--env", "TERMINFO=/nowhere/terminfo", "--env", "TERMINFO_DIRS=/nowhere/dirs", "--env", "REX_SERVER=unix:///nowhere/rex.sock"}
	probe["TERMINFO"], probe["TERMINFO_DIRS"], probe["REX_SERVER"] = "/nowhere/terminfo", "/nowhere/dirs", "unix:///nowhere/rex.sock"
	// Rex's variables, which the tests' CLIs are given none of, go to rex server start alone: one the terminal's own replaces, ones Rex drops, one it reads and one it does not.
	rexVars := []string{"REX_BLOCK=block:nowhere", "REX_SESSION=session:nowhere", "REX_TEST_RECONNECT_GRACE=1h", "REX_CLIENT=client:nowhere", "REX_ODD_VAR=odd"}
	for _, kv := range rexVars {
		k, v, _ := strings.Cut(kv, "=")
		probe[k] = v
	}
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
		if _, stderr, err := guardedCLI(t, bin, sock, rexVars, "", "server", "start", "--restore=false"); err != nil {
			t.Fatalf("%s's rex server start: %v: %s", name, err, stderr)
		}
		args := slices.Concat([]string{"new", "env", "--shell=none"}, options, []string{"--"}, standin("env", env, "sleep", "600"))
		if _, stderr, err := guardedCLI(t, bin, sock, nil, "", args...); err != nil {
			t.Fatalf("%s's rex %q: %v: %s", name, args, err, stderr)
		}
		for _, line := range envWritten(env) {
			if k, v, _ := strings.Cut(line, "="); probe[k] == v {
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

// TestDifferentialSearchPath checks that a terminal gets one search path,
// in the spelling Rex's gets, from a server whose environment spells it
// Path, as Windows's does: Windows's names are the same in any case, so
// a PATH set beside it is the same variable.
func TestDifferentialSearchPath(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows's names are the same in any case")
	}
	// given
	// ... an environment that spells the search path Path, and in it a throwaway Rex and a GoRex server with GoRex's CLI in bin, each putting its CLI's directory on it
	path := os.Getenv("PATH")
	t.Setenv("PATH", path)
	os.Unsetenv("PATH")
	os.Setenv("Path", path)
	testHome(t)
	rexDir, ourDir := startRex(t), testDir(t)
	o := DefaultOptions(ourDir)
	o.BinDir = filepath.Join(ourDir, "bin")
	c, _ := serveWith(t, o)
	defer c.Shutdown()
	rex, err := dialSocket(socketIn(rexDir))
	if err != nil {
		t.Fatal(err)
	}
	defer rex.Close()

	// when
	// ... a terminal on each that runs no shell writes its environment
	got := map[string][]string{}
	for name, srv := range map[string]*Client{"Rex": rex, "GoRex": c} {
		out := filepath.Join(testDir(t), "env")
		newSession(t, srv, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("env", out, "sleep", "600"), Dir: testWork}}})
		for _, kv := range envWritten(out) {
			if k, _, _ := strings.Cut(kv, "="); strings.EqualFold(k, "PATH") {
				got[name] = append(got[name], k)
			}
		}
	}

	// then
	// ... GoRex's terminal has one search path, spelt as Rex's is
	if len(got["GoRex"]) != 1 || !slices.Equal(got["GoRex"], got["Rex"]) {
		t.Errorf("GoRex's terminal has search paths %q, Rex's %q", got["GoRex"], got["Rex"])
	}
}

// TestLoginShell checks that a terminal starts the account's login shell
// as the account database holds it, and names it in SHELL, whatever SHELL
// the server was started with, as Rex does after a chsh; and that SHELL
// names it in a terminal running another shell too, as in Rex.
func TestLoginShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows' account database holds no login shell")
	}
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
			writeFile(t, filepath.Join(o.BinDir, tc.rexOpen+exeSuffix), "#!/bin/sh\n")
			if err := os.Chmod(filepath.Join(o.BinDir, tc.rexOpen+exeSuffix), 0o755); err != nil {
				t.Fatal(err)
			}
			c, _ := serveWith(t, o)
			defer c.Shutdown()

			// when
			// ... a block made with the case's variables writes its environment
			out := filepath.Join(dir, "env")
			layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: standin("env", out, "sleep", "600"), Dir: testWork, Env: tc.env}}}
			newSession(t, c, layout)
			env := envWritten(out)

			// then
			// ... BROWSER is what the case wants
			if got := "BROWSER=" + envValue(env, "BROWSER"); got != tc.want {
				t.Errorf("BROWSER is %q, want %q", got, tc.want)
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

// TestStartupSetsArgs checks that a startup file that replaces the
// shell's arguments, as set -- does, or that makes set and exec aliases
// or zsh's builtins POSIX's, leaves the program a terminal starts, with
// its words as they were, as in Rex. It is no differential: the tests start no
// login program on a Rex they cannot vouch for the startup files of.
func TestStartupSetsArgs(t *testing.T) {
	// given
	// ... a home whose startup files of zsh, bash and fish replace the arguments, and a GoRex server
	home := testHome(t)
	for file, line := range map[string]string{
		".zprofile":                "set -- anti\nsetopt posix_builtins\nalias set=false exec=false builtin=false command=false\n",
		".bash_profile":            "set -- anti\n",
		".bashrc":                  "set -- anti\nshopt -s expand_aliases\nalias set=false exec=false builtin=false\n",
		".config/fish/config.fish": "set argv anti\n",
	} {
		path := filepath.Join(home, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := serveAt(t, testDir(t))
	defer c.Shutdown()
	words := []string{"it's", "", "a\nb", "é", "!x", "$HOME `x` \"y\" \\z", "-a", "'"}
	want := "[it's][][a\nb][é][!x][$HOME `x` \"y\" \\z][-a][']"
	shells := map[string]BlockOptions{
		"zsh":                {Shell: "zsh"},
		"bash":               {Shell: "bash"},
		"bash interactively": {Shell: "bash", Interactive: true},
		"fish":               {Shell: "fish"},
	}

	// when
	// ... each runs, through each shell, a program that writes its arguments, awkward to quote, to a file
	for name, o := range shells {
		path, err := exec.LookPath(o.Shell)
		if err != nil {
			continue
		}
		out := filepath.Join(testDir(t), "out")
		o.Shell, o.Dir = path, testWork
		o.Command = append([]string{"/bin/sh", "-c", `f=$1; shift; printf '[%s]' "$@" > "$f.tmp"; mv "$f.tmp" "$f"; sleep 600`, "sh", out}, words...)
		newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &o}})
		var got string
		for deadline := time.Now().Add(10 * time.Second); got == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			b, _ := os.ReadFile(out)
			got = string(b)
		}

		// then
		// ... the program ran, with its arguments unchanged
		if got != want {
			t.Errorf("through %s the program wrote %q, want %q", name, got, want)
		}
	}
}
