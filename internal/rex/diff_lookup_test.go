//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// lookupFolder is a folder of directories that each hold a program tool
// and one of their own, and on Windows one whose programs' names are
// spelt in several ways and have several extensions.
func lookupFolder(t *testing.T) string {
	t.Helper()
	root := testDir(t)
	exe, err := os.ReadFile(standinBin)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte, mode os.FileMode) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, mode); err != nil {
			t.Fatal(err)
		}
	}
	for dir, own := range map[string]string{"a": "ina", "b": "inb", "c": "inc", "d;e": "ind", "d": "half", "s p": "ins"} {
		put(filepath.Join(dir, "tool"+exeSuffix), exe, 0o755)
		put(filepath.Join(dir, own+exeSuffix), exe, 0o755)
	}
	if runtime.GOOS != "windows" {
		// Found first, and no programs.
		put("a/inb", exe, 0o644)
		put("a/inc/file", nil, 0o644)
		return root
	}
	batch := []byte("@\"" + standinBin + "\" sleep 600\r\n")
	for _, name := range []string{"MiXed.ExE", "LOUD.EXE", "dots.v1.exe", "weird.bat.exe", "plain", "script.txt", "Multi.com", "Multi.exe"} {
		put(filepath.Join("MiXed", name), exe, 0o755)
	}
	for _, name := range []string{"BaTch.Cmd", "two.BAT", "Multi.bat", "Multi.cmd"} {
		put(filepath.Join("MiXed", name), batch, 0o755)
	}
	return root
}

// lookupPaths are the PATHs programs are looked up in, / their separator
// and <r> lookupFolder's root: entries quoted, half quoted and relative,
// and PATHs made of quotes and separators at random. On Unix, where a
// quote is a letter as any other, colons part them.
func lookupPaths(root string) []string {
	paths := []string{
		`<r>/a;<r>/b;<r>/c`,
		`"<r>/a;<r>/b;<r>/c`, `<r>/a;"<r>/b;<r>/c`, `<r>/a;<r>/b;"<r>/c`, `<r>/a;<r>/b";<r>/c`, `<r>/a";<r>/b;<r>/c`,
		`<r>/a;<r>/b;<r>/c"`, `<r>/"a;<r>/b;<r>/c`, `"<r>/a;"<r>/b;<r>/c`, `<r>/a;";<r>/b;<r>/c`, `";<r>/b`, `"`, `""`, `"";<r>/b`,
		`"<r>/a";<r>/b;<r>/c`, `<r>/a;"<r>/b";"<r>/c"`, `"<r>/d;e";<r>/c`, `<r>/d;e;<r>/c`, `<r>/a;<r>/"d;e";<r>/c`,
		`"<r>/d;e";"<r>/b;<r>/c`, `"<r>/a;"<r>/d;e";<r>/c`, `<r>/a";"<r>/d;e";<r>/c`, `<r>/a;"<r>/d;e;<r>/c`, `"<r>/d;e";<r>/b"`,
		`;;<r>/a;;<r>/b;`, ` <r>/a ; <r>/b `, `<r>/a/;<r>/b`, `a;<r>/c`, `./a;<r>/c`, `.;<r>/c`, `%ROOT%/a;<r>/b`, `<r>/nope;<r>/s p;<r>/a`, ``,
	}
	random := rand.New(rand.NewPCG(363, 0))
	pieces := []string{`<r>/a`, `<r>/b`, `<r>/c`, `<r>/d;e`, `"<r>/d;e"`, `"<r>/b"`, `"`, `"`, `;`, `;`, `;`, `;`, `<r>/s p`}
	for range 40 {
		var b strings.Builder
		for range 3 + random.IntN(8) {
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		paths = append(paths, b.String())
	}
	for i, p := range paths {
		if runtime.GOOS != "windows" {
			p = strings.ReplaceAll(p, ";", ":")
		}
		paths[i] = strings.ReplaceAll(filepath.FromSlash(p), "<r>", root)
	}
	return paths
}

// lookupNames are the programs looked up in each of lookupPaths.
var lookupNames = []string{"tool", "ina", "inb", "inc", "ind", "half", "ins"}

// startedFile starts a block with o on c and gives the file it runs and
// the name it was given, or why there is none, less the words each server
// has round it.
func startedFile(t *testing.T, c *Client, o BlockOptions) string {
	t.Helper()
	steps := "sleep 600"
	env := EnvVars{"STANDIN_STEPS": &steps}
	for k, v := range o.Env {
		env[k] = v
	}
	o.Env, o.Login = env, new(bool)
	var created struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	err := c.Call("session.create", map[string]any{"initial_windows": []map[string]any{{"layout": &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &o}}}}}, &created)
	if err != nil {
		if m := regexp.MustCompile(`executable ".*" not found in PATH`).FindString(err.Error()); m != "" {
			return m
		}
		// A path's reason alone: preview.3 names the path as given on Unix, preview.2 and GoRex from the block's directory.
		return err.Error()[strings.LastIndex(err.Error(), ": ")+1:]
	}
	defer c.Call("session.destroy", map[string]any{"session_id": created.ID}, nil)
	must(t, c, "session.attach", map[string]any{"session_id": created.ID}, nil)
	var p processOut
	// Rex's launcher, rex itself, becomes the program.
	starting := func() bool {
		return p.Child == nil || p.Child.Path == "" || strings.HasPrefix(filepath.Base(p.Child.Path), "rex")
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && starting(); time.Sleep(10 * time.Millisecond) {
		must(t, c, tm("process"), map[string]any{"session_id": created.ID, "block_id": created.Windows[0].BlockIDs[0]}, &p)
	}
	if p.Child == nil {
		return "no process"
	}
	return p.Child.Path + " as " + p.Child.Argv0
}

// onBoth runs f on a throwaway Rex and on a GoRex server, each with the
// configuration lua, and reports each line of what it says that differs.
func onBoth(t *testing.T, lua string, f func(c *Client) []string) {
	t.Helper()
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	rexDir, ourDir := testDir(t), testDir(t)
	writeFile(t, filepath.Join(rexDir, "init.lua"), lua)
	writeFile(t, filepath.Join(ourDir, "init.lua"), lua)
	// Rex makes no resume records without --restore=true.
	runRex(t, bin, rexDir, "--restore=true")
	theirs, err := dialSocket(socketIn(rexDir))
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	ours, _ := serveAt(t, ourDir)
	defer ours.Shutdown()
	want, got := f(theirs), f(ours)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Rex:   %s\nGoRex: %s", want[i], got[i])
		}
	}
}

// TestDifferentialBlockLookup looks programs up for blocks in the PATHs
// their env gives, and on Windows names spelt in several ways with
// several PATHEXTs.
func TestDifferentialBlockLookup(t *testing.T) {
	// given
	// ... a folder of programs
	root := lookupFolder(t)
	var cases []BlockOptions
	for _, path := range lookupPaths(root) {
		for _, name := range lookupNames {
			cases = append(cases, BlockOptions{Command: []string{name}, Env: EnvVars{"PATH": &path}})
		}
	}
	for _, name := range []string{"./tool", "../a/tool", "b/inb", "./b/inb", "b/nope", filepath.Join(root, "b", "inb"), "", "tool"} {
		cases = append(cases, BlockOptions{Command: []string{name}})
	}
	cases = append(cases, extensionCases(filepath.Join(root, "mixed"))...)

	// when
	// ... Rex and GoRex start a block with each
	// then
	// ... each block runs the same file by the same name on both, or fails the same way
	onBoth(t, "", func(c *Client) []string {
		var out []string
		for _, o := range cases {
			o.Shell, o.Dir = "none", filepath.Join(root, "a")
			env := ""
			for _, k := range slices.Sorted(maps.Keys(o.Env)) {
				env += k + "=" + *o.Env[k] + " "
			}
			out = append(out, fmt.Sprintf("%s%q: %s", env, o.Command, startedFile(t, c, o)))
		}
		return out
	})
}

// TestDifferentialShellNames starts shells by bare name and by path, in
// one case or another, alone and with arguments.
func TestDifferentialShellNames(t *testing.T) {
	// given
	// ... shells every system has, by the names that find them; not sh, which becomes bash on macOS
	shells := []string{"bash", "/bin/bash"}
	args := []string{"-c", "sleep 600; :"}
	if runtime.GOOS == "windows" {
		sys := os.Getenv("SystemRoot") + `\System32`
		shells = []string{"powershell.exe", "powershell", "PowerShell.EXE", "cmd.exe", "cmd", "CMD.EXE", "pwsh", "pwsh.exe", "bash", "bash.exe", "BASH.EXE",
			sys + `\cmd.exe`, strings.ToLower(sys) + `\CMD`, filepath.ToSlash(sys) + "/cmd.exe", sys + `\nosuch.exe`}
		args = []string{"/k", "echo hi"}
	}

	// when
	// ... Rex and GoRex start each as a block's shell, with arguments and as its command
	// then
	// ... each is the same file, by the same name
	onBoth(t, "", func(c *Client) []string {
		var out []string
		for _, sh := range shells {
			out = append(out, sh+": "+startedFile(t, c, BlockOptions{Shell: sh}),
				sh+" with arguments: "+startedFile(t, c, BlockOptions{Shell: sh, Args: args}),
				sh+" as command: "+startedFile(t, c, BlockOptions{Shell: "none", Command: append([]string{sh}, args...)}))
		}
		return out
	})
}

// extensionCases are, on Windows, programs of lookupFolder's MiXed, at
// mixed, asked for under several names with several PATHEXTs.
func extensionCases(mixed string) []BlockOptions {
	if runtime.GOOS != "windows" {
		return nil
	}
	var cases []BlockOptions
	for _, ext := range []string{"", ".COM;.EXE;.BAT;.CMD", ".CMD;.BAT;.EXE;.COM", "EXE;CMD", ".exe;.cmd", ";;.EXE;", ".BAT", ".TXT;.EXE", ".EXE ;.CMD"} {
		for _, name := range extensionNames {
			cases = append(cases, BlockOptions{Command: []string{name}, Env: EnvVars{"PATH": &mixed, "PATHEXT": &ext}})
		}
	}
	return cases
}

// extensionNames are names for the programs of lookupFolder's MiXed.
var extensionNames = []string{"mixed", "MIXED", "mixed.exe", "MIXED.EXE", "MiXed.ExE", "loud", "batch", "batch.cmd", "BATCH.CMD", "two", "two.bat", "dots.v1", "dots.v1.exe",
	"plain", "plain.", "script", "script.txt", "weird", "weird.bat", "weird.bat.exe", "multi", "multi.", "multi.cmd", "multi.com", "nope", "nope.exe", `"mixed"`, " mixed"}

// TestDifferentialExecLookup looks the same programs up for rex.exec, in
// both CLIs' rex do.
func TestDifferentialExecLookup(t *testing.T) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... a script that runs each program with each PATH and prints the file it runs
	root := lookupFolder(t)
	var lua strings.Builder
	lua.WriteString(`local function try(name, env)
  env.STANDIN_STEPS = "self"
  local r, err = rex.exec({ name }, { env = env, cwd = ` + strconv.Quote(root) + ` })
  print(name .. " " .. env.PATH .. " " .. (env.PATHEXT or "") .. ": " .. (r and r.stdout .. " code " .. tostring(r.code) or tostring(err)))
end
`)
	for _, path := range lookupPaths(root) {
		for _, name := range lookupNames {
			fmt.Fprintf(&lua, "try(%q, { PATH = %q })\n", name, path)
		}
	}
	for _, o := range extensionCases(filepath.Join(root, "mixed")) {
		fmt.Fprintf(&lua, "try(%q, { PATH = %q, PATHEXT = %q })\n", o.Command[0], *o.Env["PATH"], *o.Env["PATHEXT"])
	}
	script := filepath.Join(testDir(t), "lookup.lua")
	writeFile(t, script, lua.String())
	server := startRex(t)
	run := func(bin string) []string {
		out, errOut, err := guardedCLI(t, bin, socketIn(server), nil, "", "do", script)
		if err != nil {
			t.Fatalf("%s: %v\n%s", bin, err, errOut)
		}
		return strings.Split(out, "\n")
	}

	// when
	// ... each CLI runs it
	rex, ours := run(bin), run(gorexCLIBin(t))

	// then
	// ... each program was found at the same place by both, or by neither
	if len(rex) != len(ours) {
		t.Fatalf("Rex printed %d lines, GoRex %d", len(rex), len(ours))
	}
	for i := range rex {
		if ours[i] != rex[i] {
			t.Errorf("Rex:   %s\nGoRex: %s", rex[i], ours[i])
		}
	}
}
