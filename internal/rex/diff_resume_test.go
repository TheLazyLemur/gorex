//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// resumer is the directory of the resumer stand-in, testdata/resumer,
// built once and copied as claude, codex, node, pi and vim, which TestMain removes.
func resumer(t *testing.T) string {
	t.Helper()
	resumerBuild.Do(func() {
		dir, err := os.MkdirTemp("", "gorex-resumer")
		if err != nil {
			resumerBuild.err = err
			return
		}
		resumerBuild.dir = dir
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, "claude"+exeSuffix), "./testdata/resumer")
		cmd.Env = append(os.Environ(), "HOME="+accountHome)
		if out, err := cmd.CombinedOutput(); err != nil {
			resumerBuild.err = fmt.Errorf("building the resumer: %v\n%s", err, out)
			return
		}
		b, _ := os.ReadFile(filepath.Join(dir, "claude"+exeSuffix))
		for _, name := range []string{"codex", "node", "pi", "vim"} {
			if err := os.WriteFile(filepath.Join(dir, name+exeSuffix), b, 0o755); err != nil {
				resumerBuild.err = err
			}
		}
	})
	if resumerBuild.err != nil {
		t.Fatal(resumerBuild.err)
	}
	return resumerBuild.dir
}

var resumerBuild struct {
	sync.Once
	dir string
	err error
}

// words is a report's argv: its words in base64, parted by commas.
func words(ws ...string) string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = base64.StdEncoding.EncodeToString([]byte(w))
	}
	return strings.Join(out, ",")
}

// resumeSession is the session ID of the scenarios' reports.
const resumeSession = "015d3962-6f9e-45c3-92bc-c7cef5068215"

// resumeScenario is a scenario of a stand-in agent, prog in bin, run in
// /tmp with env and args, which reports, then is asked for its records.
func resumeScenario(name, bin, prog, env, args string) scenario {
	return resumeScript(name, fmt.Sprintf("cd /tmp; QUIET=1 %s exec %s %s", env, filepath.Join(bin, prog), args))
}

// resumeScript is resumeScenario of a script. The title the stand-in
// sets once it has reported and the records' events are waited for each
// on its own: under load Rex may send the events after the title.
func resumeScript(name, script string) scenario {
	return scenario{name, []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram(script, "") + `}`},
		{observer, "events.block until MARK", `{"names":["title_changed"]}`},
		{observer, "events.block settled", `{"names":["program_resume_changed"]}`},
		{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
	}}
}

// resumeScenarios are the differential test's scenarios of OSC 7577:
// which reports make a record, which take it away, and which commands
// Rex's built-in rules trust from the command line a stand-in started
// with.
func resumeScenarios(bin string) []scenario {
	claude := words("claude", "--resume", resumeSession)
	raw := func(r1, r2 string) string {
		env := "REPORT_RAW='" + r1 + "'"
		if r2 != "" {
			env += " REPORT_RAW2='" + r2 + "'"
		}
		return env
	}
	argv := func(ws ...string) string { return "REPORT_ARGV='" + strings.Join(ws, "|") + "'" }
	cr := argv("claude", "--resume", resumeSession)
	sc := func(name, prog, env, args string) scenario {
		return resumeScenario("program resume "+name, bin, prog, env, args)
	}
	return []scenario{
		sc("no argv", "claude", raw("pid=PID:time=NOW:", ""), ""),
		sc("cleared", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "pid=PID:time=NOW:clear=1:"), ""),
		sc("rejected after", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "pid=PID:time=NOW:clear:"), ""),
		sc("cwd", "claude", raw("pid=PID:time=NOW:argv="+claude+":cwd=L3Vzcg==:", ""), ""),
		sc("fields in any order", "claude", raw("time=NOW:pid=PID:argv="+claude+":zz=1:", ""), ""),
		sc("bad mac", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "")+" REPORT_MAC=00", ""),
		sc("bel", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "")+" REPORT_BEL=1", ""),
		sc("not in the terminal", "claude", raw("pid=1:time=NOW:argv="+claude+":", ""), ""),
		sc("old time", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "pid=PID:time=1000:argv="+claude+":"), ""),
		sc("empty word", "claude", raw("pid=PID:time=NOW:argv="+claude+",:", ""), ""),
		sc("bad word", "claude", raw("pid=PID:time=NOW:argv="+claude+":", "pid=PID:time=NOW:argv=!!:"), ""),
		sc("leading zero", "claude", raw("pid=0PID:time=NOW:argv="+claude+":", ""), ""),
		sc("path", "claude", raw("pid=PID:time=NOW:argv="+words("/usr/bin/claude", "--resume", resumeSession)+":", ""), ""),
		sc("kept flags", "claude", cr, "--model opus --model=opus --dangerously-skip-permissions --add-dir a b c --debug api"),
		sc("dropped flags", "claude", cr, "--continue --file a b --from-pr 12 --from-pr --resume 7c1e0b52-93a4-4d1f-a6f0-2f4b8e1d9c33 'a prompt' -- --x"),
		sc("flag not listed", "claude", cr, "--unknown-flag"),
		sc("flag without value", "claude", cr, "--model"),
		sc("excepted word", "claude", cr, "mcp serve"),
		sc("program differs", "vim", cr, "--model opus"),
		// perl starts it as a child of its own, which running the command alone leaves out.
		resumeScript("program resume wrapped", "cd /tmp; QUIET=1 "+cr+" exec perl -e 'system(@ARGV)' "+filepath.Join(bin, "claude")),
		sc("codex ignores flags", "codex", argv("codex", "resume", resumeSession), "--model o3 exec hi"),
		sc("codex flags differ", "codex", argv("codex", "resume", resumeSession, "--foo"), ""),
		sc("no match", "claude", argv("claude", "--resume", "not-a-uuid"), ""),
		sc("reported flags", "claude", argv("claude", "--resume", resumeSession, "--model", "x"), ""),
		// Rex spells the directory as $PWD does only when $PWD is clean.
		sc("pwd not clean", "claude", cr+" PWD=/tmp/", ""),
		// A command line far longer than a terminal's line, as /restart starts Claude Code with.
		resumeScript("program resume long command line", "cd /usr; QUIET=1 "+cr+" exec "+filepath.Join(bin, "claude")+" --model opus --add-dir "+
			strings.Repeat("/usr/lib/"+strings.Repeat("d", 200)+" ", 40)),
	}
}

// withRules is sc run under the trust rules lua sets.
func withRules(lua string, sc scenario) scenario {
	sc.steps = append([]call{
		{actor, "config.use", `{"init.lua":{"text":` + jsonString(lua) + `}}`},
		{actor, "server.config_reload", `{}`},
	}, sc.steps...)
	return sc
}

// detectRules are trust rules that name programs that never report, as
// the stand-in started as vim or codex with NO_REPORT is.
const detectRules = `rex.set("resume.trust.vim", {command = {"vim", "-f", rex.match.any}, detect = true,
  flags = {["-n"] = {"keep", values = 1}, ["-q"] = "refuse", ["-b"] = {"drop", values = 1}}})
rex.set("resume.trust.codex", {command = {"codex"}, detect = true, run = {"nvim", "-R"}})
rex.set("resume.trust.claude", {command = {"claude", rex.match.any}, detect = true, dir = "/usr"})
`

// detectScenario is a scenario of a stand-in that never reports, started
// in /tmp as prog in bin with args, under detectRules: a block that runs
// it, once the server has made a record of it or not, and its records.
func detectScenario(name, bin, prog, args string) scenario {
	return withRules(detectRules, scenario{"program resume detected " + name, []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; NO_REPORT=1 exec "+filepath.Join(bin, prog)+" "+args, "") + `}`},
		{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
		{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
	}})
}

// detectScenarios are the differential test's scenarios of detect rules,
// run and refuse: which launch lines a rule names, what it keeps and
// drops, why it does not trust one, and how long a detected record lasts.
func detectScenarios(bin string) []scenario {
	vim := filepath.Join(bin, "vim")
	return []scenario{
		detectScenario("kept and dropped flags", bin, "vim", "-n 5 -b 6 -f y -n 7"),
		detectScenario("refused flag", bin, "vim", "-q -f y"),
		detectScenario("flag not listed", bin, "vim", "-c 5 -f y"),
		detectScenario("flag value", bin, "vim", "-f y -n"),
		detectScenario("extra argument", bin, "vim", "-f -- y"),
		detectScenario("run", bin, "codex", ""),
		detectScenario("dir not allowed", bin, "claude", "x"),
		// A shell that becomes the program, keeping its process, is
		// looked at again.
		withRules(detectRules, scenario{"program resume detected after exec", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; sleep 0.5; NO_REPORT=1 exec "+vim+" -f y", "") + `}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}}),
		// A line the rule does not name makes no record; the next block's does.
		withRules(detectRules, scenario{"program resume detected not named", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; NO_REPORT=1 exec "+vim+" y -f", "") + `}`},
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; NO_REPORT=1 exec "+vim+" -f y", "") + `}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}}),
		// A shell with job control runs it in the foreground until it is
		// killed; its record goes a while later.
		withRules(detectRules, scenario{"program resume detected leaves", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":{"block":{"flavor":"com.superlogical.terminal.shell","options":{"shell":"none","login":false,` +
				`"command":["` + bash + `","--norc","--noprofile","-i"],"cwd":"/tmp","size":{"columns":40,"rows":10},` +
				`"initial_input":` + jsonString("NO_REPORT=1 perl -e 'alarm 2; exec @ARGV' "+vim+" -f y\n") + `}}}}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{observer, "events.block until owner_exited", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}}),
		// A reload that turns detect off takes the record away: a
		// rules_changed of the record untrusted, then one of none, which
		// the observer may read a while after the first under load.
		withRules(detectRules, scenario{"program resume detected reload", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; NO_REPORT=1 exec "+vim+" -f y", "") + `}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{actor, "config.use", `{"init.lua":{"text":"rex.set(\"resume.trust.vim\", {command = {\"vim\", \"-f\"}})"}}`},
			{actor, "server.config_reload", `{}`},
			{observer, "events.block until reason:rules_changed records:[]]", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}}),
		// A reported launch line with a flag the rule refuses is not
		// trusted, and a rule with an any word names no reported command;
		// its launch line is one the rule does not name, so that the
		// report never races a detection.
		withRules(`rex.set("resume.trust.vim", {command = {"vim"}, flags = {["-q"] = "refuse"}})`,
			resumeScenario("program resume refused flag", bin, "vim", "REPORT_ARGV=vim", "-q")),
		withRules(detectRules, resumeScenario("program resume any word", bin, "vim", "REPORT_ARGV='vim|-f|y'", "y")),
	}
}

// matcherRules are trust rules that use the matchers' options: claude
// takes a prefixed UUID, codex a name, and vim a path inside /usr.
const matcherRules = `rex.set("resume.trust.claude", {command = {"claude", "--resume", rex.match.uuid {prefix = "T-"}}})
rex.set("resume.trust.codex", {command = {"codex", "--name", rex.match.name}})
rex.set("resume.trust.vim", {command = {"vim", rex.match.under("/usr")}})
`

// matcherDetectRules are detect rules of under and of an id with a
// prefix; the programs run in /usr, where /tmp's symlink does not show.
const matcherDetectRules = `rex.set("resume.trust.vim", {command = {"vim", rex.match.under("/usr/local")}, detect = true})
rex.set("resume.trust.codex", {command = {"codex", "--id", rex.match.id {prefix = "ses_"}}, detect = true})
`

// matcherScenarios are the differential test's scenarios of the matchers
// of resume rules: which words a prefix, name, id or under matches, in a
// command a program reports and in a launch line a rule detects.
func matcherScenarios(bin string) []scenario {
	type word struct{ name, word string }
	run := func(rules, name, cwd, prog string, env string) scenario {
		return withRules(rules, resumeScript("program resume matcher "+name, "cd "+cwd+"; QUIET=1 "+env+" exec "+filepath.Join(bin, prog)))
	}
	reported := func(rules, name, prog string, ws ...string) scenario {
		return run(rules, name, "/tmp", prog, "REPORT_ARGV='"+strings.Join(append([]string{prog}, ws...), "|")+"'")
	}
	detect := func(name, prog, args string) scenario {
		return withRules(matcherDetectRules, scenario{"program resume matcher detected " + name, []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /usr; NO_REPORT=1 exec "+filepath.Join(bin, prog)+" "+args, "") + `}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}})
	}
	long := func(n int) string { return strings.Repeat("a", n) }
	var out []scenario
	for _, w := range []word{
		{"prefix", "T-" + resumeSession}, {"no prefix", resumeSession}, {"prefix case", "t-" + resumeSession},
		{"prefix twice", "T-T-" + resumeSession}, {"prefix and name", "T-x"},
	} {
		out = append(out, reported(matcherRules, "uuid "+w.name, "claude", "--resume", w.word))
	}
	for _, w := range []word{
		{"plain", "my-proj"}, {"dots", "1234.tty.host"}, {"slash", "deploy/web"}, {"all marks", "a_b.c-d@e:f/g"},
		{"underscore start", "_x"}, {"dot start", ".x"}, {"dash start", "-x"}, {"absolute", "/x"}, {"relative", "./x"}, {"parent", "../x"},
		{"slash dot", "a/.b"}, {"slash slash", "a//b"}, {"slash end", "a/"}, {"space", "a b"}, {"accent", "café"}, {"digit start", "9"},
		{"255", long(255)}, {"256", long(256)},
	} {
		out = append(out, reported(matcherRules, "name "+w.name, "codex", "--name", w.word))
	}
	for _, w := range []word{
		{"plain", "/usr/bin/x"}, {"dir", "/usr"}, {"dir slash", "/usr/"}, {"sibling", "/usr2/x"}, {"parent", "/usr/../etc/x"},
		{"dot", "/usr/./x"}, {"back out", "/usr/bin/../x"}, {"back out of it", "/usr/bin/../../x"}, {"double slash", "/usr//x"},
		{"trailing slash", "/usr/x/"}, {"hidden", "/usr/.x"}, {"dots name", "/usr/..x"},
		{"relative", "x"}, {"relative dot", "./usr/x"}, {"deep", "/usr/a/b/c"}, {"root", "/"},
	} {
		out = append(out, reported(matcherRules, "under "+w.name, "vim", w.word))
	}
	slash := `rex.set("resume.trust.vim", {command = {"vim", rex.match.under("/usr/")}})`
	for _, w := range []word{{"inside", "/usr/bin/x"}, {"dir", "/usr"}, {"dir slash", "/usr/"}} {
		out = append(out, reported(slash, "under slash dir "+w.name, "vim", w.word))
	}
	// A detect rule's under, with a path reported as well.
	for _, w := range []word{{"relative", "local/x"}, {"absolute", "/usr/local/x"}, {"outside", "x"}} {
		out = append(out, run(matcherDetectRules, "under detect rule reports "+w.name, "/usr", "vim", "REPORT_ARGV='vim|"+w.word+"'"))
	}
	for _, w := range []word{
		{"relative", "local/x"}, {"absolute", "/usr/local/x"}, {"dir", "local"}, {"dot slash", "./local/x"}, {"parent", "../usr/local/x"},
		{"back out", "local/../x"}, {"back out in", "local/../local/x"}, {"dot", "local/./x"}, {"double slash", "local//x"}, {"trailing slash", "local/x/"},
		{"outside", "x"}, {"absolute outside", "/usr/x"}, {"absolute dir", "/usr/local"}, {"cwd", "."},
		{"absolute dot", "/usr/local/./x"}, {"absolute back out", "/usr/local/../local/x"}, {"absolute double slash", "/usr/local//x"},
	} {
		out = append(out, detect("under "+w.name, "vim", w.word))
	}
	for _, w := range []word{
		{"prefix", "ses_a1"}, {"prefix only", "ses_"}, {"no prefix", "a1"}, {"dot", "ses_a.b"}, {"128 after", "ses_" + long(128)},
		{"129 after", "ses_" + long(129)}, {"128 in all", "ses_" + long(124)},
	} {
		out = append(out, detect("id "+w.name, "codex", "--id "+w.word))
	}
	return out
}

// TestDifferentialResume runs the Program Resume scenarios against a
// throwaway Rex that keeps its sessions, as Rex gives its terminals a
// token only then, and a GoRex server.
func TestDifferentialResume(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("its scenarios run stand-ins from /bin/sh in /tmp, and its rules name Unix directories; TestDifferentialResumeWindows runs Program Resume in cmd.exe and PowerShell")
	}
	testHome(t)
	for _, sc := range slices.Concat(resumeScenarios(resumer(t)), detectScenarios(resumer(t)), matcherScenarios(resumer(t))) {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			differ(t, sc, "--restore=true")
		})
	}
}

// TestDifferentialResumeNushell checks that a program a rule trusts, run
// in nushell, comes back after a restart as on a throwaway Rex: as the
// shell's first job, from the same job, in a nushell Rex's probe accepts,
// and not at all in an older one.
func TestDifferentialResumeNushell(t *testing.T) {
	nu, err := exec.LookPath("nu")
	if err != nil {
		t.Skip("no nu on PATH")
	}
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	report := "REPORT_ARGV: 'claude|--resume|" + resumeSession + "'"
	for name, typed := range map[string]string{
		"kept variable": "with-env {" + report + ", CLAUDE_CONFIG_DIR: '/tmp/ccd'} { claude --resume " + resumeSession + " --model opus }",
		"quoted words":  "with-env {" + report + "} { claude --resume " + resumeSession + ` --add-dir 'a b' "it's" "x\ty" '' 1.5 é '$x' }`,
	} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... nushell, behind a stand-in that keeps what it is asked to source, and a stand-in claude run in it, on Rex and on GoRex
			resumeShells(t)
			servers := restartableServers(t, bin)

			// when
			// ... each server stops and starts again
			got := map[string]nuResumed{}
			for server, start := range servers {
				got[server] = resumeInNu(t, nu, typed, start)
			}

			// then
			// ... GoRex started nushell, ran its job and left the program in the foreground as Rex did
			if got["GoRex"] != got["Rex"] {
				t.Errorf("GoRex:\n%+v\nRex:\n%+v", got["GoRex"], got["Rex"])
			}
		})
	}
}

// restartableServers start a throwaway Rex that keeps its sessions, and
// a GoRex server, in a directory they are given.
func restartableServers(t *testing.T, bin string) map[string]func(dir string) (*Client, func()) {
	return map[string]func(dir string) (*Client, func()){
		"Rex": func(dir string) (*Client, func()) {
			stop := runRex(t, bin, dir, "--restore=true")
			c, err := dialSocket(filepath.Join(dir, "server.sock"))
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
}

// TestDifferentialThemeAfterRestart checks that a terminal whose owner
// sent set_theme answers colour queries with those colours once a server
// restarts it, before any client sends set_theme again, as on a
// throwaway Rex.
func TestDifferentialThemeAfterRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("its shell script is POSIX")
	}
	bin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	for name, start := range restartableServers(t, bin) {
		t.Run(name, func(t *testing.T) {
			// given
			// ... a terminal that was sent a theme, and its server stopped and started again
			resumeShells(t)
			dir := testDir(t)
			c, stop := start(dir)
			shell, err := exec.LookPath("zsh")
			if err != nil {
				t.Skipf("no zsh: %v", err)
			}
			sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
				Options: &BlockOptions{Shell: shell, Login: new(bool), Dir: testWork}}})
			must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
			must(t, c, tm("set_theme"), map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"background": "#102030"}}, nil)
			stop()
			c, stop = start(dir)
			defer stop()
			must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)

			// when
			// ... the restarted shell asks for the background colour
			waitForeground(t, c, sid, blocks[0], "zsh")
			must(t, c, tm("write"), map[string]any{"session_id": sid, "block_id": blocks[0], "args": map[string]any{"data": "stty raw -echo; printf '\\033]11;?\\007'; head -c 24 | cat -v\n"}}, nil)
			var screen struct {
				Content string `json:"content"`
			}
			for deadline := time.Now().Add(10 * time.Second); !strings.Contains(screen.Content, "rgb:") && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				must(t, c, tm("format"), map[string]any{"session_id": sid, "block_id": blocks[0], "unwrap": true}, &screen)
			}

			// then
			// ... it answers with the theme's
			if want := "^[]11;rgb:1010/2020/3030^G"; !strings.Contains(screen.Content, want) {
				t.Errorf("answered %q, want %q", screen.Content, want)
			}
		})
	}
}

// nuResumed is what a restart brought back in nushell: how nushell was
// asked to source a job, the job, its directory left out, and the
// foreground's name once it has settled.
type nuResumed struct {
	execute, job, foreground string
}

// resumeInNu runs typed in a nushell block, under a stand-in for nu, on
// a server start starts in a directory of its own, once a rule trusts
// the program it runs restarts the server, and returns what came back.
func resumeInNu(t *testing.T, nu, typed string, start func(dir string) (*Client, func())) nuResumed {
	t.Helper()
	dir, wrap := testDir(t), testDir(t)
	shell := filepath.Join(wrap, "nu")
	writeFile(t, shell, "#!/bin/sh\ncase $2 in \"source '\"*) p=${2#source \\'}; cp \"${p%\\'}\" "+wrap+"/job.nu; printf '%s %s' \"$1\" \"$2\" > "+wrap+"/execute;; esac\nexec "+nu+" \"$@\"\n")
	os.Chmod(shell, 0o755)
	c, stop := start(dir)
	sid, blocks := newSession(t, c, &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor,
		Options: &BlockOptions{Shell: shell, Login: new(bool), Dir: testWork, InitialInput: typed + "\n"}}})
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	resumeRecords(t, c, sid, blocks[0], trustedOne)
	stop()
	c, stop = start(dir)
	defer stop()
	must(t, c, "session.attach", map[string]any{"session_id": sid}, nil)
	var p processOut
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && (p.Foreground == nil || p.Foreground.Name != "claude"); time.Sleep(50 * time.Millisecond) {
		must(t, c, TerminalCreator+".process", map[string]any{"session_id": sid, "block_id": blocks[0]}, &p)
	}
	execute, _ := os.ReadFile(filepath.Join(wrap, "execute"))
	job, _ := os.ReadFile(filepath.Join(wrap, "job.nu"))
	jobDir := regexp.MustCompile(`'[^']*/resume-job-[0-9]+/`)
	escapedJobDir := regexp.MustCompile(`"[^"]*resume\\u\{2d\}job\\u\{2d\}[0-9]+"`)
	return nuResumed{jobDir.ReplaceAllString(string(execute), "'JOB/"), escapedJobDir.ReplaceAllString(string(job), `"JOB"`), p.Foreground.Name}
}

// TestDifferentialResumeProgramPath runs reports whose program's name or
// path a restart would run, under PATHs of the scenario's own, against a
// throwaway Rex and GoRex: the file a bare name finds, a reported path,
// a path that only ends in the program's name, and a name found only
// inside the directory the program runs in.
func TestDifferentialResumeProgramPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("its scenarios run stand-ins from /bin/sh, under Unix PATHs")
	}
	testHome(t)
	// The directories are real paths, as /tmp is a link on macOS.
	real := func(dir string) string {
		dir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return dir
	}
	bin, other, in := real(resumer(t)), real(testDir(t)), real(testDir(t))
	b, err := os.ReadFile(filepath.Join(bin, "claude"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(other, "claude"), filepath.Join(other, "codex"), filepath.Join(in, "claude")} {
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// An installed script, as npm's node launcher is, linked from a bin
	// directory: its interpreter reports the link's path.
	script := filepath.Join(other, "node_modules", "codex", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	writeMode(t, script, `#!/bin/sh
b64() { printf %s "$1" | base64 | tr -d '\n'; }
argv= IFS='|'
for w in $REPORT_ARGV; do argv="$argv${argv:+,}$(b64 "$w")"; done
IFS=' '
body="pid=$$:time=$(date +%s):argv=$argv:"
if command -v sha256sum >/dev/null; then sum=sha256sum; else sum='shasum -a 256'; fi
printf '\033]7577;%smac=%s\033\\' "$body" "$(printf %s "$body$OSC7577_TOKEN" | $sum | cut -d' ' -f1)"
sleep 0.3
printf '\033]2;MARK\007'
sleep 600
`, 0o755)
	launcher := filepath.Join(in, "codex")
	if err := os.Symlink(script, launcher); err != nil {
		t.Fatal(err)
	}
	sc := func(name, dir, path, report, prog string) scenario {
		return resumeScript("program resume program path "+name,
			fmt.Sprintf("export PATH=%s; cd %s; QUIET=1 REPORT_ARGV='%s' exec %s", path, dir, report, prog))
	}
	claude := "claude|--resume|" + resumeSession
	codex := func(first string) string { return first + "|resume|" + resumeSession }
	// Scripts named otherwise than the program, or in no bin directory.
	named := filepath.Join(other, "node_modules", "codex", "bin", "codex.js")
	outside := filepath.Join(other, "l", "codex")
	for _, p := range []string{named, outside} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(script, p); err != nil {
			t.Fatal(err)
		}
	}
	vim, node := filepath.Join(bin, "vim"), filepath.Join(bin, "node")
	elsewhere := filepath.Join(other, "vim")
	if err := os.WriteFile(elsewhere, b, 0o755); err != nil {
		t.Fatal(err)
	}
	// Interpreters, and a program by a link of another name.
	interpreter := func(name string) string {
		p := filepath.Join(other, "interpreters", name)
		writeMode(t, p, string(b), 0o755)
		return p + " "
	}
	python, zsh := interpreter("python3"), interpreter("zsh")
	renamed := filepath.Join(other, "renamed")
	if err := os.Symlink(filepath.Join(bin, "codex"), renamed); err != nil {
		t.Fatal(err)
	}
	byPath := `rex.set("resume.trust.vim", {command = {"` + vim + `", "-R"}})`
	detectPath := `rex.set("resume.trust.vim", {command = {"` + vim + `"}, detect = true})`
	for _, s := range []scenario{
		withRules(byPath, sc("rule with a path", other, "/usr/bin:/bin", vim+"|-R", vim+" -R")),
		withRules(byPath, sc("rule with a path, another file of its name", other, "/usr/bin:/bin", vim+"|-R", elsewhere+" -R")),
		withRules(byPath, sc("rule with a path, another program", other, "/usr/bin:/bin", vim+"|-R", filepath.Join(bin, "codex")+" -R")),
		withRules(detectPath, detectPathScenario("rule with a path", vim)),
		withRules(detectPath, detectPathScenario("rule with a path, another file of its name", elsewhere)),
		sc("script with an extension", bin, bin+":/usr/bin:/bin", codex("codex"), node+" "+named),
		sc("script in no bin directory", bin, bin+":/usr/bin:/bin", codex("codex"), node+" "+outside),
		// Only some flags may come before an interpreter's script, and any other word may be a flag's value.
		sc("node flag with a value", bin, bin+":/usr/bin:/bin", codex("codex"), node+" -r codex "+named),
		sc("node flag unknown", bin, bin+":/usr/bin:/bin", codex("codex"), node+" --import "+outside+" x"),
		sc("node no more flags", bin, bin+":/usr/bin:/bin", codex("codex"), node+" -- "+outside),
		sc("python module", bin, bin+":/usr/bin:/bin", codex("codex"), python+"-m codex"),
		sc("python flags", bin, bin+":/usr/bin:/bin", codex("codex"), python+"-u -B -- "+outside),
		sc("shell command", bin, bin+":/usr/bin:/bin", codex("codex"), zsh+"-lc codex"),
		sc("shell flags", bin, bin+":/usr/bin:/bin", codex("codex"), zsh+"-xe "+outside),
		sc("deno script", bin, bin+":/usr/bin:/bin", codex("codex"), interpreter("deno")+outside),
		sc("link of another name", bin, bin+":/usr/bin:/bin", codex("codex"), renamed),
		sc("login program", bin, bin+":/usr/bin:/bin", codex("codex"), "/bin/bash -c 'exec -a -codex "+filepath.Join(bin, "codex")+"' x"),
		sc("reported relative path", bin, bin+":/usr/bin:/bin", codex("./codex"), "./codex"),
		sc("reported link inside cwd", in, "/usr/bin:/bin", codex(launcher), launcher),
		sc("no PATH", bin, "x; unset PATH", codex("codex"), node+" "+outside),
		sc("no PATH, script of another name", bin, "x; unset PATH", codex("codex"), "/bin/bash -c 'exec -a codex "+node+" "+named+"' x"),
		sc("reported path not clean", other, "/usr/bin:/bin", codex(bin+"/./codex"), filepath.Join(bin, "codex")),
		sc("bare name", other, bin+":/usr/bin:/bin", claude, "claude"),
		sc("found outside cwd", in, other+":/usr/bin:/bin", claude, filepath.Join(bin, "claude")),
		sc("first found inside cwd", in, in+":"+other+":/usr/bin:/bin", claude, filepath.Join(bin, "claude")),
		sc("only inside cwd", in, in+":/usr/bin:/bin", claude, filepath.Join(bin, "claude")),
		sc("running inside cwd", in, in+":/usr/bin:/bin", claude, "claude"),
		sc("relative entry", other, ".:/usr/bin:/bin", claude, filepath.Join(bin, "claude")),
		sc("not found", other, "/usr/bin:/bin", claude, filepath.Join(bin, "claude")),
		sc("reported path", other, "/usr/bin:/bin", codex(filepath.Join(bin, "codex")), filepath.Join(bin, "codex")),
		sc("look-alike path", in, "/usr/bin:/bin", codex(filepath.Join(other, "codex")), filepath.Join(bin, "codex")),
		sc("missing path", in, "/usr/bin:/bin", codex("/nonexistent/codex"), filepath.Join(bin, "codex")),
		sc("launcher script", bin, "/usr/bin:/bin", codex(launcher), script),
		// node started with options before the script, as npm's programs are.
		sc("node options", bin, "/usr/bin:/bin", codex(launcher), filepath.Join(bin, "node")+" --enable-source-maps --max-old-space-size=4096 "+script),
	} {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			differ(t, s, "--restore=true")
		})
	}
}

// detectPathScenario runs prog, which never reports, and once the server
// has made a record of it asks for its records.
func detectPathScenario(name, prog string) scenario {
	return scenario{"program resume detected " + name, []call{
		{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram("cd /tmp; NO_REPORT=1 exec "+prog, "") + `}`},
		{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
		{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
	}}
}

// TestDifferentialResumeRenamed runs a program that renames its process
// on macOS, as pi does, so that its arguments are a title and padding,
// against a throwaway Rex and GoRex: a detect rule names it, and the
// record is the one Rex makes, the file a PATH of the process's own finds
// for it included, which its environment, after the padding, gives.
func TestDifferentialResumeRenamed(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("a process renames itself in its arguments' memory as macOS shows it")
	}
	testHome(t)
	bin, other := resumer(t), testDir(t)
	b, err := os.ReadFile(filepath.Join(bin, "pi"))
	if err != nil {
		t.Fatal(err)
	}
	// A pi that PATH finds before the running one, which only the
	// process's own PATH leads to.
	if err := os.WriteFile(filepath.Join(other, "pi"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	sc := withRules(`rex.set("resume.trust.pi", {command = {"pi"}, detect = true})`,
		scenario{"program resume detected renamed process", []call{
			{actor, "session.new_window", `{"session_id":"session#1","layout":` + shProgram(
				fmt.Sprintf("export PATH=%s:/usr/bin:/bin; cd /usr; NO_REPORT=1 RENAME_TO=pi exec %s --enable-source-maps y", other, filepath.Join(bin, "pi")), "") + `}`},
			{observer, "events.block until detected", `{"names":["program_resume_changed"]}`},
			{actor, tm("program_resume_records"), `{"session_id":"session#1","block_id":"block#1"}`},
		}})
	differ(t, sc, "--restore=true")
}
