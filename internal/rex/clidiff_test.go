//go:build darwin || freebsd || linux || windows

package rex

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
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

// cliCase is a command line run through Rex's CLI and GoRex's against the
// same server.
type cliCase struct {
	args []string
	// setup changes the server once, before the command runs; before
	// changes it before the command too, so that a command that changes
	// the server finds it as the case means. Each CLI runs the cases
	// against a server of its own.
	setup, before func(t *testing.T, c *Client)
	// env gives the terminal's Rex variables, after before; stdin is
	// piped to the command. <dir> in a value is the directory of the
	// server's socket.
	env   func() []string
	stdin string
	// files are written in the directory of the server's socket, by their
	// paths from it, before the command runs; one whose text is gone is
	// removed. The server's configuration file is init.lua there.
	files map[string]string
	// prepare makes more of that directory, with what files cannot: links,
	// fifos and modes.
	prepare func(t *testing.T, dir string)
	// notes compares the notes rex config check writes under its counts
	// by place alone, and words the messages of diagnostics too, where
	// each CLI says them in its own words.
	notes, words bool
	// check tells what the command left behind, after each runs.
	check func(t *testing.T, c *Client) string
	// shape compares stdout's keys alone, where each CLI reports its own
	// build; exitOnly compares how the command ended alone, where each
	// prints its own words, as help does.
	shape, exitOnly bool
	// values compares of each line of stdout its value alone, what comes
	// before a tab, as where rex __complete describes each completion in
	// each CLI's own words.
	values bool
	// prose takes out of stdout, after the rest, and out of stderr what
	// each CLI says in its own words.
	prose func(string) string
	// ignore are lines of stdout left out of the comparison, as flags of
	// Rex's that a later phase brings.
	ignore []string
	// during runs once the command has connected; interrupted has the
	// command interrupted once it has, and during has run, when there is
	// one, and it has printed until.
	interrupted bool
	during      func(t *testing.T, c *Client)
	until       string
	// stderr compares stderr as printed, the words of its errors and
	// warnings too.
	stderr bool
	// closedStdout has the command write to a pipe no one reads, as rex
	// ls | head does once head has gone.
	closedStdout bool
}

// cliRuns are the cases in runs, each run in order against a server with
// no sessions, each run at once with the others. A run but the first
// starts by making the sessions the runs before it keep and listing them.
var cliRuns = []struct {
	name  string
	cases func() []cliCase
}{
	{"base", cliBaseCases},
	{"commands", func() []cliCase { return slices.Concat(keptSessions(), commandCases()) }},
	{"resources", func() []cliCase { return slices.Concat(keptSessions(bigSession), resourceCases()) }},
	{"admin", func() []cliCase { return slices.Concat(keptSessions(), adminCases()) }},
	{"wait", waitCases},
	{"events", eventsCases},
	{"completion", completionCases},
	{"flags", flagOrderCases},
	{"help", helpCases},
	{"terminfo", terminfoCases},
	{"config", configCases},
	{"do", doCases},
	{"skill", skillCases},
	{"cp", cpCases},
	{"pipes", func() []cliCase { return slices.Concat(keptSessions(), pipeCases()) }},
	{"audio", audioCases},
}

// keptSessions is a case listing the sessions cliBaseCases keep, made
// afresh, and more, made after them.
func keptSessions(more ...func(*testing.T, *Client)) []cliCase {
	return []cliCase{{args: []string{"ls"}, setup: func(t *testing.T, c *Client) {
		catSession(t, c, "a")
		catSession(t, c, "a")
		catSession(t, c, "abc")
		for _, f := range more {
			f(t, c)
		}
	}}}
}

// cliBaseCases are unit 2.1's cases: ls, version, whoami and kill.
func cliBaseCases() []cliCase {
	var abc struct{ session, block string }
	var z, zBlock string
	inBlock := func() []string { return []string{"REX_BLOCK=" + abc.block} }
	return []cliCase{
		{args: []string{"ls"}},
		{args: []string{"ls", "--json"}},
		{args: []string{"ls"}, setup: func(t *testing.T, c *Client) {
			catSession(t, c, "a")
			catSession(t, c, "a")
			abc.session, abc.block = catSession(t, c, "abc")
		}},
		{args: []string{"list"}},
		{args: []string{"ls", "-q"}},
		{args: []string{"ls", "--short=false"}},
		{args: []string{"ls", "--json"}},
		{args: []string{"ls", "--json=false"}},
		{args: []string{"-vv", "ls"}},
		{args: []string{"version"}, shape: true},
		{args: []string{"version", "--json"}, shape: true},
		{args: []string{"whoami"}},
		{args: []string{"whoami", "--json"}},
		{args: []string{"whoami"}, env: inBlock},
		{args: []string{"whoami", "--json"}, env: inBlock},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_SESSION=" + abc.session} }},
		{args: []string{"kill", "zzz"}},
		{args: []string{"kill", "a"}},
		{args: []string{"kill", "zzz", "a"}},
		{args: []string{"--color=always", "kill", "a"}},
		{args: []string{"kill", "k"}, before: func(t *testing.T, c *Client) { catSession(t, c, "k") }},
		{args: []string{"ls"}},
		{args: []string{"kill", "z"}, before: func(t *testing.T, c *Client) { z, zBlock = catSession(t, c, "z") }},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_BLOCK=" + zBlock} }},
		{args: []string{"whoami"}, env: func() []string { return []string{"REX_SESSION=" + z} }},
		{args: []string{"kill"}},
		{args: []string{"bogus"}},
		{args: []string{"ls", "--bogus"}},
		{args: []string{"ls", "extra"}},
		{args: []string{"ls", "--quiet", "--json"}},
		{args: []string{"ls", "--short=maybe"}},
		{args: []string{"--color=bad", "ls"}},
		{args: []string{"--timeout=bad", "ls"}},
		{args: []string{"--autostart=maybe", "ls"}},
		{args: []string{"version", "extra"}},
		{args: []string{"whoami", "extra"}},
		{args: []string{"--timeout=1ns", "ls"}},
		{args: []string{"help", "ls"}, exitOnly: true},
		{args: []string{"ls", "--help"}, exitOnly: true},
	}
}

// noServerCases are run where no server listens.
var noServerCases = []cliCase{
	{args: []string{"ls"}},
	{args: []string{"whoami", "--json"}},
	{args: []string{"kill", "a"}},
	{args: []string{"version"}, shape: true},
	{args: []string{"ls", "--bogus"}},
}

// noServerAutostartCases are what each CLI says, to the word, when no
// server runs at a socket that is not its personal one and autostart is
// on, is off by --autostart=false or REX_AUTOSTART, or REX_AUTOSTART is no
// bool. The helper passes --autostart=false unless a case sets
// REX_AUTOSTART, an empty one meaning it is unset.
var noServerAutostartCases = func() []cliCase {
	autostart := func(v string) func() []string { return func() []string { return []string{"REX_AUTOSTART=" + v} } }
	// Each CLI's personal socket is in a directory of its own.
	personalDir := regexp.MustCompile(`below .*, so it did not`)
	prose := func(s string) string { return personalDir.ReplaceAllString(s, "below <personal>, so it did not") }
	return []cliCase{
		{args: []string{"ls"}, stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart(""), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart("1"), stderr: true, prose: prose},
		{args: []string{"--autostart", "ls"}, env: autostart("0"), stderr: true, prose: prose},
		{args: []string{"--autostart=false", "ls"}, env: autostart("1"), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart("0"), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart("false"), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart("F"), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart("no"), stderr: true, prose: prose},
		{args: []string{"ls"}, env: autostart(" 0"), stderr: true, prose: prose},
		{args: []string{"--autostart", "ls"}, env: autostart("no"), stderr: true, prose: prose},
		{args: []string{"version"}, env: autostart("no"), shape: true, stderr: true, prose: prose},
	}
}()

// catSession makes a session labelled label whose one block runs cat,
// and returns its ID and the block's.
func catSession(t *testing.T, c *Client, label string) (session, block string) {
	t.Helper()
	var out struct {
		ID      string `json:"session_id"`
		Windows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	layout := &LayoutNode{Block: &LayoutBlock{Flavor: ShellFlavor, Options: &BlockOptions{Shell: "none", Login: new(bool), Command: catCmd}}}
	if err := c.Call("session.create", map[string]any{"label": label, "initial_windows": []map[string]any{{"layout": layout}}}, &out); err != nil {
		t.Fatal(err)
	}
	return out.ID, out.Windows[0].BlockIDs[0]
}

var (
	// cliPID is the pid the server saw a CLI's connection come from, or
	// the server's own, and cliConnected when it connected, or the server
	// started.
	cliPID       = regexp.MustCompile(`(?m)^(\s*"?pid"?: )\d+`)
	cliConnected = regexp.MustCompile(`(?m)^(\s*"(?:connected|started|updated)_at": |\s*"copy_time": |started: )("[^"]*"|\S+$)`)
	// remoteAddr is the address a TCP client connected from, and
	// homeHost the start of a home's host ID, each server's its own.
	remoteAddr = regexp.MustCompile(`("remote_addr": "|over tcp from )127\.0\.0\.1:\d+`)
	homeHost   = regexp.MustCompile(`\(host [0-9a-f]{8}…\)`)
	// appDir is the directory each app keeps its own files in, home.json
	// among them.
	appDir = regexp.MustCompile(`Library/Application( |%20)Support/(rex|GoRex)\b`)
	// linuxAppDir is where each keeps home.json, and its socket with no
	// runtime directory, on Linux: Rex in its state, GoRex in its own
	// directory.
	linuxAppDir = regexp.MustCompile(`\.local/state/rex/(run/)?|\.config/GoRex/`)
	// windowsPipe is each CLI's own pipe on Windows: Rex's one per user,
	// GoRex's one per directory.
	windowsPipe = regexp.MustCompile(`pipe(\\\\|\\)(rex-S-[0-9-]+|gorex-[0-9a-f]+)\b`)
	// windowsAppDir is the directory each keeps its own files in on
	// Windows, in the home's AppData\Local.
	windowsAppDir = regexp.MustCompile(`Local(\\\\|\\)(rex|GoRex)\b`)
	// cliVersion is the version a CLI says it is, as a client of the
	// server or in its device policy's report, with a preview's suffix;
	// each CLI's is its own.
	cliVersion = regexp.MustCompile(`("name": "rex",\s*"version": "|\brex |"rex_version": ")\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?`)
	// columnGap is the space between two columns of a table.
	columnGap = regexp.MustCompile(` {2,}`)
	// bareUUID is a bare UUID: the ID of the host a server runs on, its
	// own for each server.
	bareUUID = regexp.MustCompile(`(^|[^:0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	// eventClock is when rex events heard an event; eventPID and
	// eventConnected a pid and a time in an event on one line.
	eventClock     = regexp.MustCompile(`(?m)^\d\d:\d\d:\d\d  `)
	eventPID       = regexp.MustCompile(`"pid":\d+`)
	eventConnected = regexp.MustCompile(`"(connected_at|connection_lost_at)":"[^"]*"`)
	// serverPID is a server's pid as server start shows it, and digest a
	// SHA-256, as Rex names a server's directories by its endpoint's.
	serverPID = regexp.MustCompile(`\(pid \d+\)`)
	digest    = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	// windowLabel is a label the server made from a window's ID.
	windowLabel = regexp.MustCompile(`\bWindow [0-9a-f]{8}\b`)
	// shapeValue and shapeLine take the values out of JSON and of lines
	// of text.
	shapeValue = regexp.MustCompile(`(?m)^(\s*"[^"]+": )[^{\[]*?(,?)$`)
	shapeLine  = regexp.MustCompile(`(?m)^([a-z][a-z-]*:?) .*$`)
	// errorLine starts a line saying what failed, red or not.
	errorLine = regexp.MustCompile(`^(\x1b\[[0-9;]*m)?Error:(\x1b\[[0-9;]*m)? `)
	// checkNote is a note of rex config check's, and diagnosticLine and
	// diagnosticMessage a diagnostic as text and its message in JSON.
	checkNote         = regexp.MustCompile(`(?m)^  [A-Z].*$`)
	diagnosticLine    = regexp.MustCompile(`(?m)^(error|warning)( \S+:\d+)?: .*$`)
	diagnosticMessage = regexp.MustCompile(`("message": )"(?:[^"\\]|\\.)*"`)
	// callFailure is a call a script made that failed, as Rex's CLI
	// gives it: the request's id and the server's message, in each
	// server's own words, before its status and code.
	callFailure = regexp.MustCompile(`stream response \\"control-\d+\\" failed: .*? \(status=`)
)

// compared is how a case ended and what it printed, as compared: IDs,
// ID suffixes, ages and the CLI's own pid replaced by placeholders m
// keeps, and of stderr its shape alone: what each line is, but for the
// indented ones, which list targets or show the command's use, and a usage
// error's last line.
func (cc cliCase) compared(m *placeholders, stdout, stderr string, err error) cliOutcome {
	o := cliOutcome{Status: "0"}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		o.Status = fmt.Sprint(exit.ExitCode())
	case err != nil:
		o.Status = err.Error()
	}
	if cc.exitOnly {
		return o
	}
	o.Stdout = cliPID.ReplaceAllString(stdout, "${1}<pid>")
	o.Stdout = cliConnected.ReplaceAllString(o.Stdout, "${1}<time>")
	o.Stdout = cliVersion.ReplaceAllString(o.Stdout, "${1}<version>")
	o.Stdout = eventClock.ReplaceAllString(o.Stdout, "<clock>  ")
	o.Stdout = serverPID.ReplaceAllString(o.Stdout, "(pid <pid>)")
	o.Stdout = digest.ReplaceAllString(o.Stdout, "<sha256>")
	o.Stdout = eventPID.ReplaceAllString(o.Stdout, `"pid":<pid>`)
	o.Stdout = eventConnected.ReplaceAllString(o.Stdout, `"${1}":<time>`)
	o.Stdout = remoteAddr.ReplaceAllString(o.Stdout, "${1}127.0.0.1:<port>")
	o.Stdout = homeHost.ReplaceAllString(o.Stdout, "(host <hex>…)")
	o.Stdout = appDir.ReplaceAllString(o.Stdout, "Library/Application${1}Support/<app>")
	o.Stdout = linuxAppDir.ReplaceAllString(o.Stdout, "<app>/")
	o.Stdout = windowsPipe.ReplaceAllString(o.Stdout, "pipe${1}<app>")
	o.Stdout = windowsAppDir.ReplaceAllString(o.Stdout, "Local${1}<app>")
	o.Stdout = bareUUID.ReplaceAllString(o.Stdout, "${1}<host>")
	o.Stdout = cliText(m, windowLabel.ReplaceAllString(o.Stdout, "Window <hex>"))
	o.Stdout = callFailure.ReplaceAllString(o.Stdout, `stream response \"control-<n>\" failed: <words> (status=`)
	if len(stdout) > 64<<10 {
		// A long output is compared by its digest, with its full IDs
		// alone replaced: in a long run of digits, a placeholder could
		// take the place of the end of an ID one side has seen.
		long := bareUUID.ReplaceAllString(cliID.ReplaceAllStringFunc(stdout, func(id string) string {
			m.collect(id)
			return m.toName[id]
		}), "${1}<host>")
		o.Stdout = fmt.Sprintf("%d bytes, SHA-256 %x, from %q to %q", len(long), sha256.Sum256([]byte(long)), long[:80], long[len(long)-160:])
	}
	if cc.values {
		var lines []string
		for _, l := range strings.Split(o.Stdout, "\n") {
			if value, _, _ := strings.Cut(l, "\t"); !slices.Contains(cc.ignore, value) {
				lines = append(lines, value)
			}
		}
		o.Stdout = strings.Join(lines, "\n")
	}
	if cc.shape {
		o.Stdout = shapeLine.ReplaceAllString(shapeValue.ReplaceAllString(o.Stdout, "${1}<value>${2}"), "${1}")
	}
	if cc.notes || cc.words {
		o.Stdout = checkNote.ReplaceAllString(o.Stdout, "  <note>")
	}
	if cc.words {
		o.Stdout = diagnosticLine.ReplaceAllString(diagnosticMessage.ReplaceAllString(o.Stdout, `${1}"<words>"`), "${1}${2}: <words>")
	}
	if cc.prose != nil {
		o.Stdout = cc.prose(o.Stdout)
	}
	var lines []string
	for _, l := range strings.Split(cliText(m, stderr), "\n") {
		switch {
		case errorLine.MatchString(l):
			l = errorLine.FindString(l) + "…"
		case strings.HasPrefix(l, `Run "`):
		case l != "" && !strings.HasPrefix(l, "  "):
			l = "…"
		}
		lines = append(lines, l)
	}
	o.Stderr = strings.Join(lines, "\n")
	if cc.stderr {
		o.Stderr = cliText(m, stderr)
	}
	if cc.prose != nil {
		o.Stderr = cc.prose(o.Stderr)
	}
	return o
}

// cliLane is what one CLI printed and how it ended for each case, run
// in order against a server of its own.
type cliLane struct {
	outcomes       []cliOutcome
	stdout, stderr []string
	env            [][]string
}

// runLane runs the cases through cli against the server on sock, which c,
// when there is one, is connected to.
func runLane(t *testing.T, sock string, c *Client, cases []cliCase, bin string) cliLane {
	t.Helper()
	m := newPlaceholders()
	var lane cliLane
	// <tcp> is the loopback address the server listens on besides its
	// socket, when it does, each server's its own.
	tcp := tcpAddress(t, c)
	for _, cc := range cases {
		if cc.setup != nil {
			cc.setup(t, c)
		}
		if cc.before != nil {
			cc.before(t, c)
		}
		dir := socketDir(sock)
		for name, text := range cc.files {
			writeFile(t, filepath.Join(dir, name), text)
		}
		if cc.prepare != nil {
			cc.prepare(t, dir)
		}
		placed := strings.NewReplacer("<endpoint>", Endpoint(sock), "<dir>", dir, "<tcp>", tcp)
		var env []string
		if cc.env != nil {
			for _, kv := range cc.env() {
				env = append(env, placed.Replace(kv))
			}
		}
		var stdout, stderr string
		var err error
		// <dir> in an argument is the directory of the server's socket,
		// and <endpoint> the socket's URL.
		args := slices.Clone(cc.args)
		for i := range args {
			args[i] = placed.Replace(args[i])
		}
		switch {
		case cc.interrupted || cc.during != nil:
			stdout, stderr, err = whileCLI(t, bin, sock, env, c, cc.during, cc.interrupted, cc.until, args...)
		case cc.closedStdout:
			stderr, err = closedStdoutCLI(t, bin, sock, env, args...)
		default:
			stdout, stderr, err = guardedCLI(t, bin, sock, env, cc.stdin, args...)
		}
		// Each CLI's server has a socket of its own, in a directory of
		// its own, and each case a home, when it gives one, of its own.
		// A pipe's name, which names a home, is its server's own too.
		pairs := []string{Endpoint(sock), "<endpoint>", sock, "<socket>", strings.TrimPrefix(sock, `\\.\pipe\`), "<pipe>", dir, "<dir>"}
		if tcp != "" {
			pairs = append(pairs, tcp, "<tcp>")
		}
		for _, kv := range env {
			if home, ok := strings.CutPrefix(kv, "HOME="); ok {
				pairs = append(pairs, home, "<home>")
			}
		}
		// In JSON, a Windows path's backslashes are doubled, and doubled
		// again where JSON holds a quoted path, as an error's message does.
		for i, n := 0, len(pairs); i < n; i += 2 {
			if strings.Contains(pairs[i], `\`) {
				pairs = append(pairs, strings.ReplaceAll(pairs[i], `\`, `\\\\`), pairs[i+1], strings.ReplaceAll(pairs[i], `\`, `\\`), pairs[i+1])
			}
		}

		ours := strings.NewReplacer(pairs...)
		o := cc.compared(m, ours.Replace(stdout), ours.Replace(stderr), err)
		if cc.check != nil {
			o.After = cc.check(t, c)
		}
		lane.outcomes = append(lane.outcomes, o)
		lane.stdout, lane.stderr, lane.env = append(lane.stdout, stdout), append(lane.stderr, stderr), append(lane.env, env)
	}
	return lane
}

// tcpAddress is the loopback address the server c is connected to
// listens on besides its socket, which a guarded CLI may then be pointed
// at; empty when it listens on none.
func tcpAddress(t *testing.T, c *Client) string {
	t.Helper()
	if c == nil {
		return ""
	}
	var st statusOut
	if err := c.Call("server.status", map[string]any{}, &st); err != nil {
		t.Fatal(err)
	}
	for _, l := range st.Listeners {
		if l.Transport == "tcp" && strings.HasPrefix(l.Addresses[0], "127.0.0.1:") {
			testAddrs.Store(l.Addresses[0], true)
			return l.Addresses[0]
		}
	}
	return ""
}

// differCLI runs the cases through each CLI, at once, each against a
// server server starts for it, and reports each case that ends
// differently. server returns the server's socket and a client connected
// to it, when there is one.
func differCLI(t *testing.T, server func(t *testing.T) (string, *Client), cases func() []cliCase) {
	t.Helper()
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	var rex, gorex cliLane
	t.Run("lanes", func(t *testing.T) {
		t.Run("rex", func(t *testing.T) {
			t.Parallel()
			sock, c := server(t)
			rex = runLane(t, sock, c, cases(), rexBin)
		})
		t.Run("gorex", func(t *testing.T) {
			t.Parallel()
			sock, c := server(t)
			gorex = runLane(t, sock, c, cases(), gorexCLIBin(t))
		})
	})
	// A lane that stopped early has fewer: comparing would panic, and a
	// panic leaves the throwaway Rex servers running.
	all := cases()
	if len(rex.outcomes) != len(all) || len(gorex.outcomes) != len(all) {
		t.Fatalf("of %d cases, Rex's CLI ran %d, GoRex's %d", len(all), len(rex.outcomes), len(gorex.outcomes))
	}
	for i, cc := range all {
		if rex.outcomes[i] != gorex.outcomes[i] {
			t.Errorf("rex %s %q differs:\nRex's CLI:   %+v\nGoRex's CLI: %+v\nstderr: %q\nand %q%s", strings.Join(rex.env[i], " "), cc.args, rex.outcomes[i], gorex.outcomes[i], rex.stderr[i], gorex.stderr[i], firstDifference(rex.stdout[i], gorex.stdout[i]))
		}
	}
}

// gone is the text of a file a case removes.
const gone = "\x00gone"

// writeFile writes text to path, its directories made, or removes it
// when text is gone.
func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if text == gone {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// stopAt stops the server listening on sock, when one does, and waits for
// it to let its socket go.
func stopAt(sock string) {
	if c, err := dialSocket(sock); err == nil {
		c.Call("server.stop", map[string]any{}, nil)
		c.Close()
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(sock); err != nil {
			return
		}
	}
}

// firstDifference says where two long outputs, whose comparison shows
// only their ends, first differ.
func firstDifference(a, b string) string {
	if len(a) <= 64<<10 && len(b) <= 64<<10 {
		return ""
	}
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return fmt.Sprintf("\nstdout first differs at byte %d: %q\nand %q", i, a[max(0, i-150):min(len(a), i+150)], b[max(0, i-150):min(len(b), i+150)])
}

// TestCLIDifferential runs each command line through Rex's CLI and
// GoRex's, against a throwaway Rex, a GoRex server and no server, and
// compares how each ends and what each prints.
func TestCLIDifferential(t *testing.T) {
	testHome(t)
	// Built first, so that no case waits for it, as one timed would.
	gorexCLIBin(t)
	t.Run("rex", func(t *testing.T) {
		t.Parallel()
		// given
		// ... a throwaway Rex with no sessions for each CLI
		server := func(t *testing.T) (string, *Client) {
			sock := socketIn(startRex(t))
			c, err := dialSocket(sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return sock, c
		}

		// when
		// ... each run of command lines runs through each CLI
		// then
		// ... each ends the same
		for _, r := range cliRuns {
			t.Run(r.name, func(t *testing.T) {
				t.Parallel()
				differCLI(t, server, r.cases)
			})
		}
	})
	t.Run("gorex", func(t *testing.T) {
		t.Parallel()
		// given
		// ... a GoRex server with no sessions for each CLI
		server := func(t *testing.T) (string, *Client) {
			dir := testDir(t)
			c, _ := serveAt(t, dir)
			t.Cleanup(func() { c.Shutdown() })
			return socketIn(dir), c
		}

		// when
		// ... each run of command lines runs through each CLI
		// then
		// ... each ends the same
		for _, r := range cliRuns {
			t.Run(r.name, func(t *testing.T) {
				t.Parallel()
				differCLI(t, server, r.cases)
			})
		}
	})
	t.Run("started", func(t *testing.T) {
		t.Parallel()
		// given
		// ... for each CLI, a socket no server listens on yet, where the
		// cases start one with the CLI's own server start, stopped as the
		// test ends if they leave it running
		server := func(t *testing.T) (string, *Client) {
			sock := socketIn(testDir(t))
			t.Cleanup(func() { stopAt(sock) })
			return sock, nil
		}

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, server, func() []cliCase { return startedCases })
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		// given
		// ... a socket no server listens on
		sock := staleSocket(t, testDir(t))

		// when
		// ... each command line runs through each CLI
		// then
		// ... each ends the same
		differCLI(t, func(*testing.T) (string, *Client) { return sock, nil }, func() []cliCase {
			return slices.Concat(noServerCases, noServerAutostartCases, noServerCommandCases, noServerResourceCases, noServerAdminCases, noServerWaitCases, noServerEventsCases, noServerCompletionCases, noServerDoCases, checkCases())
		})
	})
}

// TestCLIAutostart checks that GoRex's CLI, asked for GoRex's own server
// when none runs, starts one with --autostart, as its default asks.
func TestCLIAutostart(t *testing.T) {
	// given
	// ... a GoRex directory of the test's own, with no server
	testHome(t)
	t.Setenv("GOREX_DIR", testDir(t))
	t.Cleanup(func() {
		if c, err := Dial(); err == nil {
			c.Shutdown()
		}
	})

	// when
	// ... GoRex's CLI lists the sessions of GoRex's server, with --autostart
	stdout, stderr, err := gorexCLI(t, SocketPath(), nil, "", "--autostart", "ls")

	// then
	// ... a server started and listed none
	if err != nil || stdout != "LABEL  ID\n" {
		t.Errorf("rex --autostart ls: %v, %q, %q", err, stdout, stderr)
	}
}

// TestCLIAutostartOff checks that REX_AUTOSTART=0 stops GoRex's CLI
// starting GoRex's own server, as the default does not.
func TestCLIAutostartOff(t *testing.T) {
	// given
	// ... a GoRex directory of the test's own, with no server
	testHome(t)
	t.Setenv("GOREX_DIR", testDir(t))
	t.Cleanup(func() {
		if c, err := Dial(); err == nil {
			c.Shutdown()
		}
	})

	// when
	// ... GoRex's CLI lists the sessions of GoRex's server, with REX_AUTOSTART=0
	stdout, stderr, err := gorexCLI(t, SocketPath(), []string{"REX_AUTOSTART=0"}, "", "ls")

	// then
	// ... it failed without starting a server
	want := fmt.Sprintf("Error: no Rex server is running at %s, and REX_AUTOSTART=0 turns autostart off\n", SocketPath())
	if _, derr := Dial(); err == nil || stdout != "" || stderr != want || derr == nil {
		t.Errorf("REX_AUTOSTART=0 rex ls: %v, %q, %q; a server runs: %v", err, stdout, stderr, derr == nil)
	}
}

// staleSocket is dir's socket, left by a server that has gone; on
// Windows, where the socket is a pipe, nothing is left.
func staleSocket(t *testing.T, dir string) string {
	t.Helper()
	sock := socketIn(dir)
	if runtime.GOOS == "windows" {
		return sock
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	return sock
}
