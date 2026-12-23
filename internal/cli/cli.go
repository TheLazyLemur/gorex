// Package cli is GoRex's rex command: Rex's commands, flags, targets,
// output and exit statuses, as a thin client of the server's API.
package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"gorex/internal/rex"
)

// Rex's exit statuses. A command that waits for a program exits with the
// program's own instead.
const (
	exitFailed      = 1
	exitUsage       = 2
	exitTarget      = 3
	exitUnreachable = 4
	exitInterrupted = 130
)

// interrupted is set once the command is interrupted.
var interrupted atomic.Bool

// Main runs the command line args, without the program's name, and
// returns the exit status.
func Main(args []string) int {
	// Run by ssh as its SSH_ASKPASS, rex asks the question it is given.
	if sock := os.Getenv(askSocketVar); sock != "" && len(args) == 1 && strings.ContainsAny(args[0], " :?") {
		return askpass(sock, args[0])
	}
	defer closeRoutes()
	g := &globals{}
	// As Rex's, an interrupted command says so and exits with status 130.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	go func() {
		<-interrupts
		// A command that ends itself when interrupted, as rex forward,
		// says so.
		if stop := g.interrupt.Load(); stop != nil {
			(*stop)()
			return
		}
		interrupted.Store(true)
		fmt.Fprintf(os.Stderr, "%s interrupted\n", g.errorLabel())
		closeRoutes()
		os.Exit(exitInterrupted)
	}()
	// A command whose output is gone dies of SIGPIPE at its next write, as
	// Rex's does, Go's default; watch ends its ssh forwards then. Any other
	// SIGPIPE, as a write to a server's socket that closed under it on
	// Linux, is ignored, and the write fails with an error of its own.
	root := newRoot(g)
	root.SetArgs(args)
	cmd, err := root.ExecuteC()
	// The interrupt may have ended the command's children, as ssh, and so
	// the command: it ends as interrupted, saying nothing more.
	if interrupted.Load() {
		select {}
	}
	if err == nil {
		return 0
	}
	var e *exitError
	if errors.As(err, &e) && e.quiet {
		return e.code
	}
	fmt.Fprintf(os.Stderr, "%s %s\n", g.errorLabel(), err)
	if errors.As(err, &e) {
		for _, l := range e.lines {
			fmt.Fprintln(os.Stderr, l)
		}
		return e.code
	}
	// A read or write that failed, as to a pipe whose reader has gone on
	// Windows, where no SIGPIPE ends the command first, is a failure.
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return exitFailed
	}
	// Anything else came from parsing the command line.
	fmt.Fprintf(os.Stderr, "\nUsage:\n  %s\n\nRun \"%s --help\" for more information.\n", usageLine(cmd), cmd.CommandPath())
	return exitUsage
}

// exitError is a failure that ends the command with code, after lines
// that follow its message.
type exitError struct {
	code  int
	msg   string
	lines []string
	// quiet ends the command with code alone, as a script that stopped
	// with rex.stop does.
	quiet bool
	// err is what failed, for a caller that acts on it.
	err error
}

func (e *exitError) Error() string { return e.msg }
func (e *exitError) Unwrap() error { return e.err }

func fail(code int, format string, args ...any) *exitError {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

// newRoot is the rex command and every command under it.
func newRoot(g *globals) *cobra.Command {
	root := &cobra.Command{
		Use:           "rex",
		Short:         "Drive GoRex's sessions, windows and blocks from a shell",
		SilenceErrors: true,
		SilenceUsage:  true,
		// Rex suggests no command for one it does not know.
		DisableSuggestions: true,
		CompletionOptions:  cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	g.register(root.PersistentFlags())
	// Help lists the global options in the order register defines them, Rex's.
	root.PersistentFlags().SortFlags = false
	root.SetHelpFunc(writeHelp)
	root.RegisterFlagCompletionFunc("client", g.completeClient)
	// Commands are listed, in help and completions, in Rex's order.
	cobra.EnableCommandSorting = false
	root.AddCommand(newCmd(g), lsCmd(g), runCmd(g), splitCmd(g), sendCmd(g), sendKeyCmd(g), captureCmd(g), killCmd(g),
		focusCmd(g), zoomCmd(g), moveCmd(g), swapCmd(g), notMade("resize [BLOCK]"), doCmd(g), openCmd(g), cpCmd(g), forwardCmd(g),
		sessionCmd(g), windowCmd(g), blockCmd(g), clientCmd(g), eventsCmd(g), waitCmd(g), apiCmd(g), actionsCmd(g),
		serverCmd(g), configCmd(g), keymapCmd(g), hostsCmd(g), whoamiCmd(g), homeCmd(g), completionCmd(), terminfoCmd(), skillCmd(), microphoneCmd(g), speakerCmd(g), versionCmd(), internalCmd(g))
	asRex(root)
	return root
}

// asRex makes the commands below cmd list their flags, in help and
// completions, in the order they are defined, and a command of commands
// refuse one it does not have, as Rex's do; the root's stay sorted.
func asRex(cmd *cobra.Command) {
	if cmd.HasParent() {
		cmd.Flags().SortFlags = false
	}
	if cmd.HasParent() && cmd.HasSubCommands() && !cmd.Runnable() {
		cmd.Args = cobra.NoArgs
		cmd.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	}
	for _, sub := range cmd.Commands() {
		asRex(sub)
	}
}

// helpHere defines cmd's help flag where Rex's comes among its flags,
// before those defined after it; Cobra's comes last.
func helpHere(cmd *cobra.Command) {
	cmd.Flags().BoolP("help", "h", false, "help for "+cmd.Name())
}

// usageLine is how a command is used, as Rex's help and errors show it.
func usageLine(cmd *cobra.Command) string {
	if cmd.HasAvailableSubCommands() && cmd.Annotations[helpsItself] == "" {
		return cmd.CommandPath() + " [command] [flags]"
	}
	line := cmd.Use
	if cmd.HasParent() {
		line = cmd.Parent().CommandPath() + " " + cmd.Use
	}
	if !strings.Contains(line, "[flags]") {
		line += " [flags]"
	}
	return line
}

// globals are the options every command takes.
type globals struct {
	// interrupt, when set, is what an interrupt does instead of ending
	// the command with status 130.
	interrupt atomic.Pointer[func()]
	autostart bool
	// autostartSet is whether --autostart was given, which beats REX_AUTOSTART.
	autostartSet func() bool
	// warned is whether this run has warned of a REX_AUTOSTART that is no bool.
	warned  bool
	client  string
	color   colorMode
	server  string
	timeout time.Duration
	verbose int
}

func (g *globals) register(f *pflag.FlagSet) {
	f.StringVarP(&g.server, "server", "S", "", "the `SERVER` to talk to: a host's label or an address, which a value with a port always is; REX_SERVER when left out, else GoRex's own")
	f.StringVarP(&g.client, "client", "C", "", "the `CLIENT` to act on, by label or ID; REX_CLIENT when left out")
	f.BoolVar(&g.autostart, "autostart", true, "start GoRex's server when it is the one asked for and none runs")
	autostart := f.Lookup("autostart")
	g.autostartSet = func() bool { return autostart.Changed }
	f.DurationVar(&g.timeout, "timeout", 10*time.Second, "give up connecting, or waiting for an answer that does not stream, after `DURATION`")
	g.color = "auto"
	f.Var(&g.color, "color", "colour output `WHEN`: auto, always or never")
	// shortcut: -v is counted but shows nothing more, as Rex shows nothing more for the commands GoRex has; say what happens once a command has more to tell.
	f.CountVarP(&g.verbose, "verbose", "v", "say more about what happens; more times, more still")
}

// colorMode is --color's value.
type colorMode string

func (m *colorMode) String() string { return string(*m) }
func (m *colorMode) Type() string   { return "string" }
func (m *colorMode) Set(v string) error {
	switch v {
	case "auto", "always", "never":
		*m = colorMode(v)
		return nil
	}
	return fmt.Errorf("%q is not a colour mode: use auto, always or never", v)
}

// errorLabel starts an error message, red when colour is on.
func (g *globals) errorLabel() string {
	on := g.color == "always"
	if g.color == "auto" {
		on = isTerminal(os.Stderr) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	if on {
		return "\x1b[1;31mError:\x1b[0m"
	}
	return "Error:"
}

// target is where the server listens: its socket, as a path and as the
// unix:// endpoint the server reports, and whether it is GoRex's own; or
// addr, a TCP address or a host's label, -S or REX_SERVER gave.
type target struct {
	sock, endpoint string
	own            bool
	addr           string
}

// target finds the server to talk to: -S, else REX_SERVER, else GoRex's.
func (g *globals) target() (target, error) {
	addr := g.server
	if addr == "" {
		addr = os.Getenv("REX_SERVER")
	}
	own := rex.SocketPath()
	if addr == "" {
		return target{sock: own, endpoint: rex.Endpoint(own), own: true}, nil
	}
	addr, err := checkScheme(addr)
	if err != nil {
		return target{}, err
	}
	// A path is a socket's, as rex __internal dial-stdio is given it.
	if filepath.IsAbs(addr) && !strings.Contains(addr, "://") {
		addr = rex.Endpoint(addr)
	}
	if !isSocket(addr) {
		return target{endpoint: addr, addr: addr}, nil
	}
	sock, err := socketPath(addr)
	if err != nil {
		return target{}, fail(exitUnreachable, "%v", err)
	}
	return target{sock: sock, endpoint: rex.Endpoint(sock), own: sock == own}, nil
}

// conn is a connection to the server, and where it is.
type conn struct {
	*rex.Client
	g *globals
	target
}

// running connects to the server when it runs, never starting one.
func (g *globals) running() (*conn, error) {
	autostart := g.autostart
	g.autostart = false
	defer func() { g.autostart = autostart }()
	return g.connect()
}

// runningAnyRevision connects to the server on t's socket at whichever
// API revision it speaks, as rex server stop does to a server of an older
// build.
func (g *globals) runningAnyRevision(t target) (*conn, error) {
	if t.sock == "" {
		panic("rex: only a server on a socket is reached at any revision")
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	c, err := rex.DialCLIAnyRevision(ctx, t.sock)
	if err != nil {
		return nil, fail(exitUnreachable, "connecting to the server at %s at any API revision: %v", t.endpoint, err)
	}
	return &conn{Client: c, g: g, target: t}, nil
}

// connect connects to the server, starting GoRex's own when it is the
// one asked for, none runs and --autostart allows it.
func (g *globals) connect() (*conn, error) {
	t, err := g.target()
	if err != nil {
		return nil, err
	}
	return g.connectTo(t)
}

// autostartOff is why GoRex's server may not be started, as the end of
// "no Rex server is running at X, and ...": empty when it may. --autostart
// decides when given, else REX_AUTOSTART, which Rex reads as a bool, an
// empty one as on, and any other as off, with a warning.
func (g *globals) autostartOff() string {
	v := os.Getenv("REX_AUTOSTART")
	switch on, err := strconv.ParseBool(v); {
	case !g.autostart:
		return "autostart is disabled"
	case g.autostartSet() || v == "":
		return ""
	case err != nil:
		if !g.warned {
			g.warned = true
			fmt.Fprintf(os.Stderr, "warning: REX_AUTOSTART=%q is not true or false, so autostart is off\n", v)
		}
		return fmt.Sprintf("REX_AUTOSTART=%q turns autostart off", v)
	case !on:
		return "REX_AUTOSTART=" + v + " turns autostart off"
	}
	return ""
}

// connectTo connects to the server at t, as connect does.
func (g *globals) connectTo(t target) (*conn, error) {
	off := g.autostartOff()
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	if t.addr != "" {
		d, err := g.dialAddress(ctx, t.addr)
		if err != nil {
			return nil, err
		}
		t.endpoint = d.shown
		return &conn{Client: d.Client, g: g, target: t}, nil
	}
	c, err := rex.DialCLI(ctx, t.sock)
	// On Windows, a server with administrator rights labels its pipe so
	// that a program without them cannot open it; there is no server to start.
	if runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission) {
		return nil, fail(exitUnreachable, "permission denied connecting to the Rex server at %s. It most likely runs with administrator rights, so only a program with them can connect. Run this from a terminal opened with Run as administrator.", t.sock)
	}
	var older *rex.RevisionError
	if errors.As(err, &older) {
		// A server of an older build runs there: starting another fails on its lock.
		return nil, &exitError{code: exitFailed, msg: fmt.Sprintf("the server at %s refused this rex: %s", t.endpoint, older), err: older,
			lines: []string{"It runs an older build. Stop it with rex server stop, then start this one's with rex server start."}}
	}
	if err != nil && ctx.Err() == nil && t.own && off == "" {
		if err = rex.Spawn("server", "run"); err != nil {
			return nil, fail(exitUnreachable, "could not start GoRex's server: %v", err)
		}
		for c, err = rex.DialCLI(ctx, t.sock); err != nil && ctx.Err() == nil; c, err = rex.DialCLI(ctx, t.sock) {
			time.Sleep(30 * time.Millisecond)
		}
	}
	switch {
	case err == nil:
		return &conn{Client: c, g: g, target: t}, nil
	case ctx.Err() != nil:
		return nil, fail(exitUnreachable, "no answer from the server at %s within %s; give it longer with --timeout", t.endpoint, g.timeout)
	case off != "":
		return nil, fail(exitUnreachable, "no Rex server is running at %s, and %s", t.sock, off)
	case !t.own:
		return nil, &exitError{code: exitUnreachable, msg: fmt.Sprintf("no Rex server is running at %s. Rex starts a server on its own only for your personal socket, below %s, so it did not start one here.", t.sock, rex.Dir()),
			lines: []string{fmt.Sprintf("To run a server of your own there, run: rex server run --listen %s", t.sock)}}
	}
	return nil, fail(exitUnreachable, "no server runs at %s", t.sock)
}

// call calls a method, within --timeout. A method's failure ends the
// command with status 3 when what it names was not found, else 1.
func (s *conn) call(method string, in, out any) error {
	return s.callFor("", method, in, out)
}

// callFor is call, a failure's words saying what the call was for.
func (s *conn) callFor(what, method string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout)
	defer cancel()
	err := s.CallContext(ctx, method, in, out)
	var api *rex.APIError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &api) && api.Status == 404:
		return fail(exitTarget, "%s%s (%s)", what, api.Msg, api.Code)
	case errors.As(err, &api):
		return fail(exitFailed, "%s%s (%s)", what, api.Msg, api.Code)
	}
	return fail(exitFailed, "%s%s: %v", what, method, err)
}

// printJSON writes v as --json does: indented, with <, > and & as they are.
func printJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// table writes rows of cells as aligned columns, two spaces apart, with
// no spaces at the ends of lines.
func table(w io.Writer, rows [][]string) error {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	var out strings.Builder
	for _, l := range strings.SplitAfter(b.String(), "\n") {
		out.WriteString(strings.TrimRight(l, " \n"))
		if strings.HasSuffix(l, "\n") {
			out.WriteString("\n")
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// shortID is the end of an ID listing commands show: its last six hex
// digits.
func shortID(id string) string {
	_, hex, _ := strings.Cut(id, ":")
	hex = strings.ReplaceAll(hex, "-", "")
	return hex[max(0, len(hex)-6):]
}

// age is how long ago at, an RFC 3339 time, was, in its largest whole
// unit: seconds, minutes, hours or days.
func age(at string) string {
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return "-"
	}
	// shortcut: TestCLIDifferential checks seconds, and minutes were checked once against Rex's CLI by a probe that waited a minute; hours and days follow the pattern unchecked. Check them if a test ever holds a client that long.
	d := max(time.Since(t), 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// joined is the JSON objects parts as one, their fields in order.
func joined(parts ...json.RawMessage) json.RawMessage {
	var fields [][]byte
	for _, p := range parts {
		p = bytes.TrimSpace(p)
		if len(p) < 2 || p[0] != '{' {
			panic(fmt.Sprintf("joined: %s is not an object", p))
		}
		if f := bytes.TrimSpace(p[1 : len(p)-1]); len(f) > 0 {
			fields = append(fields, f)
		}
	}
	return json.RawMessage("{" + string(bytes.Join(fields, []byte(","))) + "}")
}

// field is a JSON object of one field.
func field(name string, v any) json.RawMessage {
	b, err := json.Marshal(map[string]any{name: v})
	if err != nil {
		panic(err)
	}
	return b
}

// orDash is s, or - when it is empty.
func orDash(s string) string { return cmp.Or(s, "-") }

// isTerminal tells whether f is a terminal: not any character device, as
// /dev/null is one.
func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
