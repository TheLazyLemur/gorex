// Package cli is GoRex's rex command: Rex's commands, flags, targets,
// output and exit statuses, as a thin client of the server's API.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/rex"
)

// Rex's exit statuses. A command that waits for a program exits with the
// program's own instead.
const (
	exitFailed      = 1
	exitUsage       = 2
	exitTarget      = 3
	exitUnreachable = 4
)

// Main runs the command line args, without the program's name, and
// returns the exit status.
func Main(args []string) int {
	g := &globals{}
	root := newRoot(g)
	root.SetArgs(args)
	cmd, err := root.ExecuteC()
	if err == nil {
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s %s\n", g.errorLabel(), err)
	var e *exitError
	if errors.As(err, &e) {
		for _, l := range e.lines {
			fmt.Fprintln(os.Stderr, l)
		}
		return e.code
	}
	// Anything else came from parsing the command line.
	fmt.Fprintf(os.Stderr, "\nUsage:\n  %s\n\nSee \"%s --help\" for the details.\n", usageLine(cmd), cmd.CommandPath())
	return exitUsage
}

// exitError is a failure that ends the command with code, after lines
// that follow its message.
type exitError struct {
	code  int
	msg   string
	lines []string
}

func (e *exitError) Error() string { return e.msg }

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
	root.AddCommand(lsCmd(g), killCmd(g), versionCmd(), whoamiCmd(g), serverCmd(),
		newCmd(g), runCmd(g), splitCmd(g), sendCmd(g), sendKeyCmd(g), captureCmd(g),
		focusCmd(g), zoomCmd(g), moveCmd(g), swapCmd(g), resizeCmd())
	return root
}

// usageLine is how a command is used, as Rex's help and errors show it.
func usageLine(cmd *cobra.Command) string {
	if cmd.HasAvailableSubCommands() {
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
	autostart bool
	client    string
	color     colorMode
	server    string
	timeout   time.Duration
	verbose   int
}

func (g *globals) register(f *pflag.FlagSet) {
	f.BoolVar(&g.autostart, "autostart", true, "start GoRex's server when it is the one asked for and none runs")
	f.StringVarP(&g.client, "client", "C", "", "the `CLIENT` to act on, by label or ID; REX_CLIENT when left out")
	g.color = "auto"
	f.Var(&g.color, "color", "colour output `WHEN`: auto, always or never")
	f.StringVarP(&g.server, "server", "S", "", "the `SERVER` to talk to, as an address; REX_SERVER when left out, else GoRex's own")
	f.DurationVar(&g.timeout, "timeout", 10*time.Second, "give up connecting, or waiting for an answer that does not stream, after `DURATION`")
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
		fi, err := os.Stderr.Stat()
		on = err == nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	if on {
		return "\x1b[1;31mError:\x1b[0m"
	}
	return "Error:"
}

// target is where the server listens: its socket, as a path and as the
// unix:// endpoint the server reports, and whether it is GoRex's own.
type target struct {
	sock, endpoint string
	own            bool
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
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "unix" && u.Scheme != "npipe") || u.Path == "" {
		// shortcut: only unix:// and npipe:// addresses work; host labels and other transports come with phase 6's hosts.
		return target{}, fail(exitUnreachable, "GoRex reaches a server by a unix:// or npipe:// address only, not %q", addr)
	}
	sock := filepath.FromSlash(u.Path)
	return target{sock: sock, endpoint: rex.Endpoint(sock), own: sock == own}, nil
}

// conn is a connection to the server, and where it is.
type conn struct {
	*rex.Client
	g *globals
	target
}

// connect connects to the server, starting GoRex's own when it is the
// one asked for, none runs and --autostart allows it.
func (g *globals) connect() (*conn, error) {
	t, err := g.target()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	c, err := rex.DialCLI(ctx, t.sock)
	if err != nil && ctx.Err() == nil && t.own && g.autostart {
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
	case t.own && !g.autostart:
		return nil, fail(exitUnreachable, "no server runs at %s, and --autostart is off", t.sock)
	}
	return nil, fail(exitUnreachable, "no server runs at %s", t.sock)
}

// call calls a method, within --timeout. A method's failure ends the
// command with status 3 when what it names was not found, else 1.
func (s *conn) call(method string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.g.timeout)
	defer cancel()
	err := s.CallContext(ctx, method, in, out)
	var api *rex.APIError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &api) && api.Status == 404:
		return fail(exitTarget, "%s (%s)", api.Msg, api.Code)
	case errors.As(err, &api):
		return fail(exitFailed, "%s (%s)", api.Msg, api.Code)
	}
	return fail(exitFailed, "%s: %v", method, err)
}

// printJSON writes v as --json does: indented, with <, > and & as they are.
func printJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// table writes rows of cells as aligned columns, two spaces apart.
func table(w io.Writer, rows [][]string) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

// shortID is the end of an ID listing commands show: its last six hex
// digits.
func shortID(id string) string {
	_, hex, _ := strings.Cut(id, ":")
	hex = strings.ReplaceAll(hex, "-", "")
	return hex[max(0, len(hex)-6):]
}
