package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gorex/internal/devicepolicy"
	"gorex/internal/rex"
)

func serverCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run and look after GoRex's server",
	}
	cmd.AddCommand(serverRunCmd(), serverStartCmd(g), serverStatusCmd(g), serverDevicePolicyCmd(), serverLogsCmd(g), serverTailscaleCmd(g), serverStopCmd(g), serverInstallCmd(g), serverUninstallCmd())
	return cmd
}

// runFlags are the flags rex server run and server start share.
type runFlags struct {
	listen, stateDir, config                 string
	restore, exitEmpty, allowAnonymous, noFS bool
	// tailnetAllowIdentified and tailscaledSocket are how the tailnet
	// endpoints go through the machine's own tailscaled.
	tailnetAllowIdentified                       bool
	tailscaledSocket                             string
	extra                                        []string
	format                                       logFormat
	level                                        logLevel
	maxSize                                      byteSize
	mode                                         socketMode
	maxSessions, maxBlocks, maxWindows, maxPanes int
	// tailscale and the rest are built-in Tailscale's flags.
	tailscale, tailscaleAllow              bool
	tailscaleHostname, tailscaleControlURL string
	tailscaleKeyFile                       string
	tailscaleTags                          []string
	// policy is the device policy the endpoints are checked against;
	// the machine's when nil.
	policy *devicepolicy.Policy
}

// devicePolicy is the device policy the endpoints are checked against.
func (r runFlags) devicePolicy() *devicepolicy.Policy {
	if r.policy != nil {
		return r.policy
	}
	return devicepolicy.Read(rex.Version)
}

// passed are the flags server start passes on to the server run it
// launches.
var passed = []string{"allow-anonymous", "tailnet-allow-identified", "tailscaled-socket", "tailscale-allow-tailnet-members", "tailscale", "tailscale-hostname", "tailscale-control-url", "tailscale-auth-key-file", "state-dir", "config", "restore", "log-format", "log-level", "log-max-size", "socket-mode", "max-sessions", "max-blocks", "max-windows", "max-panes"}

// register defines the flags, in Rex's order, with server run's own,
// --listen and --exit-empty, for run.
func (r *runFlags) register(f *pflag.FlagSet, run bool) {
	if run {
		f.StringVar(&r.listen, "listen", "", "listen on `ENDPOINT`, a unix:// socket, or host:port or http://host:port with --allow-anonymous; GoRex's own socket when left out")
	}
	f.StringArrayVar(&r.extra, "extra-listen", nil, "listen on `ENDPOINT` too: a unix:// socket; host:port or http://host:port with --allow-anonymous; or through the machine's tailscaled, tailnet://host:port or a tailnet-serve:///path socket for Tailscale Serve; give it again for more")
	f.Var(&r.mode, "socket-mode", "give the socket the permissions `MODE`, of its owner and group alone; 0600 when left out")
	f.BoolVar(&r.allowAnonymous, "allow-anonymous", false, "let anyone who reaches a TCP endpoint in, unnamed, with full access")
	f.BoolVar(&r.tailnetAllowIdentified, "tailnet-allow-identified", false, "let in everyone the machine's tailscaled identifies on a tailnet endpoint, not only the host's owner")
	f.StringVar(&r.tailscaledSocket, "tailscaled-socket", "", "reach the machine's tailscaled at the LocalAPI socket `PATH`; the platform's when left out")
	// As Rex's, which lists it after --max-panes for server start.
	allowMembers := func() {
		f.BoolVar(&r.tailscaleAllow, "tailscale-allow-tailnet-members", false, "let in anyone the tailnet's rules allow over built-in Tailscale, not only its owner")
	}
	if run {
		allowMembers()
	}
	if run {
		f.BoolVar(&r.exitEmpty, "exit-empty", false, "stop a while after the last session and client are gone")
	}
	f.StringVar(&r.stateDir, "state-dir", "", "keep the server's saved sessions and logs below `DIR`")
	f.BoolVar(&r.restore, "restore", true, "start the saved sessions again; false starts with none and saves none")
	if run {
		f.BoolVar(&r.noFS, "no-fs", false, "leave out the fs block, so that no client copies files to or from this machine with rex cp")
	}
	f.StringVar(&r.config, "config", "", "read the configuration file at `PATH`")
	f.IntVar(&r.maxSessions, "max-sessions", 64, "refuse a session past the `N`th; 0 for no limit")
	f.IntVar(&r.maxBlocks, "max-blocks", 1024, "refuse a block past the `N`th on the server; 0 for no limit")
	f.IntVar(&r.maxWindows, "max-windows", 64, "refuse a window past a session's `N`th; 0 for no limit")
	f.IntVar(&r.maxPanes, "max-panes", 64, "refuse a pane past a window's `N`th; 0 for no limit")
	if !run {
		allowMembers()
	}
	f.BoolVar(&r.tailscale, "tailscale", false, "serve the API on the tailnet too, through a Tailscale node of the server's own")
	f.StringVar(&r.tailscaleHostname, "tailscale-hostname", "rex", "call the server's device `NAME` on the tailnet")
	f.StringVar(&r.tailscaleControlURL, "tailscale-control-url", "", "sign the server's node in with the control server at `URL`, such as Headscale's")
	f.StringVar(&r.tailscaleKeyFile, "tailscale-auth-key-file", "", "sign --tailscale's new node in with the one-time auth key in `FILE` ('-' for stdin)")
	f.StringArrayVar(&r.tailscaleTags, "tailscale-advertise-tag", nil, "sign --tailscale's new node in with the tag `TAG`, as tag:rex; again for more")
	r.format = "text"
	f.Var(&r.format, "log-format", "log as `FORMAT`: text or json")
	f.Var(&r.level, "log-level", "log only what is at `LEVEL` or above: debug, info, warn or error")
	f.Var(&r.maxSize, "log-max-size", "empty the server's log file before it grows past `SIZE`, in bytes, KiB, MiB or GiB")
}

func serverRunCmd() *cobra.Command {
	var r runFlags
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run GoRex's server in the foreground until it stops",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := pipeMode(cmd); err != nil {
				return err
			}
			sock, primary, err := r.primary()
			if err != nil {
				return err
			}
			extra, err := r.extraListens()
			if err != nil {
				return err
			}
			ts, err := r.tailscaleOptions()
			if err != nil {
				return err
			}
			r.logTo(os.Stderr)
			err = rex.ServeWith(rex.ServeOptions{
				Dir: rex.ServerDir(r.stateDir, cmp.Or(primary.Endpoint, rex.Endpoint(sock))), Socket: sock, Primary: primary, Restore: r.restore, Config: r.config,
				Program: program(), ExitEmpty: r.exitEmpty, SocketMode: os.FileMode(r.mode), NoFS: r.noFS,
				MaxSessions: r.maxSessions, MaxBlocks: r.maxBlocks, MaxWindows: r.maxWindows, MaxPanes: r.maxPanes,
				BinDir: binDir(), SSH: HostRoute, Extra: extra, StateDir: cmp.Or(rex.MachineDir(r.stateDir), rex.Dir()), Tailscale: ts,
				Tailscaled: r.tailscaledSocket, TailnetAllowIdentified: r.tailnetAllowIdentified, AllowAnonymous: r.allowAnonymous,
			})
			if err != nil {
				return fail(exitFailed, "%v", err)
			}
			return nil
		},
	}
	r.register(cmd.Flags(), true)
	return cmd
}

// checkElevated refuses --elevated as Rex does: with a listener a named
// pipe's access control list cannot guard, elsewhere than Windows, and
// from a terminal without administrator rights to keep.
func checkElevated(cmd *cobra.Command, elevated bool) error {
	if !elevated {
		return nil
	}
	for _, f := range []string{"extra-listen", "tailscale"} {
		if cmd.Flags().Changed(f) {
			return usageError{"--elevated cannot be used with --" + f + ": a server started with --elevated listens only on its named pipe, where Windows keeps ordinary programs out"}
		}
	}
	if runtime.GOOS != "windows" {
		return fail(exitFailed, "--elevated is for Windows alone: here a server runs with the rights of whoever starts it")
	}
	if !selfElevated() {
		return fail(exitFailed, "--elevated needs a terminal opened with Run as administrator")
	}
	return nil
}

// pipeMode refuses --socket-mode on Windows, as Rex does, where the
// server listens on a named pipe.
func pipeMode(cmd *cobra.Command) error {
	if runtime.GOOS == "windows" && cmd.Flags().Changed("socket-mode") {
		return usageError{"--socket-mode applies to Unix sockets; Windows named pipes use the owner's access control list"}
	}
	return nil
}

// primary is where --listen asks the server to listen: its socket, or
// else a TCP endpoint, checked as Rex's. Its own socket when it is left out.
func (r runFlags) primary() (string, rex.Listen, error) {
	if r.listen == "" {
		return rex.SocketPath(), rex.Listen{}, nil
	}
	if strings.HasPrefix(r.listen, "npipe://") {
		sock, err := socketPath(r.listen)
		if err != nil {
			return "", rex.Listen{}, fail(exitFailed, "%v", err)
		}
		return sock, rex.Listen{}, nil
	}
	l, err := rex.ParseListen(r.listen)
	if err != nil {
		return "", l, usageError{err.Error()}
	}
	if l.Network == "unix" {
		return l.Address, rex.Listen{}, nil
	}
	if strings.HasPrefix(l.Network, "tailnet") {
		e := r.listen
		if l.Network == "tailnet-serve" {
			// As Rex's, which names the socket by its cleaned path.
			e = "tailnet-serve://" + (&url.URL{Path: l.Address}).EscapedPath()
		}
		return "", l, usageError{fmt.Sprintf("--listen %s requires --extra-listen instead; the primary endpoint is where server status, stop, and autostart find the server", e)}
	}
	if err := r.devicePolicy().Check(devicepolicy.Anonymous); err != nil {
		return "", l, fail(exitFailed, "refusing to serve: --listen %s is a TCP endpoint, and the device policy turns off TCP listeners (%v). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint", r.listen, err)
	}
	if err := r.anonymous("listen", l); err != nil {
		// As Rex's, which refuses it once the command line is read.
		return "", l, fail(exitFailed, "%v", err)
	}
	return "", l, nil
}

// extraListens are the --extra-listen endpoints, checked; a mistake in
// one is a mistake in the command line, as in Rex.
func (r runFlags) extraListens() ([]rex.Listen, error) {
	var out []rex.Listen
	var p *devicepolicy.Policy
	for _, e := range r.extra {
		l, err := rex.ParseListen(e)
		if err == nil && l.Network == "tcp" && !r.allowAnonymous {
			if p == nil {
				p = r.devicePolicy()
			}
			// As Rex's: with --allow-anonymous the server leaves it out
			// instead, saying so.
			if blocked := p.Check(devicepolicy.Anonymous); blocked != nil {
				err = fmt.Errorf("rex server run: --extra-listen %s is a TCP endpoint whose callers GoRex cannot identify. The device policy turns off TCP listeners (%v). For identified remote access: --tailscale (built-in Tailscale)", l.Endpoint, blocked)
			}
		}
		if err == nil {
			err = r.anonymous("extra-listen", l)
		}
		if err == nil && l.Network == "tailnet-serve" && runtime.GOOS == "windows" {
			err = errors.New("tailnet-serve and login-server listeners require Unix sockets")
		}
		if err != nil {
			return nil, usageError{fmt.Sprintf("invalid --extra-listen %q: %v", e, err)}
		}
		out = append(out, l)
	}
	return out, nil
}

// anonymous refuses a TCP endpoint of flag without --allow-anonymous, as
// it would let in anyone who reaches it.
func (r runFlags) anonymous(flag string, l rex.Listen) error {
	if l.Network != "tcp" || r.allowAnonymous {
		return nil
	}
	return fmt.Errorf("rex server run: --%s %s is a TCP endpoint whose callers GoRex cannot identify. Every connection would be admitted anonymously with full access. To serve it anyway: rex server run --%s %s --allow-anonymous. For identified remote access: --tailscale (built-in Tailscale)", flag, l.Endpoint, flag, l.Endpoint)
}

// tailscaleOptions are built-in Tailscale's flags, checked, with the
// auth key read.
func (r runFlags) tailscaleOptions() (rex.TailscaleOptions, error) {
	ts := rex.TailscaleOptions{On: r.tailscale, Hostname: r.tailscaleHostname, ControlURL: r.tailscaleControlURL, Tags: r.tailscaleTags, AllowMembers: r.tailscaleAllow}
	if len(r.tailscaleTags) > 0 && !r.tailscaleAllow {
		return ts, usageError{"--tailscale-advertise-tag requires --tailscale-allow-tailnet-members"}
	}
	if r.tailscaleKeyFile != "" {
		key, err := readAuthKey(r.tailscaleKeyFile)
		if err != nil {
			return ts, err
		}
		ts.AuthKey = key
	}
	return ts, nil
}

// binDir is the directory of this rex, which the terminals of a server it
// runs find first on their PATH, as Rex's do.
func binDir() string {
	if exe := program(); exe != "" {
		return filepath.Dir(exe)
	}
	return ""
}

// program is this rex itself, whatever its file is called: the rex beside it
// may be Rex's.
func program() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
}

// logTo sends the server's log to w as the flags ask.
func (r runFlags) logTo(w *os.File) {
	var out io.Writer = w
	if fi, err := w.Stat(); err == nil && fi.Mode().IsRegular() && r.maxSize > 0 {
		out = &cappedLog{f: w, max: int64(r.maxSize)}
	}
	if r.format == "text" && r.level == "" {
		log.SetOutput(out)
		return
	}
	level := map[logLevel]slog.Level{"debug": slog.LevelDebug, "": slog.LevelInfo, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[r.level]
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler = slog.NewTextHandler(out, opts)
	if r.format == "json" {
		h = slog.NewJSONHandler(out, opts)
	}
	// The log package's output goes through it too.
	slog.SetDefault(slog.New(h))
}

// cappedLog is a log file emptied before a write would take it past max.
type cappedLog struct {
	mu  sync.Mutex
	f   *os.File
	max int64
}

func (c *cappedLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fi, err := c.f.Stat(); err == nil && fi.Size()+int64(len(p)) > c.max {
		c.f.Truncate(0)
	}
	return c.f.Write(p)
}

func serverStartCmd(g *globals) *cobra.Command {
	var r runFlags
	var env []string
	var elevated, asJSON bool
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start a server in the background, which outlives the command, unless one runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := pipeMode(cmd); err != nil {
				return err
			}
			if err := checkElevated(cmd, elevated); err != nil {
				return err
			}
			t, err := g.target()
			if err != nil {
				return err
			}
			if r.tailscaleKeyFile == "-" {
				return usageError{"--tailscale-auth-key-file - (stdin) is not supported for a detached start; use a file path"}
			}
			logPath := rex.DetachedLog(r.stateDir, t.sock)
			// As Rex's, a server that runs is reported before the extra
			// listeners it would not be started with are checked.
			s, err := g.running()
			if older := (*rex.RevisionError)(nil); errors.As(err, &older) {
				// One of an older build runs: another would fail on its lock.
				return err
			}
			if err == nil {
				defer s.Close()
				if elevated {
					if f, err := s.serverFacts(); err == nil {
						if e, err := pidElevated(f.status.PID); err == nil && !e {
							return fail(exitFailed, "a Rex server without administrator rights already runs at %s. Stop it with rex server stop, then try again", t.sock)
						}
					}
				}
				if len(env) > 0 {
					var names []string
					for _, kv := range env {
						name, _, _ := strings.Cut(kv, "=")
						names = append(names, name)
					}
					fmt.Fprintf(os.Stderr, "warning: --env %s did not apply: the server already ran, and keeps the environment it started with; stop it with rex server stop and start it again to set them\n", strings.Join(names, ", "))
				}
				return s.printStatus(cmd.OutOrStdout(), asJSON, false, r.stateDir)
			}
			if _, err := r.extraListens(); err != nil {
				// As Rex's, the server it would start stops at once, and
				// says why as server run does.
				e := fail(exitFailed, "starting the server: the server stopped before it was ready: exit status %d", exitUsage)
				e.lines = []string{g.errorLabel() + " " + err.Error(), "", "Usage:", "  rex server run [flags]", "", `Run "rex server run --help" for more information.`, ""}
				return e
			}
			args := []string{"server", "run", "--listen", t.endpoint}
			cmd.Flags().Visit(func(f *pflag.Flag) {
				if f.Name != "log-max-size" && slices.Contains(passed, f.Name) {
					args = append(args, "--"+f.Name+"="+f.Value.String())
				}
			})
			args = append(args, "--log-max-size="+r.maxSize.String())
			for _, e := range r.extra {
				args = append(args, "--extra-listen="+e)
			}
			for _, t := range r.tailscaleTags {
				args = append(args, "--tailscale-advertise-tag="+t)
			}
			var vars []string
			for _, kv := range env {
				if _, _, ok := strings.Cut(kv, "="); ok {
					vars = append(vars, kv)
				} else if v, ok := os.LookupEnv(kv); ok {
					vars = append(vars, kv+"="+v)
				}
			}
			if err := rex.SpawnLogged(logPath, vars, elevated, args...); err != nil {
				return fail(exitFailed, "starting the server: %v", err)
			}
			for deadline := time.Now().Add(g.timeout); ; time.Sleep(30 * time.Millisecond) {
				if s, err = g.running(); err == nil {
					break
				}
				if time.Now().After(deadline) {
					return fail(exitUnreachable, "the server did not start within %s; its log is %s", g.timeout, logPath)
				}
			}
			defer s.Close()
			return s.printStatus(cmd.OutOrStdout(), asJSON, true, r.stateDir)
		},
	}
	r.register(cmd.Flags(), false)
	r.maxSize = 50 << 20
	cmd.Flags().Lookup("log-max-size").DefValue = r.maxSize.String()
	cmd.Flags().StringArrayVar(&env, "env", nil, "start the server with `NAME`=VALUE set, or NAME passed on from this shell; again for more")
	cmd.Flags().BoolVar(&elevated, "elevated", false, "start the server with an administrator's rights, on Windows")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the server's status as JSON")
	return cmd
}

// printStatus writes what server status shows; for server start, as a
// line saying it runs, or with --json whether this command started it.
func (s *conn) printStatus(w io.Writer, asJSON bool, started bool, stateDir string) error {
	f, err := s.serverFacts()
	if err != nil {
		return err
	}
	return s.writeStatus(w, f, asJSON, &started, stateDir)
}

func (s *conn) writeStatus(w io.Writer, f serverFacts, asJSON bool, started *bool, stateDir string) error {
	st := f.status
	if !asJSON {
		if started != nil {
			_, err := fmt.Fprintf(w, "Rex server running at %s (pid %d)\n", s.endpoint, st.PID)
			return err
		}
		f.print(w, s.endpoint, false)
		return nil
	}
	// The log a server that rex server start launched keeps.
	logPath := rex.DetachedLog(stateDir, s.sock)
	if _, err := os.Stat(logPath); err != nil {
		logPath = ""
	}
	return printJSON(w, struct {
		Endpoint     string            `json:"endpoint"`
		PID          int               `json:"pid"`
		InstanceID   string            `json:"instance_id"`
		HostID       string            `json:"host_id,omitempty"`
		StartedAt    time.Time         `json:"started_at"`
		RexVersion   string            `json:"rex_version"`
		APIRevision  int               `json:"api_revision"`
		ExitEmpty    bool              `json:"exit_empty"`
		SessionCount int               `json:"session_count"`
		LogPath      string            `json:"log_path"`
		Started      *bool             `json:"started,omitempty"`
		Tailscale    json.RawMessage   `json:"tailscale,omitempty"`
		Listeners    []json.RawMessage `json:"listeners,omitempty"`
		DevicePolicy json.RawMessage   `json:"device_policy,omitempty"`
		Plugins      json.RawMessage   `json:"plugins,omitempty"`
		Pairing      json.RawMessage   `json:"pairing,omitempty"`
		You          json.RawMessage   `json:"you"`
	}{s.endpoint, st.PID, st.InstanceID, st.HostID, st.StartedAt, f.version.RexVersion, st.APIRevision,
		st.ExitEmpty, st.SessionCount, logPath, started, st.Tailscale, st.Listeners, st.DevicePolicy, st.Plugins, st.Pairing, f.who.Principal})
}

// notRunning is the failure of a command that needs a server none
// answers, as Rex's says it, with why on the next line.
func notRunning(err error) error {
	var e *exitError
	if errors.As(err, &e) && e.code == exitUnreachable {
		return &exitError{code: exitFailed, msg: "the server is not running", lines: []string{e.msg}}
	}
	return err
}

func serverStatusCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show which server answers, and how it runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.running()
			if err != nil {
				return notRunning(err)
			}
			defer s.Close()
			f, err := s.serverFacts()
			if err != nil {
				return err
			}
			return s.writeStatus(cmd.OutOrStdout(), f, asJSON, nil, "")
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it all as JSON")
	return cmd
}

func serverStopCmd(g *globals) *cobra.Command {
	var discard, ifIdle bool
	var stateDir string
	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the server, ending every program in its sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, err := g.target()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			saved := rex.ServerDir(stateDir, rex.Endpoint(t.sock))
			s, err := g.running()
			if older := (*rex.RevisionError)(nil); errors.As(err, &older) {
				// An older build's server refuses this rex's revisions, but
				// takes server.stop at any of its own.
				s, err = g.runningAnyRevision(t)
			}
			if err != nil {
				if !discard {
					return notRunning(err)
				}
				had, err := rex.DiscardSessions(saved)
				switch {
				case err != nil:
					return fail(exitFailed, "deleting the saved sessions in %s: %v", saved, err)
				case had:
					fmt.Fprintln(w, "No Rex server was running. Deleted its saved sessions.")
				default:
					fmt.Fprintf(w, "No Rex server was running, and there were no saved sessions in %s.\n", saved)
				}
				return nil
			}
			defer s.Close()
			in := map[string]any{}
			if ifIdle {
				in["if_idle"] = true
			}
			if err := s.call("server.stop", in, nil); err != nil {
				return err
			}
			// Stopped once it no longer answers and has let its socket go,
			// its sessions saved.
			for deadline := time.Now().Add(g.timeout); ; time.Sleep(20 * time.Millisecond) {
				_, statErr := os.Stat(t.sock)
				c, err := g.running()
				if err == nil {
					c.Close()
				}
				if err != nil && errors.Is(statErr, os.ErrNotExist) {
					break
				}
				if time.Now().After(deadline) {
					return fail(exitUnreachable, "the server at %s still runs %s after it was asked to stop", t.endpoint, g.timeout)
				}
			}
			if !discard {
				fmt.Fprintln(w, "Rex server stopped.")
				return nil
			}
			had, err := rex.DiscardSessions(saved)
			switch {
			case err != nil:
				return fail(exitFailed, "the server stopped, but deleting its saved sessions in %s failed: %v", saved, err)
			case had:
				fmt.Fprintln(w, "Rex server stopped. Deleted its saved sessions.")
			default:
				fmt.Fprintf(w, "Rex server stopped, and there were no saved sessions in %s.\n", saved)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&discard, "discard", false, "then delete the sessions it saved, so that the next server starts with none")
	helpHere(cmd)
	f.BoolVar(&ifIdle, "if-idle", false, "stop it only when it has no sessions and no other client")
	f.StringVar(&stateDir, "state-dir", "", "find the saved sessions --discard deletes below `DIR`, as the server was started with")
	return cmd
}

func serverLogsCmd(g *globals) *cobra.Command {
	var all, follow bool
	var lines int
	var stateDir string
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show the log of a server rex server start launched",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if lines <= 0 {
				return errors.New("--lines must be greater than zero")
			}
			t, err := g.target()
			if err != nil {
				return err
			}
			path := rex.DetachedLog(stateDir, t.sock)
			f, err := os.Open(path)
			if err != nil {
				return fail(exitFailed, "opening detached server log %q created by rex server start (servers started by a service manager use that manager's logs): %v", path, err)
			}
			defer f.Close()
			b, err := io.ReadAll(f)
			if err != nil {
				return fail(exitFailed, "reading %s: %v", path, err)
			}
			if !all {
				b = lastLines(b, lines)
			}
			w := cmd.OutOrStdout()
			w.Write(b)
			if !follow {
				return nil
			}
			// Followed until the server stops, then read to its end.
			s, err := g.running()
			if err != nil {
				return nil
			}
			defer s.Close()
			for done := false; !done; {
				select {
				case <-s.Closed():
					done = true
				case <-time.After(200 * time.Millisecond):
				}
				if _, err := io.Copy(w, f); err != nil {
					return fail(exitFailed, "reading %s: %v", path, err)
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&follow, "follow", false, "go on printing what the server logs until it stops")
	f.StringVar(&stateDir, "state-dir", "", "read the log below `DIR`, as the server was started with")
	f.IntVarP(&lines, "lines", "n", 200, "show the last `N` lines")
	f.BoolVar(&all, "all", false, "show the whole log")
	cmd.MarkFlagsMutuallyExclusive("lines", "all")
	return cmd
}

// lastLines is the last n lines of b.
func lastLines(b []byte, n int) []byte {
	end := len(b)
	if end > 0 && b[end-1] == '\n' {
		end--
	}
	for i := 0; i < n; i++ {
		at := bytes.LastIndexByte(b[:end], '\n')
		if at < 0 {
			return b
		}
		end = at
	}
	return b[end+1:]
}

// logFormat, logLevel, byteSize and socketMode are server run's flags of
// their own kinds, refused as Rex refuses them.
type (
	logFormat  string
	logLevel   string
	byteSize   int64
	socketMode os.FileMode
)

func (f *logFormat) String() string { return string(*f) }
func (f *logFormat) Type() string   { return "string" }
func (f *logFormat) Set(v string) error {
	if v != "text" && v != "json" {
		return fmt.Errorf("invalid log format %q (want text or json)", v)
	}
	*f = logFormat(v)
	return nil
}

func (l *logLevel) String() string { return string(*l) }
func (l *logLevel) Type() string   { return "string" }
func (l *logLevel) Set(v string) error {
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, v) {
		return fmt.Errorf("invalid log level %q (want debug, info, warn, or error)", v)
	}
	*l = logLevel(v)
	return nil
}

var sizeUnits = []struct {
	suffix string
	bytes  int64
}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}, {"", 1}}

func (b *byteSize) String() string {
	for _, u := range sizeUnits[:3] {
		if *b > 0 && int64(*b)%u.bytes == 0 {
			return strconv.FormatInt(int64(*b)/u.bytes, 10) + u.suffix
		}
	}
	return strconv.FormatInt(int64(*b), 10)
}
func (b *byteSize) Type() string { return "string" }
func (b *byteSize) Set(v string) error {
	for _, u := range sizeUnits {
		if n, err := strconv.ParseInt(strings.TrimSuffix(v, u.suffix), 10, 64); strings.HasSuffix(v, u.suffix) && err == nil && n >= 0 {
			*b = byteSize(n * u.bytes)
			return nil
		}
	}
	return fmt.Errorf("invalid byte size %q (use bytes, KiB, MiB, or GiB)", v)
}

func (m *socketMode) String() string {
	if *m == 0 {
		return ""
	}
	return fmt.Sprintf("%04o", uint32(*m))
}
func (m *socketMode) Type() string { return "string" }
func (m *socketMode) Set(v string) error {
	n, err := strconv.ParseUint(v, 8, 32)
	if err != nil || n&^0o770 != 0 {
		return fmt.Errorf("invalid socket mode %q (want octal owner and group permission bits such as 0600 or 0660)", v)
	}
	*m = socketMode(n)
	return nil
}
