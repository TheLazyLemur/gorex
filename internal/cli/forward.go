package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

// rex forward forwards TCP ports and Unix sockets through the server, as
// ssh -L and -R do, each forward a tunnel block of the session this
// command owns: for -L it listens here and opens a stream to the dial
// tunnel for each connection; for -R the server's listen tunnel asks it,
// with connection_requested, to carry each connection to a target here.

func forwardCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "forward",
		Aliases: []string{"fwd"},
		Short:   "Carry TCP ports and Unix sockets between this machine and the server",
	}
	agent := notMade("ssh-agent")
	agent.Short = "Lend this machine's SSH agent to a session's terminals (not GoRex's yet)"
	// shortcut: rex forward ssh-agent, a session's SSH agent tunnel, is not GoRex's yet; make it with the server's ssh_agent listen tunnel.
	agent.Flags().String("agent", "", "lend the agent listening on socket `PATH` instead of SSH_AUTH_SOCK's")
	agent.Flags().StringP("session", "s", "", "lend it to the terminals of `SESSION`")
	cmd.AddCommand(forwardNewCmd(g), forwardOpenCmd(g), forwardShareCmd(g), agent, forwardLsCmd(g), forwardCloseCmd(g))
	return cmd
}

// fwdSpec is a forward as -L or -R gives it: where it listens, a port
// on an address or a socket, and where it connects, a host's port or a
// socket.
type fwdSpec struct {
	remote     bool
	bind       string
	port       int
	listenPath string
	host       string
	hostPort   int
	path       string
}

// isPath tells a socket's path from a port or host: it has a slash, or
// starts with ~.
func isPath(s string) bool { return strings.Contains(s, "/") || strings.HasPrefix(s, "~") }

// parseForward reads [bind_address:]port|socket:host:hostport|socket.
func parseForward(remote bool, s string) (fwdSpec, error) {
	f := fwdSpec{remote: remote, bind: "127.0.0.1"}
	bad := usageError{fmt.Sprintf("forward %q: want [bind_address:]port:host:hostport, [bind_address:]port:socket, socket:host:hostport or socket:socket", s)}
	parts := strings.Split(s, ":")
	var left []string
	switch n := len(parts); {
	case n >= 2 && isPath(parts[n-1]):
		f.path, left = parts[n-1], parts[:n-1]
	case n >= 3:
		port, err := strconv.Atoi(parts[n-1])
		if err != nil || port < 1 || port > 65535 || parts[n-2] == "" {
			return f, bad
		}
		f.host, f.hostPort, left = parts[n-2], port, parts[:n-2]
	default:
		return f, bad
	}
	switch {
	case len(left) == 1 && isPath(left[0]):
		f.listenPath = left[0]
		return f, nil
	case len(left) == 2 && left[0] != "":
		f.bind = left[0]
	case len(left) != 1:
		return f, bad
	}
	if f.bind == "*" {
		f.bind = "0.0.0.0"
	}
	port, err := strconv.Atoi(left[len(left)-1])
	if err != nil || port < 0 || port > 65535 {
		return f, bad
	}
	f.port = port
	return f, nil
}

// listenSide and connectSide are the forward's ends as its label writes
// them.
func (f fwdSpec) listenSide() string {
	if f.listenPath != "" {
		return f.listenPath
	}
	return f.bind + ":" + strconv.Itoa(f.port)
}

func (f fwdSpec) connectSide() string {
	if f.path != "" {
		return f.path
	}
	return net.JoinHostPort(f.host, strconv.Itoa(f.hostPort))
}

// label is the forward's block's label, as Rex's.
func (f fwdSpec) label() string {
	flag := "-L"
	if f.remote {
		flag = "-R"
	}
	return "fwd " + flag + " " + f.listenSide() + ":" + f.connectSide()
}

// fwd is a running forward: its block, and for -L the listener here.
type fwd struct {
	spec    fwdSpec
	block   string
	ln      net.Listener
	address string // where it listens: here for -L, on the server for -R
}

// forwarding runs forwards until interrupted, or until each one's block
// closes; started runs once they all listen.
func (g *globals) forwarding(session string, specs []fwdSpec, started func([]*fwd) error) error {
	host, _ := os.Hostname()
	rex.CLILabel, _, _ = strings.Cut(host, ".")
	s, err := g.connect()
	if err != nil {
		return err
	}
	defer s.Close()
	t, err := s.session(where{session: session})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	running := map[string]*fwd{}
	s.OnEvent(func(e rex.Event) {
		var v struct {
			Event struct {
				Type    string `json:"type"`
				Payload struct {
					BlockID string `json:"block_id"`
					Name    string `json:"name"`
					Payload struct {
						Ref    string `json:"ref"`
						Client string `json:"client"`
					} `json:"payload"`
				} `json:"payload"`
			} `json:"event"`
		}
		if e.Type != "session_event" || json.Unmarshal(e.Payload, &v) != nil {
			return
		}
		p := v.Event.Payload
		mu.Lock()
		defer mu.Unlock()
		f := running[p.BlockID]
		switch {
		case f == nil:
		case v.Event.Type == "block_closed":
			delete(running, p.BlockID)
			if f.ln != nil {
				f.ln.Close()
			}
			if len(running) == 0 {
				cancel()
			}
		case v.Event.Type == "block_event" && p.Name == "connection_requested" && p.Payload.Client == s.ID:
			go s.carry(ctx, t.SessionID, f, p.Payload.Ref)
		}
	})
	var all []*fwd
	for _, spec := range specs {
		f, err := s.startForward(t.SessionID, spec)
		if err != nil {
			for _, f := range all {
				s.call("block.close", map[string]any{"session_id": t.SessionID, "block_id": f.block}, nil)
			}
			return err
		}
		all = append(all, f)
		mu.Lock()
		running[f.block] = f
		mu.Unlock()
		if f.ln != nil {
			go s.accept(ctx, t.SessionID, f)
		}
	}
	if err := started(all); err != nil {
		return err
	}
	// Interrupted, it closes its forwards' blocks and ends, as Rex's.
	interrupted := make(chan struct{})
	stop := func() { close(interrupted) }
	g.interrupt.Store(&stop)
	select {
	case <-interrupted:
		for _, f := range all {
			s.call("block.close", map[string]any{"session_id": t.SessionID, "block_id": f.block}, nil)
		}
	case <-ctx.Done():
	case <-s.Closed():
		// shortcut: Rex's forward reconnects when its connection drops and carries on with the same blocks; GoRex's ends. Reconnect as rex events would.
		return fail(exitUnreachable, "the connection to the server dropped")
	}
	return nil
}

// startForward makes a forward's block, listening here first for -L.
func (s *conn) startForward(session string, spec fwdSpec) (*fwd, error) {
	f := &fwd{spec: spec}
	flavor, options := rex.DialFlavor, map[string]any{}
	if spec.remote {
		flavor = rex.ListenFlavor
		if spec.listenPath != "" {
			options["path"] = spec.listenPath
		} else {
			options["address"], options["port"] = spec.bind, spec.port
		}
		options["client_target"] = spec.connectSide()
	} else {
		ln, err := listenHere(spec)
		if err != nil {
			return nil, fail(exitFailed, "forward %s: %v", spec.listenSide(), err)
		}
		f.ln, f.address = ln, ln.Addr().String()
		if spec.path != "" {
			options["path"] = spec.path
		} else {
			options["host"], options["port"] = spec.host, spec.hostPort
		}
		options["client_address"] = f.address
	}
	var out struct {
		BlockID string `json:"block_id"`
	}
	if err := s.call("session.new_block", map[string]any{"session_id": session, "flavor": flavor, "options": options, "label": spec.label()}, &out); err != nil {
		if f.ln != nil {
			f.ln.Close()
		}
		return nil, err
	}
	f.block = out.BlockID
	if spec.remote {
		var info struct {
			Address string `json:"address"`
		}
		if err := s.call("block.method", map[string]any{"session_id": session, "block_id": f.block, "method": "info"}, &info); err != nil {
			return nil, err
		}
		f.address = info.Address
	}
	return f, nil
}

// listenHere listens where a -L forward does: a port on an address, or
// a socket made for this account alone.
func listenHere(spec fwdSpec) (net.Listener, error) {
	if spec.listenPath == "" {
		return net.Listen("tcp", net.JoinHostPort(spec.bind, strconv.Itoa(spec.port)))
	}
	path := spec.listenPath
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, rest)
	}
	// shortcut: a stale socket at the path fails the forward; Rex's replaces one nothing listens on. Replace it as the server's listen tunnel does.
	ln, err := net.Listen("unix", path)
	if err == nil {
		err = os.Chmod(path, 0o600)
	}
	return ln, err
}

// accept carries each connection to a -L forward's listener through its
// tunnel.
func (s *conn) accept(ctx context.Context, session string, f *fwd) {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			ws, err := s.OpenBytes(ctx, session, f.block, rex.ConnRef())
			if err != nil {
				c.Close()
				return
			}
			rex.Relay(ctx, ws, c, nil)
		}()
	}
}

// carry carries a connection a -R forward's tunnel took to its target
// here.
func (s *conn) carry(ctx context.Context, session string, f *fwd, ref string) {
	ws, err := s.OpenBytes(ctx, session, f.block, ref)
	if err != nil {
		return
	}
	network, addr := "tcp", f.spec.connectSide()
	if f.spec.path != "" {
		network = "unix"
	}
	c, err := net.Dial(network, addr)
	if err != nil {
		ws.CloseNow()
		return
	}
	rex.Relay(ctx, ws, c, nil)
}

// fwdTarget is what rex forward open or share forwards to: a URL, or
// host:port, or a port on localhost, taken as http.
type fwdTarget struct {
	u    *url.URL
	host string
	port int
}

func parseTarget(arg string) (fwdTarget, error) {
	t := fwdTarget{u: &url.URL{Scheme: "http"}}
	hostPort := arg
	if strings.Contains(arg, "://") {
		u, err := url.Parse(arg)
		if err != nil {
			return t, usageError{fmt.Sprintf("target %q: %v", arg, err)}
		}
		t.u, hostPort = u, u.Host
		if u.Port() == "" {
			p, err := net.LookupPort("tcp", u.Scheme)
			if err != nil {
				return t, usageError{fmt.Sprintf("target %q: no port, and %s has no usual one", arg, u.Scheme)}
			}
			hostPort = net.JoinHostPort(u.Hostname(), strconv.Itoa(p))
		}
	} else if !strings.Contains(arg, ":") {
		hostPort = "localhost:" + arg
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		// shortcut: Rex's forward open takes a terminal block too, forwarding to the port its programs listen on; GoRex's has no terminal.ports yet.
		return t, usageError{fmt.Sprintf("target %q: want a URL, host:port or a port", arg)}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return t, usageError{fmt.Sprintf("target %q: port %q is not a number from 1 to 65535", arg, port)}
	}
	t.host, t.port = host, n
	return t, nil
}

// at is the target's URL with its host and port changed to where the
// forward listens, as Rex shows it: localhost for a loopback address.
func (t fwdTarget) at(address string) string {
	_, port, _ := net.SplitHostPort(address)
	u := *t.u
	u.Host = "localhost:" + port
	return u.String()
}

func forwardNewCmd(g *globals) *cobra.Command {
	var local, remote []string
	var session string
	cmd := &cobra.Command{
		Use:   "new (-L|-R) ([bind_address:]port|socket):(host:hostport|socket)...",
		Short: "Run -L and -R forwards until interrupted, as ssh does",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(local)+len(remote) == 0 {
				return usageError{"give at least one -L or -R"}
			}
			var specs []fwdSpec
			for i, s := range append(slices.Clone(local), remote...) {
				spec, err := parseForward(i >= len(local), s)
				if err != nil {
					return err
				}
				specs = append(specs, spec)
			}
			return g.forwarding(session, specs, func([]*fwd) error { return nil })
		},
	}
	cmd.Flags().StringArrayVarP(&local, "local", "L", nil, "take connections here, on a port or socket, and have the server connect them to host:hostport or a socket")
	cmd.Flags().StringArrayVarP(&remote, "remote", "R", nil, "have the server take connections on a port or socket, and connect them from here to host:hostport or a socket")
	cmd.Flags().StringVarP(&session, "session", "s", "", "hold the forwards' tunnel blocks in `SESSION`")
	return cmd
}

// oneForward is rex forward open's or share's: one forward to a target,
// listening on --bind and --port.
type oneForward struct {
	bind, session string
	port          int
}

func (o *oneForward) flags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&o.bind, "bind", "b", "127.0.0.1", "take connections on `ADDRESS`; * is every interface")
	cmd.Flags().IntVarP(&o.port, "port", "p", 0, "take connections on `PORT`; 0 picks a free one")
	cmd.Flags().StringVarP(&o.session, "session", "s", "", "hold the forward's tunnel block in `SESSION`")
}

func (o *oneForward) spec(remote bool, t fwdTarget) fwdSpec {
	bind := o.bind
	if bind == "*" {
		bind = "0.0.0.0"
	}
	return fwdSpec{remote: remote, bind: bind, port: o.port, host: t.host, hostPort: t.port}
}

func forwardOpenCmd(g *globals) *cobra.Command {
	o := &oneForward{}
	var urlOnly bool
	cmd := &cobra.Command{
		Use:   "open [flags] (URL | [host:]port | BLOCK)",
		Short: "Reach a port the server can reach from a port here, and open it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := parseTarget(args[0])
			if err != nil {
				return err
			}
			return g.forwarding(o.session, []fwdSpec{o.spec(false, t)}, func(fs []*fwd) error {
				u := t.at(fs[0].address)
				fmt.Fprintln(cmd.OutOrStdout(), u)
				if !urlOnly {
					openURL(u, cmd.ErrOrStderr())
				}
				return nil
			})
		},
	}
	o.flags(cmd)
	cmd.Flags().BoolVar(&urlOnly, "url-only", false, "only print the URL, opening nothing")
	return cmd
}

func forwardShareCmd(g *globals) *cobra.Command {
	o := &oneForward{}
	cmd := &cobra.Command{
		Use:   "share [flags] (URL | [host:]port)",
		Short: "Reach a port this machine can reach from a port on the server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := parseTarget(args[0])
			if err != nil {
				return err
			}
			return g.forwarding(o.session, []fwdSpec{o.spec(true, t)}, func(fs []*fwd) error {
				shown := t.at(fs[0].address)
				if !strings.Contains(args[0], "://") {
					_, port, _ := net.SplitHostPort(fs[0].address)
					shown = "localhost:" + port
				}
				// shortcut: with --bind '*' Rex shows the server's host as the CLI reached it; GoRex shows localhost.
				fmt.Fprintln(cmd.OutOrStdout(), shown)
				return nil
			})
		},
	}
	o.flags(cmd)
	return cmd
}

// openURL opens a URL as rex forward open does: an http or https one
// with $BROWSER, a list of commands separated by colons in which %s is
// the URL, else with the system's handler for its scheme.
func openURL(u string, stderr io.Writer) {
	if browser := os.Getenv("BROWSER"); browser != "" && (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) {
		for _, c := range strings.Split(browser, ":") {
			args := strings.Fields(c)
			if len(args) == 0 {
				continue
			}
			if !strings.Contains(c, "%s") {
				args = append(args, "%s")
			}
			for i := range args {
				args[i] = strings.ReplaceAll(args[i], "%s", u)
			}
			if exec.Command(args[0], args[1:]...).Run() == nil {
				return
			}
		}
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "could not open %s: %v\n", u, err)
	}
}

// forwardRow is a forward as rex forward ls lists it.
type forwardRow struct {
	SessionID   string `json:"session_id"`
	BlockID     string `json:"block_id"`
	State       string `json:"state"`
	Direction   string `json:"direction"`
	Client      string `json:"client,omitempty"`
	ClientLabel string `json:"client_label,omitempty"`
	Listen      string `json:"listen,omitempty"`
	Connect     string `json:"connect,omitempty"`
	Connections int    `json:"connections"`
}

// forwards lists the forwards of a session, attaching to it.
func (s *conn) forwards(session string) ([]forwardRow, error) {
	if err := s.attach(session); err != nil {
		return nil, err
	}
	var blocks struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
			Creator string `json:"creator_name"`
			Owner   string `json:"owner"`
		} `json:"blocks"`
	}
	if err := s.call("session.list_blocks", map[string]any{"session_id": session}, &blocks); err != nil {
		return nil, err
	}
	var clients struct {
		Clients []clientInfo `json:"clients"`
	}
	if err := s.call("session.list_clients", map[string]any{"session_id": session}, &clients); err != nil {
		return nil, err
	}
	client := func(id string) (clientInfo, bool) {
		i := slices.IndexFunc(clients.Clients, func(c clientInfo) bool { return c.ClientID == id })
		if i < 0 {
			return clientInfo{}, false
		}
		return clients.Clients[i], true
	}
	rows := []forwardRow{}
	for _, b := range blocks.Blocks {
		if b.Creator != rex.TunnelCreator {
			continue
		}
		var info struct {
			Flavor        string `json:"flavor"`
			Target        string `json:"target"`
			Address       string `json:"address"`
			ClientAddress string `json:"client_address"`
			ClientTarget  string `json:"client_target"`
			LastOwner     string `json:"last_owner"`
			Connections   int    `json:"connections"`
		}
		if err := s.call("block.method", map[string]any{"session_id": session, "block_id": b.BlockID, "method": "info"}, &info); err != nil {
			return nil, err
		}
		r := forwardRow{SessionID: session, BlockID: b.BlockID, State: "orphaned", Direction: "local", Listen: info.ClientAddress, Connect: info.Target, Connections: info.Connections}
		if info.Flavor == "listen" {
			r.Direction, r.Listen, r.Connect = "remote", info.Address, info.ClientTarget
		}
		// A forward whose client's connection dropped is away: it may come back.
		if c, ok := client(b.Owner); ok {
			r.State, r.Client, r.ClientLabel = "active", c.ClientID, c.Info.Label
		} else if c, ok := client(info.LastOwner); ok && c.ConnectionState == "lost" {
			r.State, r.Client, r.ClientLabel = "away", c.ClientID, c.Info.Label
		}
		rows = append(rows, r)
	}
	return rows, nil
}

// forwardsIn lists the forwards of the session -s names, or of every
// session with all.
func (s *conn) forwardsIn(session string, all bool) ([]forwardRow, error) {
	if !all {
		t, err := s.resolve([]string{"session"}, nil, session)
		if err != nil {
			return nil, err
		}
		return s.forwards(t[0].SessionID)
	}
	var list struct {
		Sessions []struct {
			SessionID string `json:"session_id"`
		} `json:"sessions"`
	}
	if err := s.call("session.list", map[string]any{}, &list); err != nil {
		return nil, err
	}
	rows := []forwardRow{}
	for _, ss := range list.Sessions {
		more, err := s.forwards(ss.SessionID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, more...)
	}
	return rows, nil
}

func forwardLsCmd(g *globals) *cobra.Command {
	var session string
	var all, asJSON, quiet, short bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the forwards of a session",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			rows, err := s.forwardsIn(session, all)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			switch {
			case asJSON:
				err = printJSON(w, map[string]any{"forwards": rows})
			case quiet:
				for _, r := range rows {
					fmt.Fprintln(w, r.BlockID)
				}
			default:
				id := func(s string) string { return s }
				if short {
					id = shortID
				}
				out := [][]string{{"STATE", "ID", "DIRECTION", "CLIENT", "LISTEN", "CONNECT", "CONNS"}}
				for _, r := range rows {
					direction, client := "client -> server", "-"
					if r.Direction == "remote" {
						direction = "server -> client"
					}
					if r.Client != "" {
						client = cmpOr(r.ClientLabel, id(r.Client))
					}
					out = append(out, []string{r.State, id(r.BlockID), direction, client, orDash(r.Listen), orDash(r.Connect), strconv.Itoa(r.Connections)})
				}
				err = table(w, out)
			}
			if n := len(slices.DeleteFunc(slices.Clone(rows), func(r forwardRow) bool { return r.State != "orphaned" })); n > 0 {
				// shortcut: Rex's wording for one orphan is unprobed; this is its wording for several, made singular.
				what := fmt.Sprintf("%d forwards have", n)
				if n == 1 {
					what = "1 forward has"
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s no client; close them with rex forward close --orphaned\n", what)
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&session, "session", "s", "", "list the forwards of `SESSION`")
	cmd.Flags().BoolVarP(&all, "all", "A", false, "list the forwards of every session")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the forwards as JSON")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "print only their IDs, a line each")
	cmd.Flags().BoolVar(&short, "short", true, "show IDs short; --short=false shows them whole")
	return cmd
}

func forwardCloseCmd(g *globals) *cobra.Command {
	var session string
	var orphaned, all bool
	cmd := &cobra.Command{
		Use:   "close [FORWARD...]",
		Short: "End forwards, by ID or all the orphaned ones",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && !orphaned && !all {
				return usageError{"give forwards to close, or --orphaned or --all"}
			}
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			var close []forwardRow
			if len(args) > 0 {
				w := where{session: session}
				found, err := s.blocks(w, args...)
				if err != nil {
					return err
				}
				for _, f := range found {
					close = append(close, forwardRow{SessionID: f.SessionID, BlockID: f.BlockID})
				}
			} else {
				rows, err := s.forwardsIn(session, false)
				if err != nil {
					return err
				}
				close = slices.DeleteFunc(rows, func(r forwardRow) bool { return orphaned && !all && r.State != "orphaned" })
			}
			for _, r := range close {
				if err := s.call("block.close", map[string]any{"session_id": r.SessionID, "block_id": r.BlockID}, nil); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&session, "session", "s", "", "end forwards of `SESSION`")
	cmd.Flags().BoolVar(&orphaned, "orphaned", false, "end each forward of the session that no client carries")
	cmd.Flags().BoolVar(&all, "all", false, "end each forward of the session")
	return cmd
}
