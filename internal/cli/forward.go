package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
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
	"time"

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
	cmd.AddCommand(forwardNewCmd(g), forwardOpenCmd(g), forwardShareCmd(g), forwardSSHAgentCmd(g), forwardLsCmd(g), forwardCloseCmd(g))
	return cmd
}

// fwdSpec is a forward as -L or -R gives it: where it listens, a port
// on an address or a socket, and where it connects, a host's port or a
// socket.
type fwdSpec struct {
	remote     bool
	agent      bool // the session's SSH agent, the server's listen tunnel connected to the agent at path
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

// noSocketHere is Rex's refusal of a socket on this machine on Windows.
func noSocketHere(path string) string {
	return fmt.Sprintf("the socket %q is on this machine, and Unix sockets are not supported on Windows", path)
}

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
	if f.agent {
		return "ssh-agent"
	}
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

// forwarder runs a command's forwards in a session, over a connection it
// makes again when the one it has drops.
type forwarder struct {
	g       *globals
	session string
	cancel  context.CancelFunc

	mu      sync.Mutex
	s       *conn
	running map[string]*fwd
}

// conn is the connection the forwards go over now.
func (fw *forwarder) conn() *conn {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return fw.s
}

// use carries the forwards over s from now on: it ends a forward whose
// block closes, and carries each connection a -R forward's tunnel takes
// for s.
func (fw *forwarder) use(ctx context.Context, s *conn) {
	fw.mu.Lock()
	fw.s = s
	fw.mu.Unlock()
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
		switch f := fw.forward(p.BlockID); {
		case f == nil:
		case v.Event.Type == "block_closed":
			fw.stop(f)
		case v.Event.Type == "block_event" && p.Name == "connection_requested" && p.Payload.Client == s.ID:
			go s.carry(ctx, fw.session, f, p.Payload.Ref)
		}
	})
}

// forward is the running forward of a block, if one is.
func (fw *forwarder) forward(block string) *fwd {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return fw.running[block]
}

// stop ends a forward whose block is gone, and the command with the last.
func (fw *forwarder) stop(f *fwd) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	delete(fw.running, f.block)
	if f.ln != nil {
		f.ln.Close()
	}
	if len(fw.running) == 0 {
		fw.cancel()
	}
}

// forwarding runs forwards until interrupted, or until each one's block
// closes; started runs once they all listen.
func (g *globals) forwarding(session string, specs []fwdSpec, started func(*conn, []*fwd) error) error {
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
	fw := &forwarder{g: g, session: t.SessionID, cancel: cancel, running: map[string]*fwd{}}
	fw.use(ctx, s)
	defer func() { fw.conn().Close() }()
	// A killed rex forward leaves its blocks: the same forward from this
	// machine takes its block over, and the rest are warned of.
	rows, err := s.forwards(t.SessionID)
	if err != nil {
		return err
	}
	left := slices.DeleteFunc(rows, func(r forwardRow) bool {
		return r.State != "orphaned" && (r.State != "away" || r.ClientLabel != rex.CLILabel)
	})
	var all []*fwd
	for _, spec := range specs {
		f, err := s.startForward(t.SessionID, spec, &left)
		if err != nil {
			for _, f := range all {
				s.call("block.close", map[string]any{"session_id": t.SessionID, "block_id": f.block}, nil)
			}
			return err
		}
		all = append(all, f)
		fw.mu.Lock()
		fw.running[f.block] = f
		fw.mu.Unlock()
		if f.ln != nil {
			go fw.accept(ctx, f)
		}
	}
	for _, r := range left {
		label := r.Label
		if label == "" || strings.ContainsAny(label, " =\"") {
			label = strconv.Quote(label)
		}
		fmt.Fprintf(os.Stderr, "%s WARN  found a forward that nothing is carrying; close it with rex forward close block=%s label=%s\n", time.Now().Format("2006/01/02 15:04:05"), r.BlockID, label)
	}
	if err := started(s, all); err != nil {
		return err
	}
	// Interrupted, it closes its forwards' blocks and ends, as Rex's.
	interrupted := make(chan struct{})
	stop := func() { close(interrupted) }
	g.interrupt.Store(&stop)
	for {
		select {
		case <-interrupted:
			for _, f := range all {
				fw.conn().call("block.close", map[string]any{"session_id": t.SessionID, "block_id": f.block}, nil)
			}
			return nil
		case <-ctx.Done():
			return nil
		case <-fw.conn().Closed():
			if err := fw.reconnect(ctx, interrupted); err != nil {
				return err
			}
		}
	}
}

// reconnect connects again, as Rex's forwards do when the connection
// drops, waiting longer after each try, and takes the forwards' blocks
// back; a forward whose block is gone stops. A session gone ends the
// command, as one not found.
func (fw *forwarder) reconnect(ctx context.Context, interrupted <-chan struct{}) error {
	var s *conn
	// shortcut: the wait between tries doubles to at most 30s, a bound of GoRex's; Rex's own bound is unprobed.
	for wait := 500 * time.Millisecond; ; wait = min(2*wait, 30*time.Second) {
		var err error
		if s, err = fw.g.running(); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-interrupted:
			return nil
		case <-time.After(wait):
		}
	}
	if err := s.attach(fw.session); err != nil {
		s.Close()
		return err
	}
	fw.use(ctx, s)
	fw.mu.Lock()
	running := slices.Collect(maps.Values(fw.running))
	fw.mu.Unlock()
	for _, f := range running {
		if s.call("session.own_block", map[string]any{"session_id": fw.session, "block_ids": []string{f.block}}, nil) != nil {
			fw.stop(f)
		}
	}
	return nil
}

// startForward makes a forward's block, listening here first for -L, or
// takes over the one of left an earlier forward the same left behind.
func (s *conn) startForward(session string, spec fwdSpec, left *[]forwardRow) (*fwd, error) {
	if spec.agent {
		f, err := s.takeAgent(session, spec)
		if f != nil {
			*left = slices.DeleteFunc(*left, func(r forwardRow) bool { return r.BlockID == f.block })
		}
		if f != nil || err != nil {
			return f, err
		}
	}
	f := &fwd{spec: spec}
	flavor, options := rex.DialFlavor, map[string]any{}
	if spec.remote {
		flavor = rex.ListenFlavor
		if spec.agent {
			options["ssh_agent"] = true
		} else if spec.listenPath != "" {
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
	if i := slices.IndexFunc(*left, func(r forwardRow) bool { return spec.leftBehind(r, f.address) }); i >= 0 {
		r := (*left)[i]
		*left = slices.Delete(*left, i, i+1)
		if err := s.call("session.own_block", map[string]any{"session_id": session, "block_ids": []string{r.BlockID}}, nil); err != nil {
			if f.ln != nil {
				f.ln.Close()
			}
			return nil, err
		}
		f.block = r.BlockID
		if spec.remote {
			f.address = r.Listen
		}
		return f, nil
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

// leftBehind tells whether r is the block of a forward the same as spec,
// one that listens here at address for -L. A -R forward on port 0 is
// never the same, and a socket on the server is known by its path as
// typed.
func (spec fwdSpec) leftBehind(r forwardRow, address string) bool {
	direction, listen, connect := "local", r.Listen == address, r.Connect == spec.connectSide()
	if spec.path != "" {
		connect = r.RequestedPath == spec.path
	}
	if spec.remote {
		direction, listen, connect = "remote", r.Listen == net.JoinHostPort(spec.bind, strconv.Itoa(spec.port)), r.Connect == spec.connectSide()
		if spec.listenPath != "" {
			listen = r.RequestedPath == spec.listenPath
		}
	}
	return r.Direction == direction && listen && connect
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
	return rex.ListenTunnel("unix", path)
}

// accept carries each connection to a -L forward's listener through its
// tunnel.
func (fw *forwarder) accept(ctx context.Context, f *fwd) {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			ws, err := fw.conn().OpenBytes(ctx, fw.session, f.block, rex.ConnRef())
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

// parseTarget is what rex forward open or share forwards to.
func parseTarget(arg string) (rex.ForwardTarget, error) {
	t, err := rex.ParseForwardTarget(arg)
	if err != nil {
		return t, usageError{err.Error()}
	}
	return t, nil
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
				// As Rex's: the end of a forward here may not be a socket on Windows.
				here := spec.listenPath
				if spec.remote {
					here = spec.path
				}
				if runtime.GOOS == "windows" && here != "" {
					return usageError{fmt.Sprintf("forward %q: %s", s, noSocketHere(here))}
				}
				specs = append(specs, spec)
			}
			return g.forwarding(session, specs, func(*conn, []*fwd) error { return nil })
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

// reachedAt is where a forward listening on address is reached, as Rex
// shows it: at localhost for 127.0.0.1, at everywhere for every
// interface, else at address.
func reachedAt(address, everywhere string) string {
	host, port, _ := net.SplitHostPort(address)
	if ip := net.ParseIP(host); host == "127.0.0.1" {
		host = "localhost"
	} else if ip != nil && ip.IsUnspecified() {
		host = everywhere
	}
	return net.JoinHostPort(host, port)
}

func (o *oneForward) spec(remote bool, t rex.ForwardTarget) fwdSpec {
	bind := o.bind
	if bind == "*" {
		bind = "0.0.0.0"
	}
	return fwdSpec{remote: remote, bind: bind, port: o.port, host: t.Host, hostPort: t.Port}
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
			session := o.session
			// A word that is not a port names a terminal block.
			if n, nerr := strconv.Atoi(args[0]); !strings.Contains(args[0], ":") && (nerr != nil || n < 1 || n > 65535) {
				t, session, err = g.terminalTarget(o.session, args[0])
			}
			if err != nil {
				return err
			}
			return g.forwarding(session, []fwdSpec{o.spec(false, t)}, func(_ *conn, fs []*fwd) error {
				u := t.At(reachedAt(fs[0].address, "localhost"))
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
			return g.forwarding(o.session, []fwdSpec{o.spec(true, t)}, func(s *conn, fs []*fwd) error {
				// Every interface is shown as the server's host, as the CLI reached it.
				server, err := url.Parse(s.endpoint)
				if err != nil {
					return err
				}
				shown := reachedAt(fs[0].address, cmp.Or(server.Hostname(), "localhost"))
				if strings.Contains(args[0], "://") {
					shown = t.At(shown)
				}
				fmt.Fprintln(cmd.OutOrStdout(), shown)
				return nil
			})
		},
	}
	o.flags(cmd)
	return cmd
}

// terminalTarget is what rex forward open forwards to for a terminal
// block: the port its programs listen on, at the first of its addresses,
// and the block's session.
func (g *globals) terminalTarget(session, block string) (rex.ForwardTarget, string, error) {
	type listening struct {
		Port    int    `json:"port"`
		Address string `json:"address"`
		PID     int    `json:"pid"`
	}
	type process struct {
		PID   int    `json:"pid"`
		Name  string `json:"name"`
		Path  string `json:"path"`
		Argv0 string `json:"argv0"`
	}
	t := rex.ForwardTarget{URL: &url.URL{Scheme: "http"}}
	s, err := g.connect()
	if err != nil {
		return t, "", err
	}
	defer s.Close()
	found, err := s.blocks(where{session: session}, block)
	if err != nil {
		return t, "", err
	}
	b := found[0]
	var out struct {
		Ports     []listening `json:"ports"`
		Processes []process   `json:"processes"`
	}
	if err := s.call("block.method", map[string]any{"session_id": b.SessionID, "block_id": b.BlockID, "method": "ports"}, &out); err != nil {
		return t, "", err
	}
	// ports sorts by port, then address: a port's first address leads.
	ports := slices.CompactFunc(out.Ports, func(a, b listening) bool { return a.Port == b.Port })
	// A program on every interface is reached at loopback.
	host := func(p listening) string {
		switch ip := net.ParseIP(p.Address); {
		case ip == nil || !ip.IsUnspecified():
			return p.Address
		case ip.To4() != nil:
			return "127.0.0.1"
		}
		return "::1"
	}
	switch len(ports) {
	case 0:
		return t, "", fail(exitFailed, "no program in block %q is listening on a TCP port", block)
	case 1:
		t.Host, t.Port = host(ports[0]), ports[0].Port
		return t, b.SessionID, nil
	}
	e := fail(exitFailed, "the programs in block %q listen on %d ports; forward one with:", block, len(ports))
	for _, p := range ports {
		line := "  rex forward open " + net.JoinHostPort(host(p), strconv.Itoa(p.Port))
		// As Rex's: a process is shown as invoked, python on Windows, else by its path, else its name.
		// shortcut: what Rex shows for one with none of them, or for a script, is unprobed.
		if i := slices.IndexFunc(out.Processes, func(q process) bool { return q.PID == p.PID }); i >= 0 {
			q := out.Processes[i]
			line += "  (" + cmp.Or(q.Argv0, q.Path, q.Name) + ")"
		}
		e.lines = append(e.lines, line)
	}
	return t, "", e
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
	// Label and RequestedPath tell a forward left behind.
	Label         string `json:"-"`
	RequestedPath string `json:"-"`
}

// forwards lists the forwards of a session, attaching to it.
func (s *conn) forwards(session string) ([]forwardRow, error) {
	if err := s.attach(session); err != nil {
		return nil, err
	}
	var blocks struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
			Label   string `json:"label"`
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
			RequestedPath string `json:"requested_path"`
			LastOwner     string `json:"last_owner"`
			Connections   int    `json:"connections"`
		}
		if err := s.call("block.method", map[string]any{"session_id": session, "block_id": b.BlockID, "method": "info"}, &info); err != nil {
			return nil, err
		}
		r := forwardRow{SessionID: session, BlockID: b.BlockID, State: "orphaned", Direction: "local", Listen: info.ClientAddress, Connect: info.Target, Connections: info.Connections, Label: b.Label, RequestedPath: info.RequestedPath}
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

func forwardSSHAgentCmd(g *globals) *cobra.Command {
	var agent, session string
	cmd := &cobra.Command{
		Use:   "ssh-agent",
		Short: "Lend this machine's SSH agent to a session's terminals, as ssh -A does",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if agent == "" {
				agent = os.Getenv("SSH_AUTH_SOCK")
			}
			if agent == "" {
				return usageError{"no SSH agent to forward: SSH_AUTH_SOCK is not set; start an agent or give --agent"}
			}
			if runtime.GOOS == "windows" {
				return usageError{noSocketHere(agent)}
			}
			path, err := filepath.Abs(agent)
			if err != nil {
				return err
			}
			return g.forwarding(session, []fwdSpec{{remote: true, agent: true, path: path}}, func(*conn, []*fwd) error { return nil })
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "lend the agent listening on socket `PATH` instead of SSH_AUTH_SOCK's")
	cmd.Flags().StringVarP(&session, "session", "s", "", "lend it to the terminals of `SESSION`")
	return cmd
}

// takeAgent takes over the session's SSH agent forward when no client
// carries it, as after a forward was killed; one that a client carries
// it closes, as the newest forward wins. Nil when it took none over.
func (s *conn) takeAgent(session string, spec fwdSpec) (*fwd, error) {
	rows, err := s.forwards(session)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		var info struct {
			SSHAgent bool `json:"ssh_agent"`
		}
		if r.Direction != "remote" {
			continue
		}
		if err := s.call("block.method", map[string]any{"session_id": session, "block_id": r.BlockID, "method": "info"}, &info); err != nil {
			return nil, err
		}
		if !info.SSHAgent {
			continue
		}
		if r.State != "active" {
			if err := s.call("session.own_block", map[string]any{"session_id": session, "block_ids": []string{r.BlockID}}, nil); err != nil {
				return nil, err
			}
			return &fwd{spec: spec, block: r.BlockID, address: r.Listen}, nil
		}
		if err := s.call("block.close", map[string]any{"session_id": session, "block_id": r.BlockID}, nil); err != nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "%s WARN  replaced the SSH agent forward the session already had block=%s client=%s state=%s\n",
			time.Now().Format("2006/01/02 15:04:05"), r.BlockID, r.ClientLabel, r.State)
	}
	return nil, nil
}
