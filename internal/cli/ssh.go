package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"gorex/internal/rex"
)

// An ssh:// endpoint reaches a GoRex server through the account's own
// ssh, as Rex's CLI reaches Rex's: its keys, agent, ssh_config and
// known_hosts apply. The first ssh asks GoRex's rex on the host to start
// its server unless one runs and say where it listens; a second forwards
// a socket here to that one (-L), and every connection goes through the
// forward, or, where the host refuses forwarding, through an ssh that
// runs rex __internal dial-stdio there. GoRex runs its own rex on the
// host, never Rex's: a host may run both. ssh://HOST/SOCKET names the
// server's socket itself, Rex's too, and runs no rex there.

// remoteRex are where GoRex's rex may be on a host, in the order tried:
// where rex server install puts it, and in GoRex's app on a Mac.
var remoteRex = []string{"~/" + installDir + "/rex", `"/Applications/GoRex.app/Contents/Resources/bin/rex"`}

// installDir is the directory of the host's home rex server install puts
// GoRex's rex in: GoRex's own, so that it shadows no rex of Rex's.
const installDir = ".local/share/gorex/bin"

// sshError is ssh's failure to reach a host, as Rex words it: msg, and
// lines that follow it when the command fails; kind is what the app's
// helper reports, and detail what rex hosts check shows.
type sshError struct {
	kind, msg, detail string
	lines             []string
}

func (e *sshError) Error() string { return strings.Join(append([]string{e.msg}, e.lines...), "; ") }

// sshRoute is the way to one host's server over ssh, for one process:
// the logins its ssh processes share, and the forward they keep.
type sshRoute struct {
	dest    string // the endpoint without its socket, which ssh takes as it is
	named   bool   // the endpoint names the server's socket
	host    string // the host the endpoint names
	dir     string
	control string
	// ask takes ssh's questions; nil when ssh may ask nothing. As Rex's,
	// a route that may ask waits longer: no batch mode, a connect timeout
	// and keepalives that tolerate more.
	ask *askServer
	// oldest is the oldest API revision the host's server may speak.
	oldest int
	// connect says hello to the host's server, as the command line does when
	// nil.
	connect rex.SSHConnect

	mu       sync.Mutex
	forward  *exec.Cmd
	fwdErr   *syncBuffer
	fwdDone  chan struct{} // closed when the forward ends
	started  bool
	bin      string   // GoRex's rex on the host
	sock     string   // the host's server's socket
	local    string   // the forward's socket here
	lock     *os.File // held while local is the host's own socket
	own      string   // this process's folder, when another holds the lock
	stdio    bool
	children []*exec.Cmd
}

// routes are the routes this process made, which closeRoutes ends.
var routes struct {
	sync.Mutex
	list []*sshRoute
}

// newRoute makes the route to the host of an ssh:// endpoint, its
// sockets under GoRex's directory, never Rex's.
func newRoute(endpoint string, ask *askServer) (*sshRoute, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "ssh" || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not an ssh://[USER@]HOST[:PORT][/SOCKET] address", endpoint)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("ssh endpoint %q must not include a query or fragment", endpoint)
	}
	sock := strings.TrimPrefix(u.Path, "/")
	if sock != "" {
		sock = u.Path
		if err := forwardable(u.Hostname(), sock); err != nil {
			return nil, err
		}
	}
	u.Path, u.RawPath = "", ""
	dir := filepath.Join(rex.Dir(), "ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := make([]byte, 4)
	rand.Read(b)
	r := &sshRoute{dest: u.String(), named: sock != "", sock: sock, host: u.Hostname(), dir: dir, control: filepath.Join(dir, "c"+hex.EncodeToString(b)+".0"), ask: ask, oldest: rex.APIRevision}
	routes.Lock()
	routes.list = append(routes.list, r)
	routes.Unlock()
	return r, nil
}

// closeRoutes ends the forwards and shared logins of every route; a
// second call waits for the first, so that neither exits before they end.
func closeRoutes() {
	routes.Lock()
	defer routes.Unlock()
	for _, r := range routes.list {
		r.close()
	}
	routes.list = nil
}

func (r *sshRoute) close() {
	r.mu.Lock()
	children, fwd := r.children, r.forward
	r.children, r.forward = nil, nil
	started := r.started
	r.mu.Unlock()
	for _, p := range children {
		p.Process.Kill()
		p.Wait()
	}
	if fwd != nil {
		fwd.Process.Kill()
		<-r.fwdDone
	}
	if r.ask != nil {
		r.ask.close()
	}
	if r.local != "" && !r.stdio {
		os.Remove(r.local)
	}
	if r.own != "" {
		os.RemoveAll(r.own)
	}
	if r.lock != nil {
		r.lock.Close()
	}
	if started {
		// Not for long: the account's ssh_config may wait for a network that is
		// away, and the login ends by itself.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		r.ssh(ctx, []string{"-o", "ControlPath=" + quotedOption(r.control), "-O", "exit", "--", r.dest}).Run()
	}
}

// quotedOption is a path as an ssh option's value, quoted as Rex quotes
// it, for one with a space in it.
func quotedOption(p string) string { return `"` + p + `"` }

// keepalive are the options that end an ssh whose host stops answering:
// after 5 unanswered keepalives, or 20 on a route that may ask.
func (r *sshRoute) keepalive() []string {
	count := 5
	if r.ask != nil {
		count = 20
	}
	return keepalive(count)
}

func keepalive(count int) []string {
	return []string{"-o", "ServerAliveInterval=15", "-o", fmt.Sprintf("ServerAliveCountMax=%d", count)}
}

// tail are the options every ssh of the route ends with: batch mode
// when nothing can answer ssh's questions, else a connect timeout.
func (r *sshRoute) tail() []string {
	if r.ask == nil {
		return []string{"-o", "BatchMode=yes"}
	}
	return []string{"-o", "ConnectTimeout=10"}
}

// command is an ssh that runs script on the host through the shared
// login, as Rex's runs it.
func (r *sshRoute) command(ctx context.Context, script string) *exec.Cmd {
	return r.commandAlive(ctx, script, r.keepalive())
}

// commandAlive is command with the keepalive options alive.
func (r *sshRoute) commandAlive(ctx context.Context, script string, alive []string) *exec.Cmd {
	args := []string{"-T", "-o", "ControlMaster=auto", "-o", "ControlPath=" + quotedOption(r.control), "-o", "ControlPersist=10",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no"}
	args = append(append(append(args, alive...), r.tail()...), "--", r.dest, "sh", "-c", shellWord(script))
	r.mu.Lock()
	r.started = true
	r.mu.Unlock()
	return r.ssh(ctx, args)
}

// ssh is the account's ssh with args, asking its questions of r's
// askpass server when it has one.
func (r *sshRoute) ssh(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "ssh", args...)
	// A ProxyCommand's process may keep ssh's output open after it.
	cmd.WaitDelay = 2 * time.Second
	if r.ask != nil {
		cmd.Env = append(os.Environ(), r.ask.env()...)
	}
	return cmd
}

// run runs script on the host, and returns what it printed and its exit
// status; the error is ssh's own failure, as Rex words it.
func (r *sshRoute) run(ctx context.Context, script string) (string, int, error) {
	cmd := r.command(ctx, script)
	var out, errOut syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	code := cmd.ProcessState.ExitCode()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return out.String(), 0, nil
	case ctx.Err() != nil:
		return "", -1, ctx.Err()
	case errors.As(err, &exit) && code != 255:
		return out.String(), code, nil
	case errors.As(err, &exit):
		return "", code, r.failure(errOut.String())
	}
	return "", -1, err
}

// autostart is the script that has GoRex's rex at bin on the host start
// its server, unless REX_AUTOSTART there says not to, and print where
// it listens, as Rex's does with Rex's. A route that may ask starts it
// with a line, which tells it ssh logged in.
func (r *sshRoute) autostart(bin string) string {
	s := fmt.Sprintf(`case "${REX_AUTOSTART-}" in ""|1|t|T|true|TRUE|True) GODEBUG= %[1]s server start --json;; *) GODEBUG= %[1]s server status --json;; esac`, bin)
	if r.ask != nil {
		s = "echo; " + s
	}
	return s
}

// findServer finds GoRex's rex on the host and its server's socket,
// starting the server when none runs and autostart there allows it. The
// server of a socket the endpoint names is not GoRex's to find or start.
func (r *sshRoute) findServer(ctx context.Context) error {
	if r.named {
		return nil
	}
	for _, bin := range remoteRex {
		out, code, err := r.run(ctx, r.autostart(bin))
		if err != nil {
			return err
		}
		if code == 127 {
			continue
		}
		var st struct {
			Endpoint string `json:"endpoint"`
		}
		if code != 0 || json.Unmarshal([]byte(strings.TrimSpace(out)), &st) != nil || !strings.HasPrefix(st.Endpoint, "unix://") {
			return &sshError{kind: "no_server", detail: "no Rex server",
				msg: fmt.Sprintf("no GoRex server is running on %s, and its rex could not start one; start one there with \"rex server start\"", r.host)}
		}
		u, err := url.Parse(st.Endpoint)
		if err != nil {
			return err
		}
		sock := u.Path // not socketPath: on Windows that has this machine's slashes
		if err := forwardable(r.host, sock); err != nil {
			return err
		}
		r.bin, r.sock = bin, sock
		return nil
	}
	return &sshError{kind: "rex_not_found", detail: "rex not found on the host",
		msg: fmt.Sprintf("GoRex's rex was not found on %s. To install it there from here, run \"rex server install %s\"", r.host, r.dest)}
}

// forwardable is the error of a host's socket that ssh cannot forward to:
// ssh -L puts this machine's environment and names in place of ${NAME} and
// %u, for the host to read, and takes : and \ as its own.
func forwardable(host, sock string) error {
	if strings.HasPrefix(sock, "/") && !strings.Contains(sock, "${") && !strings.ContainsAny(sock, "%:\\") && !strings.ContainsFunc(sock, unicode.IsControl) {
		return nil
	}
	return &sshError{kind: "other", detail: "a socket ssh cannot forward",
		msg: fmt.Sprintf("the server on %s listens at %q, which ssh cannot forward: the path has one of ${ %% : \\", host, sock)}
}

// forwardSocket is where the forward listens here, chosen once: the
// host's own socket while this process holds its lock, as Rex's, else one
// in a folder of this process's.
func (r *sshRoute) forwardSocket() (string, error) {
	if r.local != "" {
		return r.local, nil
	}
	sum := sha256.Sum256([]byte(r.dest + "\x00" + r.sock))
	name := hex.EncodeToString(sum[:8])
	lock, err := os.OpenFile(filepath.Join(r.dir, name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	if rex.LockFile(lock) == nil {
		r.lock, r.local = lock, filepath.Join(r.dir, name+".sock")
		return r.local, nil
	}
	lock.Close()
	// Each route has its own, as closing one removes it.
	base := filepath.Join(r.dir, fmt.Sprintf("p%d", os.Getpid()))
	own := base
	for n := 2; ; n++ {
		if err = os.Mkdir(own, 0o700); !errors.Is(err, os.ErrExist) {
			break
		}
		own = fmt.Sprintf("%s-%d", base, n)
	}
	if err == nil {
		err = os.Mkdir(filepath.Join(own, "ssh"), 0o700)
	}
	if err != nil {
		return "", err
	}
	r.own, r.local = own, filepath.Join(own, "ssh", name+".sock")
	return r.local, nil
}

// startForward starts the ssh that forwards a socket here to the
// server's on the host, and waits for it to listen.
func (r *sshRoute) startForward(ctx context.Context) error {
	local, err := r.forwardSocket()
	if err != nil {
		return err
	}
	args := []string{"-N", "-T", "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindUnlink=yes", "-o", "StreamLocalBindMask=0177"}
	args = append(append(args, r.keepalive()...), "-o", "ControlMaster=no", "-o", "ControlPath=none")
	args = append(append(args, r.tail()...), "-L", local+":"+r.sock, "--", r.dest)
	// A dead forward's socket would pass for this one's until it listens.
	os.Remove(local)
	cmd := r.ssh(context.Background(), args)
	inOwnGroup(cmd)
	errOut := &syncBuffer{}
	cmd.Stderr = errOut
	if err := cmd.Start(); err != nil {
		return err
	}
	stop, err := watch(cmd)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); stop(); close(exited) }()
	r.mu.Lock()
	r.forward, r.fwdErr, r.fwdDone = cmd, errOut, exited
	r.mu.Unlock()
	for {
		if _, err := os.Stat(r.local); err == nil {
			return nil
		}
		select {
		case <-exited:
			return r.failure(errOut.String())
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// refused reports whether the host refused the forward's connections,
// as one whose sshd allows no forwarding does: whether the forward says
// so, which it may print just after the connection ends.
func (r *sshRoute) refused() bool {
	r.mu.Lock()
	b := r.fwdErr
	r.mu.Unlock()
	for deadline := time.Now().Add(time.Second); b != nil; time.Sleep(20 * time.Millisecond) {
		if strings.Contains(b.String(), "open failed") {
			return true
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return false
}

// dialStdio is a connection to the server through an ssh that runs
// rex __internal dial-stdio on the host.
func (r *sshRoute) dialStdio(ctx context.Context) (net.Conn, error) {
	// As Rex's, a connection's ssh keeps the CLI's keepalives on any route.
	cmd := r.commandAlive(context.Background(), fmt.Sprintf("GODEBUG= exec %s -S %s __internal dial-stdio", r.bin, shellWord(r.sock)), keepalive(5))
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.children = append(r.children, cmd)
	r.mu.Unlock()
	return &pipeConn{Reader: out, WriteCloser: in, end: sync.OnceFunc(func() {
		r.mu.Lock()
		i := slices.Index(r.children, cmd)
		if i >= 0 {
			r.children = slices.Delete(slices.Clone(r.children), i, i+1)
		}
		r.mu.Unlock()
		if i >= 0 { // else close ends it
			cmd.Process.Kill()
			go cmd.Wait()
		}
	})}, nil
}

// forwardTo connects to the host's server through the forward, unless
// the host refused one in the last day; refused says the host does not
// allow forwarding, which is remembered, as Rex's state file keeps it.
func (r *sshRoute) forwardTo(ctx context.Context) (c *rex.Client, refused bool, err error) {
	if !r.named && forwardRefused(r.dest) {
		return nil, true, nil
	}
	if err := r.startForward(ctx); err != nil {
		return nil, false, err
	}
	c, err = r.hello(ctx, func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", r.local) })
	if err != nil && !r.refused() {
		return nil, false, err
	}
	refused = err != nil
	if r.named {
		// No rex there is known to serve dial-stdio instead.
		if refused {
			err = r.unreached()
		}
		return c, false, err
	}
	rememberForward(r.dest, r.sock, refused)
	return c, refused, nil
}

// unreached is why the forward to a socket the endpoint names led to no
// server.
func (r *sshRoute) unreached() error {
	r.mu.Lock()
	out := r.fwdErr.String()
	r.mu.Unlock()
	if strings.Contains(out, "administratively prohibited") {
		return &sshError{kind: "forward", detail: "ssh forwarding refused", msg: fmt.Sprintf("%s does not allow ssh to forward to %s", r.host, r.sock)}
	}
	return &sshError{kind: "no_server", detail: "no Rex server", msg: fmt.Sprintf("no Rex server is running at %s on %s; start one there with \"rex server start\"", r.sock, r.host)}
}

// dial connects to the host's server: through the forward, or, where the
// host refuses forwarding, through dial-stdio.
func (r *sshRoute) dial(ctx context.Context) (*rex.Client, error) {
	if err := r.findServer(ctx); err != nil {
		return nil, err
	}
	c, refused, err := r.forwardTo(ctx)
	if !refused {
		return c, err
	}
	r.stdio = true
	return r.hello(ctx, r.dialStdio)
}

func (r *sshRoute) hello(ctx context.Context, dial rex.DialFunc) (*rex.Client, error) {
	if r.connect != nil {
		return r.connect(ctx, dial)
	}
	return rex.DialCLIVia(ctx, r.oldest, dial)
}

// hostRoute is a server's route to a host that runs blocks for it.
type hostRoute struct{ r *sshRoute }

// HostRoute is the way of a server to the host of an ssh:// endpoint, its
// ssh asking nothing: no one is there to answer.
func HostRoute(endpoint string) (rex.SSHRoute, error) {
	r, err := newRoute(endpoint, nil)
	if err != nil {
		return nil, err
	}
	return hostRoute{r}, nil
}

func (h hostRoute) Dial(ctx context.Context, connect rex.SSHConnect) (*rex.Client, error) {
	h.r.connect = connect
	return h.r.dial(ctx)
}

// Close ends the route's ssh processes, and forgets it: a server makes many
// in its life.
func (h hostRoute) Close() {
	h.r.close()
	routes.Lock()
	defer routes.Unlock()
	routes.list = slices.DeleteFunc(routes.list, func(o *sshRoute) bool { return o == h.r })
}

// dialSSH connects to the server an ssh:// endpoint names, as dialEndpoint
// does, its ssh asking at this terminal when there is one.
func dialSSH(ctx context.Context, endpoint string) (dialed, error) {
	var ask *askServer
	if isTerminal(os.Stdin) && isTerminal(os.Stderr) {
		var err error
		if ask, err = newAskServer(terminalAsker{}); err != nil {
			return dialed{}, err
		}
	}
	r, err := newRoute(endpoint, ask)
	if err != nil {
		return dialed{}, err
	}
	c, err := r.dial(ctx)
	if err != nil {
		var se *sshError
		if !errors.As(err, &se) {
			err = &sshError{kind: "other", msg: err.Error()}
		}
		return dialed{}, err
	}
	return dialed{c, endpoint}, nil
}

// failure is ssh's failure, from what it printed, as Rex's CLI words it.
func (r *sshRoute) failure(stderr string) *sshError {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(stderr, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "Warning: Permanently added") {
			lines = append(lines, l)
		}
	}
	last := ""
	if len(lines) > 0 {
		last = lines[len(lines)-1]
	}
	find := func(s string) string {
		for _, l := range lines {
			if strings.Contains(l, s) {
				return l
			}
		}
		return ""
	}
	others := func(except string) []string {
		var out []string
		for _, l := range lines {
			if l != except {
				out = append(out, "  "+l)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return append([]string{"ssh printed:"}, out...)
	}
	batch := r.ask == nil
	switch {
	case find("Host key verification failed") != "":
		l := find("Host key verification failed")
		e := &sshError{kind: "host_key", detail: "ssh: " + l, msg: fmt.Sprintf("ssh host key verification failed (%s): %s", r.dest, l)}
		if batch {
			e.lines = []string{fmt.Sprintf("ssh could not ask whether to trust the host's key here. Run \"ssh %s\" once in a terminal to check and accept it, or run the command in a terminal", r.dest)}
		} else {
			e.lines = others(l)
		}
		return e
	case find("Permission denied") != "":
		l := find("Permission denied")
		e := &sshError{kind: "auth", detail: "ssh: " + l, msg: fmt.Sprintf("ssh authentication failed (%s): %s", r.dest, l)}
		if batch {
			e.lines = []string{"ssh could not ask for a passphrase or password here. Add the key to ssh-agent with ssh-add, or run the command in a terminal"}
		} else {
			e.lines = others(l)
		}
		return e
	case find("kex_exchange_identification") != "" && find("UNKNOWN port 65535") != "":
		// A proxy that ended before the login: ssh, sharing the login,
		// hides what the proxy said.
		return &sshError{kind: "connect", detail: "ssh: " + last, lines: others(""),
			msg: fmt.Sprintf("ssh could not connect to the host (%s): its ProxyCommand or ProxyJump stopped before ssh could log in. Run ssh to this host in a terminal to see the proxy's error, which ssh hides when it shares a connection", r.dest)}
	case strings.HasPrefix(last, "ssh: ") || strings.HasPrefix(last, "banner exchange:") || strings.Contains(last, "Connection timed out") || strings.HasSuffix(last, " timed out") || strings.Contains(last, "Connection refused"):
		return &sshError{kind: "connect", detail: "ssh: " + strings.TrimPrefix(last, "ssh: "), msg: fmt.Sprintf("ssh could not connect to the host (%s): %s", r.dest, last)}
	}
	return &sshError{kind: "other", detail: "ssh: " + last, msg: fmt.Sprintf("ssh failed (%s): %s", r.dest, last)}
}

// shellWord is s as one word of a POSIX shell: as it is when nothing in
// it is special, else in single quotes.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./,:@%+=-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// pipeConn is a connection made of a process's output and input.
type pipeConn struct {
	io.Reader
	io.WriteCloser
	end func() // ends the process
}

func (c *pipeConn) Close() error {
	c.WriteCloser.Close()
	c.end()
	return nil
}
func (c *pipeConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (c *pipeConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "ssh" }

// maxSSHOutput is how much of what an ssh prints is kept: a host may print
// without end.
const maxSSHOutput = 1 << 20

// syncBuffer is a buffer a process writes while another goroutine reads. It
// drops what comes after maxSSHOutput.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Write(p[:min(len(p), maxSSHOutput-b.b.Len())])
	return len(p), nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
