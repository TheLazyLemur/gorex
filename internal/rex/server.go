//go:build darwin || freebsd || linux || windows

package rex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gorex/internal/rexlua"
	"gorex/internal/terminfo"
)

// Server owns the sessions, and the blocks of their windows.
type Server struct {
	// term is the TERM the server's terminals are given, decided as it
	// starts, as Rex's is.
	term      string
	mu        sync.Mutex
	rsessions []*rsession
	// blocks are the blocks by ID, and blockOrder their IDs as they were
	// made.
	blocks     map[string]*block
	blockOrder []string
	ctrls      map[*ctrl]struct{}
	// quitting keeps the blocks in their windows as the server ends them,
	// to start them again next time.
	quitting bool
	saveMu   sync.Mutex
	// saved is set, under saveMu, once the stopping server has saved its
	// sessions for the last time: a request still running saves nothing
	// after Serve returns.
	saved   bool
	started time.Time
	// dir and sock are the server's directory and socket, fixed as it
	// starts.
	dir, sock string
	// listeners are where the server takes connections, as server.status
	// lists them, its socket first.
	listeners []listener
	// hostID names the machine and account, kept in dir as Rex keeps its
	// own: servers that share files share it.
	hostID   string
	exe      string
	exeTime  time.Time
	instance string
	// ctrlSeq counts the clients that joined, to order them.
	ctrlSeq int
	// idempotency holds the calls made with an idempotency_key.
	idempotency idempotency
	// stopping keeps a client whose connection drops from waiting to
	// reconnect.
	stopping bool
	tickets  map[string]*ticket
	// focusSeq numbers the sessions' focus changes, to order them.
	focusSeq uint64
	// configGen counts the loads of the configuration file, the first as
	// the server starts, and config is what the last one found; keyConfig
	// is the load whose bindings the keymap has, which one that stops with
	// an error replaces only when no load before it read a file to its
	// end; configMu keeps loads in turn.
	configGen uint64
	config    *rexlua.Config
	keyConfig *rexlua.Config
	configMu  sync.Mutex
	// rules are the Program Resume trust rules of the configuration
	// loaded last, which blocks read without the server's lock.
	rules    atomic.Pointer[ruleSet]
	limits   serverLimits
	idleFrom time.Time
	opts     ServeOptions
	quit     chan struct{}
	quitOnce sync.Once
}

// idleTimeout is how long a server with no blocks and no app waits
// before it exits.
const idleTimeout = 10 * time.Minute

// ServeOptions are how a server runs, as rex server run's flags set them.
type ServeOptions struct {
	// Dir holds the server's lock and saved sessions, and Socket is where
	// it listens; ServerDir gives the directory for a socket.
	Dir, Socket string
	// Restore starts the saved sessions again and saves them; without it
	// the server starts with none and saves nothing.
	Restore bool
	// Config is the configuration file's path; Rex's, which
	// rexlua.ConfigPath gives, when empty.
	Config string
	// ExitEmpty stops the server a while after its last block and client
	// are gone.
	ExitEmpty bool
	// SocketMode is the socket's permissions; 0600 when 0.
	SocketMode os.FileMode
	// MaxSessions, MaxBlocks, MaxWindows and MaxPanes are the server's
	// limits, as Rex's: 0, or less, for none.
	MaxSessions, MaxBlocks, MaxWindows, MaxPanes int
	// BinDir is the directory of the rex CLI the server's terminals run:
	// their REX_BIN_DIR, first on their PATH. None when empty.
	BinDir string
	// Shell is the shell a terminal whose options name none starts; the
	// account's login shell, as Rex's, when empty.
	Shell string
	// Extra are the endpoints it listens on besides Socket, as
	// ParseListen checked them.
	Extra []Listen
	// StateDir holds what the server keeps for every endpoint, as Rex's
	// state directory does: its hosts.
	StateDir string
}

// DefaultOptions are how the app's server runs: in GoRex's directory,
// with Rex's default limits, stopping once nothing uses it.
func DefaultOptions(dir string) ServeOptions {
	l := defaultLimits
	return ServeOptions{Dir: dir, StateDir: dir, Socket: socketIn(dir), Restore: true, ExitEmpty: true,
		MaxSessions: l.sessions, MaxBlocks: l.blocks, MaxWindows: l.windows, MaxPanes: l.panes}
}

// terminalType is the TERM a server started now gives its terminals:
// xterm-rex where rex terminfo setup made it safe, as Rex decides.
func terminalType() string {
	a, err := terminfo.ThisAccount()
	if err != nil {
		return terminfo.Fallback
	}
	return a.Term()
}

// Serve runs the app's server until it is shut down, its terminals
// running the rex CLI in binDir: it returns an error at once when another
// server already runs.
func Serve(binDir string) error {
	o := DefaultOptions(Dir())
	o.BinDir = binDir
	return ServeWith(o)
}

// ServerDir is the directory the server listening on sock keeps its lock
// and saved sessions in: GoRex's own directory for its own socket, else,
// as Rex keeps a server's, servers/<SHA-256 of its endpoint>/snapshot
// below stateDir, GoRex's own directory when stateDir is empty.
func ServerDir(stateDir, sock string) string {
	if stateDir == "" && sock == SocketPath() {
		return Dir()
	}
	return filepath.Join(serversDir(stateDir), endpointHash(sock), "snapshot")
}

// DetachedLog is where the server listening on sock logs when rex server
// start launched it, as Rex keeps it: servers/<SHA-256 of its
// endpoint>.log below stateDir, GoRex's own directory when it is empty.
func DetachedLog(stateDir, sock string) string {
	return filepath.Join(serversDir(stateDir), endpointHash(sock)+".log")
}

func serversDir(stateDir string) string {
	if stateDir == "" {
		return filepath.Join(Dir(), "servers")
	}
	return filepath.Join(MachineDir(stateDir), "servers")
}

func endpointHash(sock string) string {
	sum := sha256.Sum256([]byte(Endpoint(sock)))
	return hex.EncodeToString(sum[:])
}

// DiscardSessions deletes the sessions a stopped server saved in dir,
// and tells whether it had any.
func DiscardSessions(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if dir == Dir() {
		// GoRex's own directory holds the socket and log too.
		return true, os.Remove(filepath.Join(dir, "state.json"))
	}
	return true, os.RemoveAll(dir)
}

// ServeWith runs a server as o says until it is shut down: it returns an
// error at once when another server already runs in o.Dir.
func ServeWith(o ServeOptions) error {
	dir := o.Dir
	setupCgroups()
	if filepath.Base(filepath.Dir(o.StateDir)) == "machines" {
		log.Printf("rex: another machine uses %s, so this machine keeps its state in %s", filepath.Dir(filepath.Dir(o.StateDir)), o.StateDir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "server.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := lockFile(lock); err != nil {
		return errors.New("rex: a server already runs")
	}
	defer lock.Close()
	sock := o.Socket
	ln, err := listenLocal(sock)
	if err != nil {
		return err
	}
	if o.SocketMode != 0 {
		if err := chmodSocket(sock, o.SocketMode); err != nil {
			ln.Close()
			return err
		}
	}
	lns := []net.Listener{ln}
	listeners := []listener{{Endpoint: Endpoint(sock), Addresses: []string{sock}, Transport: localTransport, Admission: "peer_credentials", Primary: true}}
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	for _, l := range o.Extra {
		eln, info, err := listenExtra(l)
		if err != nil {
			return fmt.Errorf("listening on %s: %w", l.Endpoint, err)
		}
		lns, listeners = append(lns, eln), append(listeners, info)
	}
	unlimited := func(n int) int {
		if n <= 0 {
			return math.MaxInt
		}
		return n
	}
	s := &Server{
		blocks: map[string]*block{}, ctrls: map[*ctrl]struct{}{}, tickets: map[string]*ticket{}, started: time.Now(),
		idleFrom: time.Now(), quit: make(chan struct{}), instance: newUUID(), dir: dir, sock: sock, hostID: hostID(dir),
		limits: serverLimits{unlimited(o.MaxSessions), unlimited(o.MaxBlocks), unlimited(o.MaxWindows), unlimited(o.MaxPanes)},
		opts:   o, term: terminalType(), listeners: listeners,
	}
	if s.opts.Config == "" {
		s.opts.Config = rexlua.ConfigPath()
	}
	s.loadConfig()
	// The app's layout of before the server kept sessions.
	os.Remove(filepath.Join(dir, "layout.json"))
	if o.Restore {
		s.load()
	} else {
		log.Print("rex: not restoring or saving sessions, as the server started with --restore=false")
	}
	s.exe, s.exeTime = Executable()
	if o.ExitEmpty {
		go s.watchIdle()
	}
	// A SIGTERM stops the server as server.stop does, its sessions saved.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			s.shutdown()
		case <-s.quit:
		}
	}()
	log.Printf("rex: serving on %s (pid %d)", sock, os.Getpid())
	s.serve(lns)
	s.save()
	s.saveMu.Lock()
	s.saved = true
	s.saveMu.Unlock()
	s.mu.Lock()
	s.quitting = true
	all := make([]*block, 0, len(s.blocks))
	for _, b := range s.blocks {
		all = append(all, b)
	}
	s.mu.Unlock()
	for _, b := range all {
		b.kill()
	}
	os.Remove(sock)
	for _, l := range o.Extra {
		if l.Network == "unix" {
			os.Remove(l.Address)
		}
	}
	return nil
}

func (s *Server) watchIdle() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.quit:
			return
		case <-t.C:
		}
		s.mu.Lock()
		idle := len(s.blocks) == 0 && len(s.ctrls) == 0 && time.Since(s.idleFrom) > idleTimeout
		s.mu.Unlock()
		if idle {
			log.Print("rex: idle, exiting")
			s.shutdown()
			return
		}
	}
}

func (s *Server) shutdown() { s.quitOnce.Do(func() { close(s.quit) }) }

// Spawn starts a server in the background, as a process of its own that
// outlives its caller: this executable run with args, -server for the
// app's, server run for the rex command line's.
func Spawn(args ...string) error {
	return SpawnLogged(filepath.Join(Dir(), "server.log"), nil, args...)
}

// SpawnLogged is Spawn with the server's output appended to the file
// log, and env added to its environment.
func SpawnLogged(logPath string, env []string, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer devnull.Close()
	cmd := exec.Command(exe, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, logf, logf
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.SysProcAttr = detached()
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// hostID returns the host ID kept in dir, making one the first time;
// none when it can be neither read nor kept.
func hostID(dir string) string {
	p := filepath.Join(dir, "host-id")
	if b, err := os.ReadFile(p); err == nil {
		return strings.TrimSpace(string(b))
	}
	id := newUUID()
	if err := os.WriteFile(p, []byte(id+"\n"), 0o600); err != nil {
		return ""
	}
	return id
}
