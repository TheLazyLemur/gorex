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
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gorex/internal/devicepolicy"
	"gorex/internal/rexlua"
	"gorex/internal/terminfo"
)

// Server holds the sessions, their blocks and the clients connected to
// them. mu is the server lock; the fields marked so are guarded by
// another.
type Server struct {
	term string // TERM its terminals get, fixed as it starts

	mu         sync.Mutex
	rsessions  []*rsession
	blocks     map[string]*block
	blockOrder []string // block IDs in the order they were made
	ctrls      map[*ctrl]struct{}
	// quitting: the server stops, and its blocks stay in their windows to
	// start again next time.
	quitting bool
	// pluginBlocks are the blocks that live in a run of their plugin.
	pluginBlocks map[string]*block

	saveMu sync.Mutex
	saved  bool // the last save happened, and later requests save nothing

	started   time.Time
	dir, sock string
	listeners []listener // as server.status lists them, the socket's first
	// policyOff is what the device policy turned off as the server
	// started, as server.status lists it in device_policy's disabled.
	policyOff []devicepolicy.Item
	hostID    string
	agents    *agentSocks // the SSH agents of its terminals; nil for none
	exe       string
	exeTime   time.Time
	instance  string // this run's UUID
	ctrlSeq   int    // clients that joined
	attaches  int    // attachments of clients to sessions

	idempotency idempotency
	links       map[string]*hostLink // to the hosts that run blocks, by ID
	hostWaits   hostLimits           // set as it starts
	stopping    bool                 // dropped clients no longer wait to reconnect
	tickets     map[string]*ticket
	focusSeq    uint64
	configGen   uint64
	plugins     pluginCreators // its own lock, taken after mu
	supervisor  *supervisor    // runs the block plugins; its lock comes after mu
	config      *rexlua.Config
	keyConfig   *rexlua.Config // the load whose key bindings the keymap has
	configMu    sync.Mutex     // one config load at a time
	luaLog      *rexlua.Logger // where rex.log in the configuration file writes
	login       loginPath      // the login shell's PATH, once a script asks
	rules       atomic.Pointer[ruleSet]
	limits      serverLimits
	idleFrom    time.Time // since when the server has had no blocks
	opts        ServeOptions
	quit        chan struct{}
	quitOnce    sync.Once
	httpSrv     *http.Server
	// policyStop is why the device policy stopped the server, if it did.
	policyStop error

	staging stagingRecords

	tsOp       sync.Mutex // one built-in Tailscale change at a time
	tsNode     *tailnetNode
	tsStatus   tailscaleStatus
	tsHostname string // the name a rename gave
}

// idleTimeout is how long a server with ExitEmpty waits with no blocks
// and no clients before it exits.
const idleTimeout = 10 * time.Minute

// ServeOptions are how a server runs, as rex server run's flags set them.
type ServeOptions struct {
	// Dir holds the server's lock and saved sessions, and Socket is where
	// it listens; ServerDir gives the directory for its endpoint.
	Dir, Socket string
	// Primary is the TCP endpoint it listens on in place of a socket,
	// when Socket is empty.
	Primary Listen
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
	// Program is the rex CLI that runs a Lua module: BinDir's rex when empty.
	Program string
	// Shell is the shell a terminal whose options name none starts; the
	// account's login shell, as Rex's, when empty.
	Shell string
	// Extra are the endpoints it listens on besides Socket, as
	// ParseListen checked them.
	Extra []Listen
	// StateDir holds what the server keeps for every endpoint, as Rex's
	// state directory does: its hosts, and built-in Tailscale's nodes.
	StateDir string
	// Tailscale is how built-in Tailscale starts.
	Tailscale TailscaleOptions
	// NoFS leaves out the fs block, so that no client copies files to or
	// from this machine, as Rex's --no-fs.
	NoFS bool
	// Tailscaled is the LocalAPI socket of the machine's own tailscaled,
	// which the tailnet endpoints of Extra go through; the platform's
	// when empty. TailnetAllowIdentified lets in everyone it identifies
	// there, not only the host's owner.
	Tailscaled             string
	TailnetAllowIdentified bool
	// AllowAnonymous is --allow-anonymous: only the device policy reads
	// it, the TCP endpoints of Extra already checked against it.
	AllowAnonymous bool
	// SSH makes a way to the server of an ssh:// host of the host list,
	// which runs blocks; without it none can.
	SSH func(endpoint string) (SSHRoute, error)
	// DevicePolicy reads the machine's device policy, as each use of a
	// feature it covers does; devicepolicy.Read's when nil.
	DevicePolicy func() *devicepolicy.Policy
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
// running the rex CLI in binDir, and reaching hosts over ssh as ssh makes
// it: it returns an error at once when another server already runs.
func Serve(binDir string, ssh func(endpoint string) (SSHRoute, error)) error {
	o := DefaultOptions(Dir())
	o.BinDir, o.SSH = binDir, ssh
	return ServeWith(o)
}

// ServerDir is the directory the server whose primary endpoint is
// endpoint keeps its lock and saved sessions in: GoRex's own directory
// for its own socket, else, as Rex keeps a server's, servers/<SHA-256 of
// its endpoint>/snapshot below stateDir, GoRex's own directory when
// stateDir is empty.
func ServerDir(stateDir, endpoint string) string {
	if stateDir == "" && endpoint == Endpoint(SocketPath()) {
		return Dir()
	}
	return filepath.Join(serversDir(stateDir), endpointHash(endpoint), "snapshot")
}

// DetachedLog is where the server listening on sock logs when rex server
// start launched it, as Rex keeps it: servers/<SHA-256 of its
// endpoint>.log below stateDir, GoRex's own directory when it is empty.
func DetachedLog(stateDir, sock string) string {
	return filepath.Join(serversDir(stateDir), endpointHash(Endpoint(sock))+".log")
}

func serversDir(stateDir string) string {
	if stateDir == "" {
		return filepath.Join(Dir(), "servers")
	}
	return filepath.Join(MachineDir(stateDir), "servers")
}

func endpointHash(endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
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
		return true, errors.Join(os.RemoveAll(filepath.Join(dir, "blocks")), os.Remove(filepath.Join(dir, "state.json")))
	}
	return true, os.RemoveAll(dir)
}

// serving, which only tests set, is given each server as it starts, to
// drive what no client can, such as a block's availability.
var serving func(*Server)

// ServeWith runs a server until it is shut down; it fails at once when
// another server holds the lock in o.Dir.
func ServeWith(o ServeOptions) error {
	setupCgroups()
	if parent := filepath.Dir(o.StateDir); filepath.Base(parent) == "machines" {
		log.Printf("rex: another machine uses %s, so this machine keeps its state in %s", filepath.Dir(parent), o.StateDir)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(o.Dir, "server.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	// Closed last, releasing the lock once everything else has gone: the
	// next server retries until then.
	defer lock.Close()
	if err := LockFile(lock); err != nil {
		return errors.New("rex: a server already runs")
	}

	if o.DevicePolicy == nil {
		o.DevicePolicy = func() *devicepolicy.Policy { return devicepolicy.Read(Version) }
	}
	extra, policyOff, err := allowedListens(&o)
	if err != nil {
		return err
	}

	sock := o.Socket
	var lns []net.Listener
	var listeners []listener
	// systemd made the socket and removes it, as gorex.socket's
	// RemoveOnStop=yes says.
	fromSystemd := false
	defer func() {
		for _, ln := range lns {
			ln.Close()
		}
	}()
	if sock == "" {
		if o.Primary.Network != "tcp" {
			panic("rex: a server with no socket needs a TCP endpoint")
		}
		extra = append([]Listen{o.Primary}, extra...)
	} else {
		ln, err := systemdListener(sock)
		fromSystemd = ln != nil
		if err == nil && !fromSystemd {
			ln, err = listenLocal(sock)
		}
		if err != nil {
			return err
		}
		lns = append(lns, ln)
		if o.SocketMode != 0 {
			if err := chmodSocket(sock, o.SocketMode); err != nil {
				return err
			}
		}
		listeners = append(listeners, listener{Endpoint: Endpoint(sock), Addresses: []string{sock}, Transport: localTransport, Admission: "peer_credentials", lns: []net.Listener{ln}})
	}
	var td *tailscaled
	for i, l := range extra {
		if td == nil && strings.HasPrefix(l.Network, "tailnet") {
			if td, err = newTailscaled(o.Tailscaled, o.TailnetAllowIdentified); err != nil {
				return fmt.Errorf("binding extra listener %d: %w", slices.Index(o.Extra, l), err)
			}
		}
		ln, info, err := listenExtra(l, td)
		if err != nil && sock == "" && i == 0 {
			return err
		}
		if err != nil {
			// As Rex's, which numbers --extra-listen's endpoints from 0.
			return fmt.Errorf("binding extra listener %d: %w", slices.Index(o.Extra, l), err)
		}
		info.lns = ln
		lns, listeners = append(lns, ln...), append(listeners, info)
	}
	listeners[0].Primary = true

	unlimited := func(n int) int {
		if n <= 0 {
			return math.MaxInt
		}
		return n
	}
	now := time.Now()
	s := &Server{
		hostWaits: hostWaits,
		blocks:    map[string]*block{}, ctrls: map[*ctrl]struct{}{}, tickets: map[string]*ticket{},
		started: now, idleFrom: now, quit: make(chan struct{}), instance: newUUID(), luaLog: rexlua.NewLogger(),
		dir: o.Dir, sock: sock, hostID: hostID(o.Dir),
		limits: serverLimits{unlimited(o.MaxSessions), unlimited(o.MaxBlocks), unlimited(o.MaxWindows), unlimited(o.MaxPanes)},
		opts:   o, term: terminalType(), listeners: listeners, policyOff: policyOff,
		tsStatus: tailscaleStatus{State: "disabled"},
		agents:   openAgentSocks(sock),
	}
	s.supervisor, s.pluginBlocks = newSupervisor(s), map[string]*block{}
	if serving != nil {
		serving(s)
	}
	if s.opts.Config == "" {
		s.opts.Config = rexlua.ConfigPath()
	}
	s.loadConfig()
	if !o.NoFS {
		sweepStaging(o.StateDir)
	}
	os.Remove(filepath.Join(o.Dir, "layout.json")) // an old app version's
	if o.Restore {
		s.load()
	} else {
		log.Printf("rex: not restoring or saving sessions, as the server started with --restore=false")
	}
	s.exe, s.exeTime = Executable()
	if o.ExitEmpty {
		go s.watchIdle()
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
			s.shutdown() // as server.stop does, saving the sessions
		case <-s.quit:
		}
	}()

	log.Printf("rex: serving on %s (pid %d)", listeners[0].Endpoint, os.Getpid())
	notifyReady()
	s.supervisor.start(s.config) // before the file's timers, which may load it again
	s.startConfigTimers()
	if l, ok := lns[0].(*net.UnixListener); ok && sock != "" && !fromSystemd {
		// The socket goes last, with the lock: rex server stop waits for it,
		// and a server started then finds the lock free.
		l.SetUnlinkOnClose(false)
	}
	s.serve()

	// The timers of the configuration file end with the server.
	s.mu.Lock()
	cfg := s.keyConfig
	s.mu.Unlock()
	cfg.Close()
	// The blocks on hosts that are held for an undo end now, so that the state
	// saved has those whose host is away.
	s.mu.Lock()
	var held []*block
	for _, b := range s.blocks {
		if b.far != nil && s.sessionHolding(b.id) == "" {
			held = append(held, b)
		}
	}
	s.mu.Unlock()
	killNow(held)
	s.save()
	// A block that ends from here on stays among the saved ones: the
	// plugins may take seconds to stop.
	s.saveMu.Lock()
	s.saved = true
	s.saveMu.Unlock()
	s.mu.Lock()
	s.quitting = true
	s.mu.Unlock()
	s.supervisor.stop()
	s.mu.Lock()
	blocks := make([]*block, 0, len(s.blocks))
	for _, b := range s.blocks {
		blocks = append(blocks, b)
	}
	s.mu.Unlock()
	var far []*block // together: each may wait for its host
	for _, b := range blocks {
		if b.far != nil {
			far = append(far, b)
			continue
		}
		b.kill()
	}
	killNow(far)
	s.closeLinks()
	s.agents.close()
	if sock != "" && !fromSystemd {
		os.Remove(sock)
	}
	for _, l := range o.Extra {
		if l.Network == "unix" || l.Network == "tailnet-serve" {
			os.Remove(l.Address)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyStop
}

// watchIdle shuts the server down once it has had no blocks and no
// clients for idleTimeout.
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
			log.Printf("rex: idle, exiting")
			s.shutdown()
			return
		}
	}
}

// shutdown tells the server to stop.
func (s *Server) shutdown() { s.quitOnce.Do(func() { close(s.quit) }) }

// Spawn starts a server in the background, a process of its own that
// outlives the caller: this executable run with args (-server for the
// app's, server run for the CLI's), logging to server.log in Dir.
func Spawn(args ...string) error {
	return SpawnLogged(filepath.Join(Dir(), "server.log"), nil, false, args...)
}

// SpawnLogged is Spawn logging to logPath, with env added to the
// environment. As Rex's, a server started from a terminal opened with
// Run as administrator has none of its rights unless elevated asks to
// keep them (rex server start --elevated).
func SpawnLogged(logPath string, env []string, elevated bool, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer null.Close()
	cmd := exec.Command(exe, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, logf, logf
	cmd.Env = append(startEnv(os.Environ()), env...)
	cmd.SysProcAttr = detached()
	if !elevated {
		if err := dropAdminRights(cmd.SysProcAttr); err != nil {
			return err
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// startVars name the variables of the starting environment a server
// started in the background keeps, as Rex's does: the rest are the
// starting program's own, not the login's, and would reach every
// terminal. A name ending in _ keeps every variable it begins.
var startVars = append([]string{"HOME", "PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "TZ", "LANG", "LANGUAGE", "LC_", "XDG_", "REX_", "GOREX_",
	"SSH_AUTH_SOCK", "TERMINFO", "TERMINFO_DIRS", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"},
	map[string][]string{
		"darwin":  {"__CF_USER_TEXT_ENCODING"},
		"linux":   {"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"},
		"freebsd": {"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"},
		// Windows's are the system's and the profile's, and the toolchains'.
		"windows": {"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "OS", "COMPUTERNAME", "USERNAME", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE",
			"USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "SESSIONNAME", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PUBLIC", "ALLUSERSPROFILE", "PROGRAMDATA",
			"PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ONEDRIVE",
			"ONEDRIVECOMMERCIAL", "ONEDRIVECONSUMER", "DRIVERDATA", "PSMODULEPATH", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
			"PROCESSOR_LEVEL", "PROCESSOR_REVISION", "JAVA_HOME", "NODE_PATH", "CUDA_PATH", "GOPATH", "GOROOT", "CARGO_HOME", "RUSTUP_HOME", "DOTNET_ROOT",
			"PYTHONPATH", "PYTHONHOME", "VULKAN_SDK", "VCPKG_ROOT", "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_NDK_HOME", "VSINSTALLDIR", "VCINSTALLDIR",
			"INCLUDE", "LIB", "LIBPATH"},
	}[runtime.GOOS]...)

// startEnv is what of environ a server started in the background keeps.
func startEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if slices.ContainsFunc(startVars, func(v string) bool {
			// Windows's names are the same in any case.
			if runtime.GOOS == "windows" {
				name, v = strings.ToUpper(name), strings.ToUpper(v)
			}
			return name == v || strings.HasSuffix(v, "_") && strings.HasPrefix(name, v)
		}) {
			out = append(out, kv)
		}
	}
	return out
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
