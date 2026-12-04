//go:build darwin || linux || windows

package rex

import (
	"errors"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Server owns the sessions, and the blocks of their windows.
type Server struct {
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
	// hostID names the machine and account, kept in dir as Rex keeps its
	// own: servers that share files share it.
	hostID   string
	exe      string
	exeTime  time.Time
	instance string
	// ctrlSeq counts the clients that joined, to order them.
	ctrlSeq int
	// stopping keeps a client whose connection drops from waiting to
	// reconnect.
	stopping bool
	tickets  map[string]*ticket
	// focusSeq numbers the sessions' focus changes, to order them.
	focusSeq uint64
	// configGen counts the loads of the configuration, the first as the
	// server starts.
	configGen uint64
	limits    serverLimits
	idleFrom  time.Time
	quit      chan struct{}
	quitOnce  sync.Once
}

// idleTimeout is how long a server with no blocks and no app waits
// before it exits.
const idleTimeout = 10 * time.Minute

// Serve runs the server until it is shut down: it returns an error at
// once when another server already runs.
func Serve() error { return serveIn(Dir()) }

// serveIn is Serve with dir as the server's directory.
func serveIn(dir string) error {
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
	sock := socketIn(dir)
	ln, err := listenLocal(sock)
	if err != nil {
		return err
	}
	s := &Server{
		blocks: map[string]*block{}, ctrls: map[*ctrl]struct{}{}, tickets: map[string]*ticket{}, started: time.Now(),
		idleFrom: time.Now(), configGen: 1, limits: defaultLimits, quit: make(chan struct{}), instance: newUUID(), dir: dir, sock: sock, hostID: hostID(dir),
	}
	// The app's layout of before the server kept sessions.
	os.Remove(filepath.Join(dir, "layout.json"))
	s.load()
	s.exe, s.exeTime = Executable()
	go s.watchIdle()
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
	s.serve(ln)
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
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(Dir(), "server.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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
