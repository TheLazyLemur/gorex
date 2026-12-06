package rex

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// agentSocks is the directory of the SSH agents the server gives its
// terminals, as Rex's: a terminal's SSH_AUTH_SOCK, t- and the end of its
// block's ID, links to its session's, s- and the end of the session's ID,
// which links to the session's forwarded agent, the socket f- and the
// same, while rex forward ssh-agent runs, else to the agent the server
// started with, kept in the file ambient, else to nothing.
type agentSocks struct {
	dir, ambient string

	mu        sync.Mutex
	forwarded map[string]bool // the sessions whose agent is forwarded
}

// maxSocketPath is the longest path a Unix socket may have, on macOS.
const maxSocketPath = 103

// openAgentSocks empties the directory of the agents of the server
// listening on sock, for a new start; nil, with no sockets for its
// terminals, where it cannot have one.
func openAgentSocks(sock string) *agentSocks {
	if runtime.GOOS == "windows" {
		return nil
	}
	// shortcut: Rex keeps a Linux server's in $XDG_RUNTIME_DIR/rex/agent; GoRex's are in its own directory on every system. Move them there if a short or memory-backed path matters.
	dir := filepath.Join(Dir(), "agent", endpointHash(sock)[:8])
	if n := len(dir) + len("/f-") + 12; n > maxSocketPath {
		log.Printf("rex: not giving terminals SSH agent sockets: a socket in %q would have a path of %d bytes, longer than the %d a socket path may have", dir, n, maxSocketPath)
		return nil
	}
	a := &agentSocks{dir: dir, ambient: os.Getenv("SSH_AUTH_SOCK"), forwarded: map[string]bool{}}
	// A server started in one of its own terminals keeps the agent the
	// last one started with, not a link to itself.
	if strings.HasPrefix(a.ambient, dir+string(filepath.Separator)) {
		b, _ := os.ReadFile(filepath.Join(dir, "ambient"))
		a.ambient = string(b)
	}
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("rex: not giving terminals SSH agent sockets: %v", err)
		return nil
	}
	if a.ambient != "" {
		if err := os.WriteFile(filepath.Join(dir, "ambient"), []byte(a.ambient), 0o600); err != nil {
			log.Printf("rex: recording the server's own SSH agent: %v", err)
		}
	}
	return a
}

// path is the link or socket of a kind, t, s or f, for an ID.
func (a *agentSocks) path(kind, id string) string {
	return filepath.Join(a.dir, kind+"-"+id[len(id)-12:])
}

// link points name at target, at once, or removes it for none.
func link(name, target string) {
	if target == "" {
		os.Remove(name)
		return
	}
	tmp := name + ".new"
	os.Remove(tmp)
	err := os.Symlink(target, tmp)
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		log.Printf("rex: linking SSH agent %s: %v", name, err)
	}
}

// terminal links a terminal's agent to its session's.
func (a *agentSocks) terminal(block, session string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	link(a.path("t", block), a.path("s", session))
	a.session(session)
}

// session points a session's agent where it leads now.
func (a *agentSocks) session(id string) {
	target := a.ambient
	if a.forwarded[id] {
		target = a.path("f", id)
	}
	link(a.path("s", id), target)
}

// forward points a session's agent at its forward, or back.
func (a *agentSocks) forward(session string, up bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if up {
		a.forwarded[session] = true
	} else {
		delete(a.forwarded, session)
	}
	a.session(session)
}

// dropTerminal and dropSession remove a closed one's link.
func (a *agentSocks) dropTerminal(block string) {
	if a != nil {
		os.Remove(a.path("t", block))
	}
}

func (a *agentSocks) dropSession(id string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.forwarded, id)
	os.Remove(a.path("s", id))
}

// close removes the directory, as the server stops.
func (a *agentSocks) close() {
	if a != nil {
		os.RemoveAll(a.dir)
	}
}
