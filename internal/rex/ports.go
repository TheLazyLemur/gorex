//go:build darwin || freebsd || linux || windows

package rex

import (
	stdcmp "cmp"
	"net/netip"
	"slices"
	"time"
)

type portsOut struct {
	Status    string        `json:"status" jsonschema:"How complete ports is: ok if every process in the terminal was looked at, partial if some could not be, or unsupported if this server cannot list ports for this terminal."`
	Ports     []portOut     `json:"ports" jsonschema:"The ports programs in the terminal listen on, sorted by port and then by address, one for each protocol, address and port."`
	Processes []processDesc `json:"processes" jsonschema:"The processes that hold the ports, sorted by pid, each described as process describes it when its first port was found."`
	// shortcut: never truncated, as a terminal's ports fit in one reply;
	// keep a copy for blob_read once a terminal's may not.
	Truncated bool   `json:"truncated,omitempty" jsonschema:"True if entries were left out from the end of ports so that the reply fits in one message."`
	ID        uint64 `json:"id,omitempty" jsonschema:"Set only when truncated: the stored whole reply, for blob_read."`
}

type portOut struct {
	Port        int       `json:"port" jsonschema:"The port number."`
	Address     string    `json:"address" jsonschema:"The address the socket is bound to, as an IP literal with no brackets; an IPv4 address mapped into IPv6 as plain IPv4."`
	Protocol    string    `json:"protocol" jsonschema:"The transport protocol, tcp today."`
	FirstSeenAt time.Time `json:"first_seen_at" jsonschema:"When the server first saw this address and port held by this process in this terminal."`
	PID         int       `json:"pid,omitempty" jsonschema:"The process that holds the socket, or the first started of several that share it."`
}

// A heldPort is a listening TCP socket a process holds; started orders
// processes by when they started.
type heldPort struct {
	addr    netip.Addr
	port    int
	pid     int
	started int64
}

// portKey is a port as one process of the terminal holds it.
type portKey struct {
	addr netip.Addr
	port int
	pid  int
}

// portsSeen is what a terminal's ports looked like at its last scan.
type portsSeen struct {
	at    map[portKey]time.Time
	procs map[int]processDesc
}

// family is the process pid and its descendants, given each process's
// children.
func family(pid int, children map[int][]int) map[int]bool {
	in := map[int]bool{}
	for next := []int{pid}; len(next) > 0; next = next[1:] {
		if !in[next[0]] {
			in[next[0]] = true
			next = append(next, children[next[0]]...)
		}
	}
	return in
}

// portsMethod is ports, whose lists are never null, whose port is in
// range and whose times are date-times, as in Rex.
func portsMethod() *blockMethod {
	m := bdef("ports", "List the TCP ports programs in the terminal listen on, each with its address and the process that holds it.", (*Server).terminalPorts)
	for _, k := range []string{"ports", "processes"} {
		m.output.Properties[k].Type, m.output.Properties[k].Types = "array", nil
	}
	p := portRange(m.output.Properties["ports"].Items)
	p.Properties["first_seen_at"].Format = "date-time"
	zero := 0.0
	m.output.Properties["id"].Minimum = &zero
	return m
}

func (s *Server) terminalPorts(_ *ctrl, b *block, _ struct{}) (portsOut, error) {
	return b.ports(), nil
}

// ports scans the TCP ports the terminal's processes listen on: none,
// unsupported, once its program has exited.
func (b *block) ports() portsOut {
	out := portsOut{Status: "unsupported", Ports: []portOut{}, Processes: []processDesc{}}
	b.mu.Lock()
	exited := b.exited
	b.mu.Unlock()
	if exited {
		return out
	}
	ls, status := terminalListeners(b.p.pid())
	if status == "unsupported" {
		return out
	}
	out.Status = status
	// One for each address and port, held by the first started of the
	// processes that share it.
	slices.SortFunc(ls, func(x, y heldPort) int {
		return stdcmp.Or(stdcmp.Compare(x.port, y.port), x.addr.Compare(y.addr), stdcmp.Compare(x.started, y.started), stdcmp.Compare(x.pid, y.pid))
	})
	ls = slices.CompactFunc(ls, func(x, y heldPort) bool { return x.port == y.port && x.addr == y.addr })

	b.portsMu.Lock()
	defer b.portsMu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	seen := portsSeen{at: map[portKey]time.Time{}, procs: map[int]processDesc{}}
	for _, l := range ls {
		k := portKey{l.addr, l.port, l.pid}
		at, ok := b.portsSeen.at[k]
		if !ok {
			at = now
		}
		seen.at[k] = at
		if _, ok := seen.procs[l.pid]; !ok {
			d, ok := b.portsSeen.procs[l.pid]
			if !ok {
				d = describe(l.pid)
			}
			seen.procs[l.pid] = d
			out.Processes = append(out.Processes, d)
		}
		out.Ports = append(out.Ports, portOut{Port: l.port, Address: l.addr.String(), Protocol: "tcp", FirstSeenAt: at, PID: l.pid})
	}
	b.portsSeen = seen
	slices.SortFunc(out.Processes, func(x, y processDesc) int { return stdcmp.Compare(x.PID, y.PID) })
	return out
}
