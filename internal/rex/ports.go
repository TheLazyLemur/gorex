//go:build darwin || freebsd || linux || windows

package rex

import (
	stdcmp "cmp"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

type portsOut struct {
	Status    string        `json:"status" jsonschema:"How complete ports is: ok if every process in the terminal was looked at, partial if some could not be, or unsupported if this server cannot list ports for this terminal."`
	Ports     []portOut     `json:"ports" jsonschema:"The ports programs in the terminal listen on, sorted by port and then by address, one for each protocol, address and port."`
	Processes []processDesc `json:"processes" jsonschema:"The processes that hold the ports, sorted by pid, each described as process describes it when its first port was found."`
	Truncated bool          `json:"truncated,omitempty" jsonschema:"True if entries were left out from the end of ports so that the reply fits in one message."`
	ID        uint64        `json:"id,omitempty" jsonschema:"Set only when truncated: the stored whole reply, for blob_read."`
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

// portsSeen is what a terminal's ports looked like at its last scan:
// when each was first seen, its processes, and the reply it gave, whole
// and cut to fit.
type portsSeen struct {
	at           map[portKey]time.Time
	procs        map[int]processDesc
	whole, reply portsOut
}

// maxPorts is the most bytes a ports reply or ports_changed payload may
// be, as in Rex: 30 short of 48 KiB, for Rex 1.0.2-preview.2 keeps a cut
// reply of 49122 bytes and cuts one of 49123 a port shorter.
const maxPorts = 48<<10 - 30

// portsIdle is how long after its last input or output, or its start, a
// terminal's ports are looked at every second; after that, every
// portsIdleScan.
// shortcut: Rex slows its scans by a rule it does not publish, seen
// scanning every second for 80 s and less often after 100 s; this errs
// early, within the "a second to a few minutes" Rex promises. Match its
// curve if a client comes to depend on it.
const (
	portsIdle     = 2 * time.Minute
	portsIdleScan = 5 * time.Minute
)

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

// portsMethod is ports, with portsSchema's reply.
func portsMethod() *blockMethod {
	m := bdef("ports", "List the TCP ports programs in the terminal listen on, each with its address and the process that holds it.", (*Server).terminalPorts)
	portsSchema(m.output)
	return m
}

// portsSchema makes a ports reply's schema Rex's: its lists are never
// null, its port is in range and its times are date-times.
func portsSchema(s *jsonschema.Schema) *jsonschema.Schema {
	for _, k := range []string{"ports", "processes"} {
		s.Properties[k].Type, s.Properties[k].Types = "array", nil
	}
	p := portRange(s.Properties["ports"].Items)
	p.Properties["first_seen_at"].Format = "date-time"
	zero := 0.0
	s.Properties["id"].Minimum = &zero
	return s
}

func (s *Server) terminalPorts(_ *ctrl, b *block, _ struct{}) (portsOut, error) {
	return b.ports(), nil
}

// pollPorts sends ports_changed when the ports differ from those last
// sent. It runs on the block's watch alone.
func (b *block) pollPorts() {
	r := b.ports()
	if r.ID != b.portsSent.ID || !slices.Equal(r.Ports, b.portsSent.Ports) {
		b.portsSent = r
		b.send("ports_changed", r)
	}
}

// portsExited sends the ports_changed of a program's exit, if the last
// one sent listed ports. It runs on the block's watch alone.
func (b *block) portsExited() {
	if len(b.portsSent.Ports) > 0 {
		b.send("ports_changed", b.ports())
	}
}

// ports scans the TCP ports the terminal's processes listen on: none,
// unsupported, once its program has exited. A scan that finds what the
// last found gives its reply again, and a reply too large is cut to fit,
// its whole kept for blob_read.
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
	slices.SortFunc(out.Processes, func(x, y processDesc) int { return stdcmp.Compare(x.PID, y.PID) })
	seen.whole, seen.reply = out, b.portsSeen.reply
	if !reflect.DeepEqual(out, b.portsSeen.whole) {
		seen.reply = b.fitPorts(out)
	}
	b.portsSeen = seen
	return seen.reply
}

// fitPorts cuts a reply to the most ports that fit in maxPorts bytes,
// with only the processes they name, and keeps the whole for blob_read.
func (b *block) fitPorts(out portsOut) portsOut {
	whole, err := json.Marshal(out)
	if err != nil {
		panic(err) // a ports reply always marshals
	}
	if len(whole) <= maxPorts {
		return out
	}
	id := b.results.keep(whole)
	cut := func(n int) portsOut {
		named := map[int]bool{}
		for _, p := range out.Ports[:n] {
			named[p.PID] = true
		}
		procs := slices.DeleteFunc(slices.Clone(out.Processes), func(d processDesc) bool { return !named[d.PID] })
		return portsOut{Status: out.Status, Ports: out.Ports[:n], Processes: procs, Truncated: true, ID: id}
	}
	// The first count of ports too many, less one; none always fits.
	n := sort.Search(len(out.Ports), func(n int) bool {
		j, _ := json.Marshal(cut(n))
		return len(j) > maxPorts
	}) - 1
	return cut(n)
}
