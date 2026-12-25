package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"gorex/internal/rex"
)

// Hosts are kept by a home: the server whose host list each device that
// follows it shares, REX_HOME, else the one home.json names, else this
// machine's own server. The hosts of this machine's server count too,
// winning a label both have. Each home but this machine's has a copy of
// its list kept here, shown while it is away, and the changes held for
// it until it is reached.

// home is the server a command follows for hosts.
type home struct {
	label, endpoint, hostID string
	thisMachine             bool
	// source is where it came from: env, file or default.
	source string
}

// homeFile is what home.json holds.
type homeFile struct {
	Version  int    `json:"version"`
	Endpoint string `json:"endpoint"`
	HostID   string `json:"host_id,omitempty"`
	Label    string `json:"label,omitempty"`
}

func homePath() string { return filepath.Join(rex.Dir(), "home.json") }

// theHome is the home this command follows.
func theHome() (home, error) {
	if e := os.Getenv("REX_HOME"); e != "" {
		return home{label: endpointName(e), endpoint: e, source: "env"}, nil
	}
	b, err := os.ReadFile(homePath())
	if errors.Is(err, fs.ErrNotExist) {
		return home{endpoint: rex.Endpoint(rex.SocketPath()), thisMachine: true, source: "default"}, nil
	}
	var f homeFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil || f.Endpoint == "" {
		return home{}, fail(exitFailed, "reading %s: the file is broken: %v", homePath(), err)
	}
	return home{label: f.Label, endpoint: f.Endpoint, hostID: f.HostID, source: "file"}, nil
}

// dial connects to a server at endpoint: this machine's own as the
// command's options allow, any other without starting it.
func (g *globals) dial(endpoint string, thisMachine bool) (dialed, error) {
	if thisMachine {
		own := rex.SocketPath()
		c, err := g.connectTo(target{sock: own, endpoint: rex.Endpoint(own), own: true})
		if err != nil {
			return dialed{}, err
		}
		return dialed{c.Client, c.endpoint}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	d, failed, err := dialEndpoint(ctx, endpoint)
	switch {
	case d.Client != nil:
		return d, nil
	case err != nil:
		return dialed{}, err
	case isSocket(endpoint) && noSocket(endpoint):
		sock, _ := socketPath(endpoint)
		return dialed{}, fail(exitUnreachable, "no Rex server is running at %s, and autostart is disabled", sock)
	}
	return dialed{}, unreachable(endpoint, failed)
}

// listedHost is a host as rex hosts lists it: the JSON its server keeps,
// read and in raw, where it came from, and whether it waits to be sent.
type listedHost struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Endpoints []string `json:"endpoints"`
	HostID    string   `json:"host_id"`
	Source    string   `json:"source"`
	raw       json.RawMessage
	// from is home or this_machine.
	from string
	held bool
}

func readHost(raw json.RawMessage) listedHost {
	var h listedHost
	json.Unmarshal(raw, &h)
	h.raw = raw
	return h
}

// hostsCopy is a home's list as last read, or the changes held for it,
// as Rex keeps each.
type hostsCopy struct {
	Version  int               `json:"version"`
	Entries  []json.RawMessage `json:"entries"`
	Removals []struct {
		ID string `json:"id"`
	} `json:"removals,omitempty"`
	Hash string     `json:"hash,omitempty"`
	Seen *time.Time `json:"seen,omitempty"`
}

// copyDir is where a home's copy and held changes are kept: by its host
// ID, when known, else by its endpoint.
func (h home) copyDir() string {
	key := h.hostID
	if key == "" {
		sum := sha256.Sum256([]byte(h.endpoint))
		key = "endpoint-" + hex.EncodeToString(sum[:16])
	}
	return filepath.Join(rex.Dir(), "homes", key, "hosts")
}

func readCopy(path string) (hostsCopy, bool) {
	c := hostsCopy{Version: 1}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, false
	}
	return c, json.Unmarshal(b, &c) == nil
}

func writeCopy(path string, c hostsCopy) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// hostsView is the hosts a command sees: its home's, as read now or as
// last read, with the changes held for it, and this machine's.
type hostsView struct {
	home     home
	reached  bool
	copyTime *time.Time
	hosts    []listedHost
	warnings []hostsWarning
	// notes are said on stderr before the warnings.
	notes []string
}

type hostsWarning struct {
	Server  string `json:"server"`
	Message string `json:"message"`
}

// view reads the hosts, sending the changes held for the home when it
// is reached.
func (g *globals) view() (hostsView, error) {
	h, err := theHome()
	if err != nil {
		return hostsView{}, err
	}
	v := hostsView{home: h}
	held, _ := readCopy(filepath.Join(h.copyDir(), "everywhere.waiting.json"))
	var homeHosts []listedHost
	d, dialErr := g.dial(h.endpoint, h.thisMachine)
	if dialErr == nil {
		defer d.Close()
		v.reached = true
		if err := g.sendHeld(d, h, held); err != nil {
			return v, err
		}
		held = hostsCopy{}
		var out struct {
			Hosts []json.RawMessage `json:"hosts"`
			Hash  string            `json:"hash"`
		}
		if err := (&conn{Client: d.Client, g: g}).call("hosts.list", map[string]any{}, &out); err != nil {
			return v, err
		}
		for _, raw := range out.Hosts {
			homeHosts = append(homeHosts, readHost(raw))
		}
		if !h.thisMachine {
			now := time.Now().UTC()
			writeCopy(filepath.Join(h.copyDir(), "everywhere.json"), hostsCopy{Version: 1, Entries: out.Hosts, Hash: out.Hash, Seen: &now})
		}
	} else if cp, ok := readCopy(filepath.Join(h.copyDir(), "everywhere.json")); ok {
		v.copyTime = cp.Seen
		v.notes = append(v.notes, fmt.Sprintf("%s is not reachable. Showing its hosts as of %s ago.", h.label, time.Since(*cp.Seen).Round(time.Second)))
		for _, raw := range cp.Entries {
			homeHosts = append(homeHosts, readHost(raw))
		}
	} else if !h.thisMachine {
		v.notes = append(v.notes, h.label+" is not reachable, and its hosts are unknown because it was never reached from this machine.")
	} else {
		return v, dialErr
	}
	for _, r := range held.Removals {
		homeHosts = slices.DeleteFunc(homeHosts, func(x listedHost) bool { return x.ID == r.ID })
	}
	for _, raw := range held.Entries {
		x := readHost(raw)
		x.held = true
		homeHosts = slices.DeleteFunc(homeHosts, func(y listedHost) bool { return y.ID == x.ID })
		homeHosts = append(homeHosts, x)
	}
	for i := range homeHosts {
		homeHosts[i].from = "home"
	}
	v.hosts = homeHosts
	if !h.thisMachine {
		mine, err := g.machineHosts()
		if err != nil {
			v.warnings = append(v.warnings, hostsWarning{"this machine", "its hosts are missing because its server is not reachable: " + err.Error()})
		} else {
			for _, x := range mine {
				v.hosts = slices.DeleteFunc(v.hosts, func(y listedHost) bool {
					if y.from != "home" || !strings.EqualFold(x.Label, y.Label) {
						return false
					}
					v.warnings = append(v.warnings, hostsWarning{h.label, fmt.Sprintf("the host %q at %s is left out, because the label %q is already used by the host at %s on this machine", y.Label, first(y.Endpoints), x.Label, first(x.Endpoints))})
					return true
				})
			}
			v.hosts = append(v.hosts, mine...)
		}
	}
	slices.SortStableFunc(v.hosts, func(a, b listedHost) int {
		if c := strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return v, nil
}

// machineHosts are this machine's own server's hosts, when it runs.
func (g *globals) machineHosts() ([]listedHost, error) {
	s, err := g.connectTo(target{sock: rex.SocketPath(), endpoint: rex.Endpoint(rex.SocketPath()), own: true})
	if err != nil {
		return nil, err
	}
	defer s.Close()
	hosts, err := s.hosts()
	for i := range hosts {
		hosts[i].from = "this_machine"
	}
	return hosts, err
}

// sendHeld sends the changes held for a home, now reached, and forgets
// them.
func (g *globals) sendHeld(d dialed, h home, held hostsCopy) error {
	if len(held.Entries) == 0 && len(held.Removals) == 0 {
		return nil
	}
	s := &conn{Client: d.Client, g: g}
	for _, raw := range held.Entries {
		if err := s.call("hosts.put", map[string]any{"host": raw}, nil); err != nil {
			return err
		}
	}
	for _, r := range held.Removals {
		if err := s.call("hosts.remove", map[string]any{"id": r.ID}, nil); err != nil {
			return err
		}
	}
	return os.Remove(filepath.Join(h.copyDir(), "everywhere.waiting.json"))
}

// hold keeps a change for a home that is away: a host to put, or the ID
// of one to remove.
func hold(h home, raw json.RawMessage, removeID string) error {
	path := filepath.Join(h.copyDir(), "everywhere.waiting.json")
	held, _ := readCopy(path)
	held.Version = 1
	if raw != nil {
		x := readHost(raw)
		held.Entries = slices.DeleteFunc(held.Entries, func(e json.RawMessage) bool { return readHost(e).ID == x.ID })
		held.Entries = append(held.Entries, raw)
	} else {
		held.Entries = slices.DeleteFunc(held.Entries, func(e json.RawMessage) bool { return readHost(e).ID == removeID })
		held.Removals = append(held.Removals, struct {
			ID string `json:"id"`
		}{removeID})
	}
	return writeCopy(path, held)
}

// findHost is the host labelled label, ignoring case, for -S.
func (g *globals) findHost(label string) (listedHost, bool) {
	v, err := g.view()
	if err != nil {
		return listedHost{}, false
	}
	i := slices.IndexFunc(v.hosts, func(h listedHost) bool { return strings.EqualFold(h.Label, label) })
	if i < 0 {
		return listedHost{}, false
	}
	return v.hosts[i], true
}

// endpointsFile is where the endpoint each host last answered at is
// kept, to be tried first next time, and, as Rex keeps them, the
// server's socket each ssh:// host forwarded to and when one refused the
// forward.
func endpointsFile() string { return filepath.Join(rex.Dir(), "host-endpoints.json") }

type endpointsMemo struct {
	Version           int                  `json:"version"`
	Hosts             map[string]string    `json:"hosts"`
	SSHSockets        map[string]string    `json:"ssh_sockets,omitempty"`
	SSHForwardRefused map[string]time.Time `json:"ssh_forward_refused,omitempty"`
}

// memoMu is held from a load to its save: a server has links to several hosts.
var memoMu sync.Mutex

func loadMemo() endpointsMemo {
	m := endpointsMemo{Version: 1}
	b, _ := os.ReadFile(endpointsFile())
	json.Unmarshal(b, &m)
	if m.Hosts == nil {
		m.Hosts = map[string]string{}
	}
	if m.SSHSockets == nil {
		m.SSHSockets = map[string]string{}
	}
	if m.SSHForwardRefused == nil {
		m.SSHForwardRefused = map[string]time.Time{}
	}
	return m
}

func (m endpointsMemo) save() {
	b, _ := json.MarshalIndent(m, "", "  ")
	os.MkdirAll(filepath.Dir(endpointsFile()), 0o700)
	tmp := fmt.Sprintf("%s.%d", endpointsFile(), os.Getpid())
	if os.WriteFile(tmp, append(b, '\n'), 0o600) != nil || os.Rename(tmp, endpointsFile()) != nil {
		os.Remove(tmp)
	}
}

func rememberedFirst(h listedHost) []string {
	m := loadMemo()
	e, ok := m.Hosts[h.ID]
	if !ok || !slices.Contains(h.Endpoints, e) {
		return h.Endpoints
	}
	return append([]string{e}, slices.DeleteFunc(slices.Clone(h.Endpoints), func(x string) bool { return x == e })...)
}

func remember(id, endpoint string) {
	memoMu.Lock()
	defer memoMu.Unlock()
	m := loadMemo()
	if m.Hosts[id] == endpoint {
		return
	}
	m.Hosts[id] = endpoint
	m.save()
}

// forwardRefused reports whether dest's host refused the forward in the
// last day, as Rex's CLI remembers it.
func forwardRefused(dest string) bool {
	age := time.Since(loadMemo().SSHForwardRefused[dest])
	return age >= 0 && age < 24*time.Hour
}

// rememberForward keeps the server's socket a forward to dest led to, and
// whether dest's host refused it: a forward that works forgets a refusal.
func rememberForward(dest, sock string, refused bool) {
	memoMu.Lock()
	defer memoMu.Unlock()
	m := loadMemo()
	_, wasRefused := m.SSHForwardRefused[dest]
	if m.SSHSockets[dest] == sock && !refused && !wasRefused {
		return
	}
	m.SSHSockets[dest] = sock
	delete(m.SSHForwardRefused, dest)
	if refused {
		m.SSHForwardRefused[dest] = time.Now().UTC().Truncate(time.Second)
	}
	m.save()
}

func hostsCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "hosts",
		Short: "List and change your hosts: the other servers you reach by label",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return g.listHosts(cmd.OutOrStdout(), asJSON) },
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the hosts as JSON")
	cmd.AddCommand(hostsListCmd(g), hostsAddCmd(g), hostsEditCmd(g), hostsRemoveCmd(g), hostsCheckCmd(g))
	return cmd
}

func hostsListCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your hosts",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return g.listHosts(cmd.OutOrStdout(), asJSON) },
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the hosts as JSON")
	return cmd
}

// say writes the view's notes and warnings on stderr.
func (v hostsView) say() {
	for _, n := range v.notes {
		fmt.Fprintln(os.Stderr, n)
	}
	for _, w := range v.warnings {
		fmt.Fprintf(os.Stderr, "warning: %s: %s\n", w.Server, w.Message)
	}
}

func (g *globals) listHosts(w io.Writer, asJSON bool) error {
	v, err := g.view()
	if err != nil {
		return err
	}
	if asJSON {
		type listed struct {
			Host json.RawMessage `json:"host"`
			From string          `json:"from"`
			Held bool            `json:"held"`
		}
		out := struct {
			Home struct {
				Label       string     `json:"label"`
				Endpoint    string     `json:"endpoint"`
				ThisMachine bool       `json:"this_machine"`
				Reached     bool       `json:"reached"`
				CopyTime    *time.Time `json:"copy_time,omitempty"`
			} `json:"home"`
			Hosts    []listed       `json:"hosts"`
			Warnings []hostsWarning `json:"warnings"`
		}{Hosts: []listed{}, Warnings: slices.Concat([]hostsWarning{}, v.warnings)}
		out.Home.Label, out.Home.Endpoint, out.Home.ThisMachine, out.Home.Reached, out.Home.CopyTime = v.home.label, v.home.endpoint, v.home.thisMachine, v.reached, v.copyTime
		for _, h := range v.hosts {
			out.Hosts = append(out.Hosts, listed{h.raw, h.from, h.held})
		}
		return printJSON(w, out)
	}
	v.say()
	if len(v.hosts) == 0 {
		_, err := fmt.Fprintln(w, "No hosts. Add one with: rex hosts add LABEL ENDPOINT")
		return err
	}
	rows := [][]string{{"LABEL", "ENDPOINTS", "SOURCE"}}
	if !v.home.thisMachine {
		rows[0] = []string{"LABEL", "ENDPOINTS", "FROM", "SOURCE"}
	}
	for _, h := range v.hosts {
		source := h.Source
		switch {
		case h.held:
			source = "held"
		case source == "":
			source = "stored"
		}
		row := []string{h.Label, strings.Join(h.Endpoints, ", "), source}
		if !v.home.thisMachine {
			from := v.home.label
			if h.from == "this_machine" {
				from = "this machine"
			}
			row = []string{h.Label, strings.Join(h.Endpoints, ", "), from, source}
		}
		rows = append(rows, row)
	}
	return table(w, rows)
}

func hostsAddCmd(g *globals) *cobra.Command {
	var icon string
	cmd := &cobra.Command{
		Use:   "add LABEL ENDPOINT...",
		Short: "Add a host to your home",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			label, endpoints := args[0], args[1:]
			for i, e := range endpoints {
				if err := rex.CheckEndpoint(e); err != nil {
					return usageError{fmt.Sprintf("host record endpoints[%d]: %v", i, err)}
				}
			}
			v, err := g.view()
			if err != nil {
				return err
			}
			return g.addHost(cmd.OutOrStdout(), v, label, endpoints, icon)
		},
	}
	cmd.Flags().StringVar(&icon, "icon", "", "show the icon `NAME` beside the host")
	return cmd
}

// addHost adds a host to the view's home, labelled label and reached at
// endpoints, unless another has the label.
func (g *globals) addHost(w io.Writer, v hostsView, label string, endpoints []string, icon string) error {
	if i := slices.IndexFunc(v.hosts, func(h listedHost) bool { return strings.EqualFold(h.Label, label) }); i >= 0 {
		o := v.hosts[i]
		e := fail(exitFailed, "a host named %q already exists (%s).", o.Label, strings.Join(o.Endpoints, ", "))
		e.lines = []string{fmt.Sprintf("Rename it, or use: rex hosts edit %s --endpoint %s", o.Label, strings.Join(endpoints, " --endpoint "))}
		return e
	}
	added, _ := os.Hostname()
	host := fields{{"id", quote(rex.NewHostID())}, {"label", quote(label)}, {"endpoints", jsonOf(endpoints)}}
	if icon != "" {
		host = append(host, hostField{"icon", quote(icon)})
	}
	host = append(host, hostField{"added_from", quote(added)})
	return g.change(w, v, "home", host.json(), "", label, fmt.Sprintf("Added %s", label))
}

// change sends a host to put, or the ID of one to remove, to the server
// the host is from, and says done; one for a home that is away is held.
func (g *globals) change(w io.Writer, v hostsView, from string, raw json.RawMessage, removeID, label, done string) error {
	h := v.home
	if from == "this_machine" {
		h = home{endpoint: rex.Endpoint(rex.SocketPath()), thisMachine: true}
	}
	d, err := g.dial(h.endpoint, h.thisMachine)
	if err != nil {
		if h.thisMachine {
			return err
		}
		if err := hold(h, raw, removeID); err != nil {
			return err
		}
		what := fmt.Sprintf("%q", label)
		switch {
		case raw == nil:
			what = fmt.Sprintf("the removal of %q", label)
		case !strings.HasPrefix(done, "Added"):
			what = fmt.Sprintf("the change to %q", label)
		}
		_, err := fmt.Fprintf(w, "%s is not reachable. Holding %s on this machine. It will be sent to %s the next time rex hosts can reach it.\n", h.label, what, h.label)
		return err
	}
	defer d.Close()
	s := &conn{Client: d.Client, g: g}
	if raw != nil {
		err = s.call("hosts.put", map[string]any{"host": raw}, nil)
	} else {
		err = s.call("hosts.remove", map[string]any{"id": removeID}, nil)
	}
	if err != nil {
		return err
	}
	if from == "home" && !v.home.thisMachine && strings.HasPrefix(done, "Added") {
		done += " to " + v.home.label
	}
	_, err = fmt.Fprintln(w, done+".")
	return err
}

// find is the host of the view labelled label, ignoring case.
func (v hostsView) find(label string) (listedHost, error) {
	i := slices.IndexFunc(v.hosts, func(h listedHost) bool { return strings.EqualFold(h.Label, label) })
	if i < 0 {
		return listedHost{}, fail(exitFailed, "no host has that label: %q", label)
	}
	return v.hosts[i], nil
}

func hostsEditCmd(g *globals) *cobra.Command {
	var label, icon string
	var endpoints []string
	cmd := &cobra.Command{
		Use:   "edit LABEL",
		Short: "Change a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f := cmd.Flags()
			if !f.Changed("label") && !f.Changed("endpoint") && !f.Changed("icon") {
				return usageError{"give --label, --endpoint or --icon to say what to change"}
			}
			for i, e := range endpoints {
				if err := rex.CheckEndpoint(e); err != nil {
					return usageError{fmt.Sprintf("host record endpoints[%d]: %v", i, err)}
				}
			}
			v, err := g.view()
			if err != nil {
				return err
			}
			h, err := v.find(args[0])
			if err != nil {
				return err
			}
			host, err := readFields(h.raw)
			if err != nil {
				return fail(exitFailed, "%v", err)
			}
			host = host.without("source")
			if f.Changed("label") {
				if i := slices.IndexFunc(v.hosts, func(o listedHost) bool { return o.ID != h.ID && strings.EqualFold(o.Label, label) }); i >= 0 {
					return fail(exitFailed, "a host named %q already exists (%s)", v.hosts[i].Label, strings.Join(v.hosts[i].Endpoints, ", "))
				}
				host, h.Label = host.with("label", quote(label)), label
			}
			if f.Changed("endpoint") {
				host = host.with("endpoints", jsonOf(endpoints))
			}
			if f.Changed("icon") && icon == "" {
				host = host.without("icon")
			} else if f.Changed("icon") {
				host = host.with("icon", quote(icon))
			}
			return g.change(cmd.OutOrStdout(), v, h.from, host.json(), "", h.Label, "Changed "+h.Label)
		},
	}
	cmd.Flags().StringVar(&label, "label", "", "call the host `NEW`")
	cmd.Flags().StringArrayVar(&endpoints, "endpoint", nil, "reach the host at `ENDPOINT`, in place of all its endpoints; again for more")
	cmd.Flags().StringVar(&icon, "icon", "", "show the icon `NAME` beside the host; empty for none")
	return cmd
}

func hostsRemoveCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "remove LABEL",
		Short: "Remove a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := g.view()
			if err != nil {
				return err
			}
			h, err := v.find(args[0])
			if err != nil {
				return err
			}
			if h.held {
				// Never sent, it is only forgotten.
				path := filepath.Join(v.home.copyDir(), "everywhere.waiting.json")
				held, _ := readCopy(path)
				held.Entries = slices.DeleteFunc(held.Entries, func(e json.RawMessage) bool { return readHost(e).ID == h.ID })
				if err := writeCopy(path, held); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s. It had not been sent to %s yet.\n", h.Label, v.home.label)
				return err
			}
			return g.change(cmd.OutOrStdout(), v, h.from, nil, h.ID, h.Label, "Removed "+h.Label)
		},
	}
}

// checked is what rex hosts check found of a host.
type checked struct {
	Label    string    `json:"label"`
	ID       string    `json:"id"`
	Status   string    `json:"status"`
	Endpoint string    `json:"endpoint,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Attempts []attempt `json:"attempts"`
}

type attempt struct {
	Endpoint string `json:"endpoint"`
	Error    string `json:"error,omitempty"`
}

// notRex finds the status of a machine that answered, but not as a Rex
// server does.
var notRex = regexp.MustCompile(`: server returned (\d{3}) `)

// check tries each of a host's endpoints in turn until one answers.
func (g *globals) check(h listedHost) checked {
	c := checked{Label: h.Label, ID: h.ID, Status: "unreachable_from_here", Attempts: []attempt{}}
	ctx, cancel := context.WithTimeout(context.Background(), g.timeout)
	defer cancel()
	for _, e := range rememberedFirst(h) {
		var d dialed
		var failed []string
		var se *sshError
		if strings.HasPrefix(e, "ssh://") {
			var err error
			if d, err = dialSSH(ctx, e); err != nil {
				failed = []string{"connecting to Rex server " + e + ": " + err.Error()}
				errors.As(err, &se)
			}
		} else {
			// A refusal ends the trying, as for -S, but is told as any
			// other failed attempt.
			d, failed, _ = dialEndpoint(ctx, e)
		}
		if d.Client != nil {
			c.Status, c.Endpoint, c.Detail = "reachable", e, ""
			c.Attempts = append(c.Attempts, attempt{Endpoint: e})
			var st struct {
				HostID string `json:"host_id"`
			}
			if (&conn{Client: d.Client, g: g}).call("server.status", map[string]any{}, &st) == nil && h.HostID != "" && st.HostID != "" && st.HostID != h.HostID {
				c.Detail = "the address now leads to another machine than the one the host was added for"
			}
			d.Close()
			remember(h.ID, e)
			return c
		}
		msg := attempts(e, failed)
		c.Attempts = append(c.Attempts, attempt{Endpoint: e, Error: msg})
		status, detail := "unreachable_from_here", msg
		switch {
		case se != nil && (se.kind == "rex_not_found" || se.kind == "no_server"):
			status, detail = "down", se.detail
		case se != nil:
			detail = se.detail
		case isSocket(e) && noSocket(e):
			detail = "no socket at this path"
		case notRex.MatchString(msg):
			status, detail = "down", "not a Rex server (HTTP "+notRex.FindStringSubmatch(msg)[1]+")"
		case strings.Contains(msg, "no such host"):
			detail = "name does not resolve"
		// Windows says a refusal in words of its own.
		case strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused"):
			status, detail = "down", "connection refused"
		}
		// The first endpoint that answered as no Rex server does is told.
		if len(c.Attempts) == 1 || status == "down" && c.Status != "down" {
			c.Status, c.Detail = status, detail
		}
	}
	return c
}

func hostsCheckCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "check [LABEL...]",
		Short: "Check which hosts this machine reaches",
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := g.view()
			if err != nil {
				return err
			}
			hosts := v.hosts
			if len(args) > 0 {
				hosts = nil
				for _, a := range args {
					h, err := v.find(a)
					if err != nil {
						return err
					}
					hosts = append(hosts, h)
				}
			}
			results := make([]checked, len(hosts))
			var wg sync.WaitGroup
			for i, h := range hosts {
				wg.Add(1)
				go func() {
					defer wg.Done()
					results[i] = g.check(h)
				}()
			}
			wg.Wait()
			w := cmd.OutOrStdout()
			v.notes = nil
			v.say()
			if asJSON {
				return printJSON(w, struct {
					Hosts []checked `json:"hosts"`
				}{slices.Concat([]checked{}, results)})
			}
			words := map[string]string{"reachable": "reachable", "unreachable_from_here": "not reachable from here", "down": "down"}
			rows := [][]string{{"LABEL", "STATUS", "ENDPOINT", "DETAIL"}}
			for _, c := range results {
				e := c.Endpoint
				if e == "" && len(c.Attempts) > 0 {
					e = c.Attempts[0].Endpoint
				}
				row := []string{c.Label, words[c.Status], e}
				if c.Detail != "" {
					row = append(row, c.Detail)
				}
				rows = append(rows, row)
			}
			return table(w, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print what was found as JSON")
	return cmd
}

// hostField is a field of a JSON object, its value in raw, and fields an
// object's, in order: a host is sent back with the fields it has, in
// their order.
type hostField struct {
	key   string
	value json.RawMessage
}

type fields []hostField

func readFields(raw json.RawMessage) (fields, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("a host that is not a JSON object")
	}
	var out fields
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, hostField{t.(string), v})
	}
	return out, nil
}

func (fs fields) with(key string, value json.RawMessage) fields {
	out := slices.Clone(fs)
	for i := range out {
		if out[i].key == key {
			out[i].value = value
			return out
		}
	}
	return append(out, hostField{key, value})
}

func (fs fields) without(key string) fields {
	return slices.DeleteFunc(slices.Clone(fs), func(f hostField) bool { return f.key == key })
}

func (fs fields) json() json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range fs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(quote(f.key))
		b.WriteByte(':')
		var c bytes.Buffer
		json.Compact(&c, f.value)
		b.Write(c.Bytes())
	}
	b.WriteByte('}')
	return b.Bytes()
}

func quote(s string) json.RawMessage { return jsonOf(s) }

func jsonOf(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}
