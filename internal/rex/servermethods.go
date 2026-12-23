//go:build darwin || freebsd || linux || windows

package rex

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorex/internal/devicepolicy"
	"gorex/internal/rexlua"
)

type versionOut struct {
	RexVersion     string     `json:"rex_version" jsonschema:"The server's version."`
	Platform       string     `json:"platform" jsonschema:"The system and processor the server was built for, as darwin_arm64."`
	Commit         string     `json:"commit,omitempty" jsonschema:"The Git commit it was built from, when known."`
	BuiltAt        *time.Time `json:"built_at,omitempty" jsonschema:"When it was built, when known."`
	Dirty          bool       `json:"dirty" jsonschema:"Whether it was built with changes not committed."`
	APIRevision    uint32     `json:"api_revision,omitempty" jsonschema:"The newest API revision it speaks; left out when 0."`
	APIMinRevision uint32     `json:"api_min_revision,omitempty" jsonschema:"The oldest API revision it speaks; left out when 0."`
}

type statusOut struct {
	PID            int                  `json:"pid" jsonschema:"The server's process ID."`
	InstanceID     string               `json:"instance_id" jsonschema:"A random ID of this run of the server."`
	HostID         string               `json:"host_id,omitempty" jsonschema:"Who and where the server runs, the same for servers that share files; left out when unknown."`
	StartedAt      time.Time            `json:"started_at" jsonschema:"When the server started."`
	ExitEmpty      bool                 `json:"exit_empty" jsonschema:"Whether the server stops by itself a while after its last block and client are gone."`
	SessionCount   int                  `json:"session_count" jsonschema:"How many sessions it has."`
	Tailscale      tailscaleStatus      `json:"tailscale,omitzero" jsonschema:"Built-in Tailscale, when the server can run it."`
	Pairing        pairingStatus        `json:"pairing,omitzero" jsonschema:"Pairing, when the server can pair devices, for a caller of the local socket."`
	APIRevision    uint32               `json:"api_revision,omitempty" jsonschema:"The newest API revision it speaks; left out when 0."`
	APIMinRevision uint32               `json:"api_min_revision,omitempty" jsonschema:"The oldest API revision it speaks; left out when 0."`
	Config         configStatus         `json:"config" jsonschema:"The configuration file loaded last."`
	Listeners      []listener           `json:"listeners,omitempty" jsonschema:"Where the server takes connections, the primary endpoint first."`
	Plugins        []pluginStatus       `json:"plugins,omitempty" jsonschema:"The block plugins the configuration file declares, in its order. Left out when there are none."`
	PluginsGen     uint64               `json:"plugins_generation,omitempty" jsonschema:"Goes up as plugins changes, as plugins_changed says. Left out while 0."`
	DevicePolicy   *devicepolicy.Status `json:"device_policy,omitempty" jsonschema:"The device policy of the server's machine: which remote features it turns off and why. Left out when there is no policy and the server turned nothing off as it started."`
}

// tailscaleStatus is built-in Tailscale's status. pairingStatus is
// Rex's; GoRex has no pairing, and leaves it out.
type tailscaleStatus struct {
	Error               string         `json:"error,omitempty" jsonschema:"Why Tailscale turned off."`
	State               string         `json:"state" jsonschema:"disabled, starting, needs_login, needs_machine_approval or running."`
	DNSName             string         `json:"dns_name,omitempty" jsonschema:"The device's MagicDNS name."`
	AuthURL             string         `json:"auth_url,omitempty" jsonschema:"The link that signs the device in."`
	Account             tailscaleLogin `json:"account,omitzero" jsonschema:"The account the device signed in with."`
	TailnetName         string         `json:"tailnet_name,omitempty" jsonschema:"The tailnet's name."`
	AllowTailnetMembers bool           `json:"allow_tailnet_members" jsonschema:"Whether any member the tailnet's rules allow may connect."`
	Outbound            bool           `json:"outbound,omitempty" jsonschema:"Whether commands and apps on the server's machine may connect to tailnet devices through the device; left out when not, or while built-in Tailscale is off."`
	Tags                []string       `json:"tags,omitempty" jsonschema:"The device's tags."`
	HTTPS               tailscaleHTTPS `json:"https,omitzero" jsonschema:"The device's HTTPS listener."`
	ControlURL          string         `json:"control_url,omitempty" jsonschema:"The control server, when not Tailscale's own."`
}

type tailscaleLogin struct {
	LoginName string `json:"login_name" jsonschema:"The login name."`
}

type tailscaleHTTPS struct {
	State string `json:"state" jsonschema:"pending or available."`
	URL   string `json:"url,omitempty" jsonschema:"The server's address on the tailnet."`
}

type pairingStatus struct {
	State     string         `json:"state" jsonschema:"off, starting or on."`
	Error     string         `json:"error,omitempty" jsonschema:"Why pairing could not come online."`
	OpenUntil string         `json:"open_until,omitempty" jsonschema:"Until when a new device may ask to pair."`
	Request   pairingRequest `json:"request,omitzero" jsonschema:"The device waiting for an answer."`
	Devices   []pairedDevice `json:"devices,omitempty" jsonschema:"The paired devices, oldest first."`
}

type pairingRequest struct {
	DeviceID    string `json:"device_id" jsonschema:"The device."`
	Name        string `json:"name,omitempty" jsonschema:"What the device calls itself."`
	Code        string `json:"code" jsonschema:"The six digits the device shows too."`
	RequestedAt string `json:"requested_at" jsonschema:"When it asked."`
}

type pairedDevice struct {
	ID        string `json:"id" jsonschema:"The device."`
	Name      string `json:"name,omitempty" jsonschema:"What the device called itself."`
	PairedAt  string `json:"paired_at,omitempty" jsonschema:"When it paired."`
	Connected bool   `json:"connected,omitempty" jsonschema:"Whether it is connected now."`
}

type configStatus struct {
	Generation uint64 `json:"generation" jsonschema:"How many times the configuration was loaded since the server started."`
	Hash       string `json:"hash" jsonschema:"Identifies the keymap the configuration produced in this load, as a SHA-256 in lowercase hexadecimal. A load that produces the same keymap has the same hash. Empty if there's no file."`
}

type listener struct {
	Endpoint  string   `json:"endpoint" jsonschema:"The endpoint, as unix:///path."`
	Addresses []string `json:"addresses,omitempty" jsonschema:"The addresses it is bound to."`
	Transport string   `json:"transport" jsonschema:"unix, named_pipe, tcp or tailscale."`
	Admission string   `json:"admission,omitempty" jsonschema:"Which callers it lets in."`
	Primary   bool     `json:"primary,omitempty" jsonschema:"Whether it is the primary endpoint."`
	// lns are what it listens on, srv serves them, and live are the
	// connections of its requests that run, which the device policy may
	// close (devicepolicy.go).
	lns  []net.Listener
	srv  *http.Server
	live *liveConns
}

type whoamiOut struct {
	Principal principal `json:"principal" jsonschema:"Who the server found the caller to be as its connection opened."`
	Account   string    `json:"account,omitempty" jsonschema:"The system account the server runs as; left out when unknown."`
}

type configReloadOut struct {
	Generation  uint64       `json:"generation" jsonschema:"How many times the configuration was loaded since the server started, this load included."`
	Diagnostics []diagnostic `json:"diagnostics" jsonschema:"What is wrong in the configuration, for people to read; empty when nothing is."`
}

type diagnostic struct {
	Severity string `json:"severity" jsonschema:"warning or error."`
	Source   string `json:"source,omitempty" jsonschema:"Where, as file:line, when known."`
	Message  string `json:"message" jsonschema:"What is wrong, in a sentence."`
	Action   string `json:"action,omitempty" jsonschema:"The action it is about, when one."`
	Key      string `json:"key,omitempty" jsonschema:"The key it is about, when one."`
	Mode     string `json:"mode,omitempty" jsonschema:"The mode it is about, when one."`
}

// keymapChanged tells every client that the configuration was loaded
// again.
type keymapChanged struct {
	Generation uint64 `json:"generation"`
	Hash       string `json:"hash"`
}

type stopIn struct {
	IfIdle bool `json:"if_idle,omitempty" jsonschema:"Stop only when the server has no sessions and no client but the caller."`
}

func serverMethods() []*method {
	return []*method{
		def("server.version", "Return the server's version and how it was built.", (*Server).serverVersion).readsOnly().
			example(struct{}{}, versionOut{RexVersion: Version, Platform: "darwin_arm64", APIRevision: apiRevision}).
			note("A missing api_revision or api_min_revision means 0.",
				"The server speaks every revision from 0 to api_revision, so it leaves api_min_revision out, as Rex does.",
				"built_at is when the server's executable was last written."),
		def("server.status", "Return who the server is, how many sessions it has, and where it listens.", (*Server).serverStatus).readsOnly().
			example(struct{}{}, statusOut{PID: 1234, InstanceID: "7d7e9aca-9a92-41b1-b849-418e76d8f84b", SessionCount: 1, Config: configStatus{Generation: 1}}).
			note("instance_id changes with each run of the server, even when the pid is the same.",
				"config's generation counts the server's load of its configuration file as it started and each server.config_reload since, and its hash identifies the keymap the load produced: a load that produces the same keymap has the same hash, empty when there is no file.",
				"tailscale is built-in Tailscale's status, as server.tailscale.enable gives it. GoRex has no pairing, so pairing is left out.",
				"device_policy has the names rex server device-policy --json uses. Only a caller on the server's Unix socket or named pipe gets store, location and error; others get reasons and warnings worded without them. The server reads the policy at each call. disabled never changes while the server runs; restart_required lists the endpoints it still serves that the policy now turns off."),
		def("server.whoami", "Return who the server found the caller to be, and the account it runs as.", (*Server).serverWhoami).readsOnly().
			example(struct{}{}, whoamiOut{Principal: examplePrincipal(), Account: "alice"}).
			note("The principal's fields depend on its kind: a peer has uid, gid and usually pid.",
				"The server decides who a client is as its connection opens, and that does not change while it lasts."),
		def("server.config_reload", "Load the configuration again, and tell every client its keymap may have changed.", (*Server).serverConfigReload).readsOnly().localOnly().
			example(struct{}{}, configReloadOut{Generation: 2, Diagnostics: []diagnostic{}}).
			note("generation counts every load, this one included, and server.status reports it in config.",
				"Every connected client then hears keymap_changed with the new generation and hash.",
				"The file is the one the server read as it started: --config's, REX_CONFIG's in the server's environment, or rex/init.lua in the account's configuration directory.",
				"A mistake that stops the file, as a Lua syntax error, does not fail the call: diagnostics reports it, as client.keymap does until the next load.",
				"Only a client on the server's own machine, over its Unix socket or named pipe, may call it; any other fails with status 403."),
		def("server.plugin_restart", "Restart one of the server's block plugins.", (*Server).serverPluginRestart).readsOnly().localOnly().optional("name").
			example(pluginRestartIn{Name: "notes"}, struct{}{}).
			note("name is the plugin's name, as server.status lists it in plugins.",
				"The call returns once the restart has begun; every client hears plugins_changed as the plugin's state changes.",
				"A plugin that crashed, exited or was given up starts at once, its crashes forgotten, and a new version of its program is the one that starts.",
				"It fails with plugin_not_found for a name no plugin has, plugin_disabled for a plugin the configuration file disables, and plugins_not_running while the server starts or stops.",
				"Only a client on the server's own machine, over its Unix socket or named pipe, may call it; any other fails with status 403."),
		def("server.stop", "Stop the server, or with if_idle, only when nothing uses it.", (*Server).serverStop).readsOnly().localOnly().
			example(stopIn{IfIdle: true}, struct{}{}).
			note("Only a client on the server's own machine, over its Unix socket or named pipe, may call it; any other fails with status 403.",
				"Without if_idle the server stops whatever it is doing, and the programs of its sessions end.",
				"With if_idle, a server that has a session, or a client other than the caller, keeps running and the call fails with conflict, the message saying what uses it.",
				"The server answers first, then waits up to a second for the caller to close its connection before it stops."),
	}
}

func (s *Server) serverVersion(*ctrl, struct{}) (versionOut, error) {
	out := versionOut{RexVersion: Version, Platform: runtime.GOOS + "_" + runtime.GOARCH, APIRevision: apiRevision, APIMinRevision: apiMinRevision}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, kv := range bi.Settings {
			switch kv.Key {
			case "vcs.revision":
				out.Commit = kv.Value
			case "vcs.modified":
				out.Dirty = kv.Value == "true"
			}
		}
	}
	// A development build compares it with its own executable's, to
	// replace a server of an older build.
	if !s.exeTime.IsZero() {
		at := s.exeTime.UTC()
		out.BuiltAt = &at
	}
	return out, nil
}

func (s *Server) serverStatus(c *ctrl, _ struct{}) (statusOut, error) {
	// Read outside the server's lock: it reads the policy's stores.
	policy := s.policyStatus(c)
	plugins, pluginsGen := s.supervisor.list()
	s.mu.Lock()
	defer s.mu.Unlock()
	return statusOut{
		PID: os.Getpid(), InstanceID: s.instance, HostID: s.hostID, StartedAt: s.started, ExitEmpty: s.opts.ExitEmpty, SessionCount: len(s.rsessions),
		APIRevision: apiRevision, APIMinRevision: apiMinRevision, Config: configStatus{Generation: s.configGen, Hash: s.config.Hash},
		Listeners: s.listeners, Tailscale: s.tsStatus, DevicePolicy: policy, Plugins: plugins, PluginsGen: pluginsGen,
	}, nil
}

func (s *Server) serverWhoami(c *ctrl, _ struct{}) (whoamiOut, error) {
	out := whoamiOut{Principal: c.principal}
	if u, err := user.Current(); err == nil {
		out.Account = u.Username // DOMAIN\account on Windows, as Rex has it
	}
	return out, nil
}

type pluginRestartIn struct {
	Name string `json:"name" jsonschema:"The plugin's name, as server.status lists it in plugins."`
}

func (s *Server) serverPluginRestart(_ *ctrl, in pluginRestartIn) (struct{}, error) {
	return struct{}{}, s.supervisor.restart(in.Name)
}

func (s *Server) serverConfigReload(*ctrl, struct{}) (configReloadOut, error) {
	gen, c := s.loadConfig()
	s.startConfigTimers()
	return configReloadOut{Generation: gen, Diagnostics: configDiagnostics(c)}, nil
}

// loadConfig loads the configuration file, outside the server's lock, as
// Lua takes its time, keeps what it found and tells every client, whatever
// it attached to, that its keymap may have changed. It returns the load's
// generation and what it found, which the server reports until the next
// load, whether or not the file ran to its end.
func (s *Server) loadConfig() (uint64, *rexlua.Config) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	c := rexlua.LoadConfig(s.opts.Config, s.luaLog, s.login.get)
	defer s.supervisor.apply(c, false) // once the server's lock is free
	// The configuration let go closes outside the server's lock: its
	// action, which closing ends, may be calling the server.
	var old *rexlua.Config
	defer func() {
		if old != nil {
			old.Close()
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configGen++
	hosts := ""
	if s.config != nil {
		hosts = s.currentHostsHash()
	}
	s.config = c
	s.setResumeRules(c)
	// A load that stops with an error leaves the keymap of the last one
	// that loaded a file to its end, as Rex's does; with none, what it
	// bound before it stopped.
	if kept := s.keyConfig; !c.Failed || kept == nil || kept.Failed || !kept.Exists {
		old, s.keyConfig = kept, c
	} else {
		// Rex hashes the keymap it keeps, with this load's diagnostics.
		old, c.Hash = c, kept.KeymapHash(c.Diagnostics)
	}
	s.serverEvent("keymap_changed", keymapChanged{Generation: s.configGen, Hash: c.Hash}, "", "session", "all")
	if hosts != "" {
		s.hostsReloaded(hosts)
	}
	return s.configGen, c
}

// configDiagnostics are what the last load found wrong in the file.
func configDiagnostics(c *rexlua.Config) []diagnostic {
	out := []diagnostic{}
	for _, d := range c.Diagnostics {
		out = append(out, diagnostic(d))
	}
	return out
}

func (s *Server) serverStop(c *ctrl, in stopIn) (struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if in.IfIdle {
		var using []string
		if n := len(s.rsessions); n > 0 {
			using = append(using, plural(n, "session"))
		}
		others := 0
		for o := range s.ctrls {
			if o != c && o.conn != nil {
				others++
			}
		}
		if others > 0 {
			using = append(using, plural(others, "other client connection"))
		}
		if len(using) > 0 {
			return struct{}{}, apiErr(CodeConflict, "the server has %s", strings.Join(using, " and "))
		}
	}
	// Checked and stopping in one step: no client joins once it is set.
	s.stopping = true
	conn := c.conn
	go func() {
		select {
		case <-conn.done:
		case <-time.After(time.Second):
		}
		s.shutdown()
	}()
	return struct{}{}, nil
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

type listBlocksOut struct {
	Blocks []listedBlock `json:"blocks" jsonschema:"The session's blocks, detached ones too, sorted by ID."`
}

type listedBlock struct {
	BlockID      ID            `json:"block_id" jsonschema:"The block."`
	Label        string        `json:"label" jsonschema:"The block's label."`
	CreatorName  string        `json:"creator_name,omitempty" jsonschema:"The creator that made it."`
	Flavor       string        `json:"flavor,omitempty" jsonschema:"The flavor it was made from."`
	HostID       string        `json:"host_id,omitempty" jsonschema:"Who and where it runs."`
	Placement    string        `json:"placement" jsonschema:"placed when it is in a window, detached when not."`
	WindowID     ID            `json:"window_id,omitempty" jsonschema:"Its window, left out when detached."`
	LayerID      ID            `json:"layer_id,omitempty" jsonschema:"The layer the block is in, as session.view and session.set_layer_state name it. Left out when the block is detached."`
	Host         string        `json:"host,omitempty" jsonschema:"The host of the host list it runs on, as in session.view. Left out for a block of the server's own."`
	Owner        ID            `json:"owner,omitempty" jsonschema:"The client that owns it, left out when none does."`
	UI           []string      `json:"ui,omitempty" jsonschema:"The kinds of user interface the block presents, as in session.view. Left out when it presents none."`
	Availability *Availability `json:"availability,omitempty" jsonschema:"Why the block can't take calls or input right now, as in session.view. Left out when the block is available."`
}

func listBlocksMethods() []*method {
	return []*method{
		def("session.list_blocks", "List the session's blocks, detached ones too.", (*Server).sessionListBlocks).readsOnly().
			example(inSession{SessionID: exSession}, listBlocksOut{Blocks: []listedBlock{{BlockID: exBlock, Label: "Block 89abcdef", CreatorName: TerminalCreator, Flavor: ShellFlavor, Placement: "placed", WindowID: exWindow}}}).
			note("The blocks are sorted by block_id. A placement other than placed is to be read as detached.",
				"session.view tells where each block is in its window, and which has the focus."),
	}
}

func (s *Server) sessionListBlocks(_ *ctrl, in inSession) (listBlocksOut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rsession(in.SessionID)
	if err != nil {
		return listBlocksOut{}, err
	}
	return listBlocksOut{Blocks: s.listBlocks(rs)}, nil
}

// listBlocks lists a session's blocks, placed and detached, sorted by ID.
func (s *Server) listBlocks(rs *rsession) []listedBlock {
	out := []listedBlock{}
	add := func(b *LayoutBlock, w *windowModel) {
		label := b.Label
		if label == "" {
			label = DefaultBlockLabel(b.ID)
		}
		creator, flavor := s.kindOf(b.ID)
		blk := s.blocks[b.ID]
		l := listedBlock{BlockID: ID(b.ID), Label: label, CreatorName: creator, Flavor: flavor, HostID: s.hostOf(blk), Host: blk.farHost(), Placement: "detached", Owner: s.ownerOf(b.ID),
			UI: blk.ui(), Availability: blk.availability}
		if w != nil {
			l.Placement, l.WindowID, l.LayerID = "placed", ID(w.ID), ID(w.layerOf(b.ID))
		}
		out = append(out, l)
	}
	for _, w := range rs.model.Windows {
		w.walk(func(b *LayoutBlock) { add(b, w) })
	}
	for _, b := range rs.model.Detached {
		add(b, nil)
	}
	slices.SortFunc(out, func(a, b listedBlock) int { return strings.Compare(string(a.BlockID), string(b.BlockID)) })
	return out
}

// Endpoint is the server's socket or pipe as Rex writes an endpoint:
// unix:///path, or npipe:////./pipe/name.
func Endpoint(sock string) string {
	if localTransport == "named_pipe" {
		return "npipe://" + filepath.ToSlash(sock)
	}
	return "unix://" + (&url.URL{Path: filepath.ToSlash(sock)}).EscapedPath()
}
