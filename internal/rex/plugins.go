//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gorex/internal/blockplugin"
	"gorex/internal/programresume"
	"gorex/internal/rexlua"

	"github.com/google/jsonschema-go/jsonschema"
)

// pluginStatus is a block plugin as server.status lists it. Nothing in it
// tells the plugin's arguments, environment or settings.
type pluginStatus struct {
	Name          string        `json:"name" jsonschema:"The plugin's name, as rex.plugin declares it in the configuration file."`
	Availability  *Availability `json:"availability,omitempty" jsonschema:"Why the plugin can't run blocks right now, in the same words as a block's availability, or starting while it starts for the first time. Left out while it runs."`
	PID           int           `json:"pid,omitempty" jsonschema:"The process ID of the plugin's program, left out while none runs."`
	Version       string        `json:"version,omitempty" jsonschema:"The version the plugin gave when it last started, in its own words: a line of at most 256 bytes."`
	Restarts      int           `json:"restarts,omitempty" jsonschema:"How many times the server started the plugin again since its first start, for any reason."`
	LastError     *pluginError  `json:"last_error,omitempty" jsonschema:"The plugin's latest problem, kept once it runs again."`
	Creators      []string      `json:"creators,omitempty" jsonschema:"The names of the block creators the plugin offers."`
	UpdatePending bool          `json:"update_pending,omitempty" jsonschema:"Whether the plugin's program changed on disk since it started: the next restart runs the new one."`
}

type pluginError struct {
	Message       string    `json:"message" jsonschema:"What went wrong, in the server's words."`
	PluginMessage string    `json:"plugin_message,omitempty" jsonschema:"What the plugin said of it, in its own words: a line of at most 256 bytes."`
	At            time.Time `json:"at,omitzero" jsonschema:"When it happened."`
}

// pluginsChanged is the payload of plugins_changed.
type pluginsChanged struct {
	Generation uint64 `json:"generation"`
}

// Rex's limits on a plugin that fails: it is given up at the sixth crash
// within ten minutes, having waited 1, 2, 4, 8 and 16 seconds between.
const (
	maxPluginCrashes  = 6
	pluginCrashWindow = 10 * time.Minute
)

// pluginTimes are how long the supervisor waits, as recorded from Rex;
// tests shorten them.
type pluginTimes struct {
	backoff          time.Duration // before the first retry, doubling after
	ping, pong       time.Duration // between pings, and for an answer
	grace, stopGrace time.Duration // to exit: at a restart, and as the server stops
	stop             time.Duration // for all of them, as the server stops
	programs         time.Duration // between looks for new versions of the programs
}

// supervisor runs the block plugins the configuration file declares, each
// kept by a goroutine of its own, which alone waits on the plugin. mu is
// taken after the server's lock and before the creators', and never held
// while something waits on a plugin.
type supervisor struct {
	s     *Server
	times pluginTimes
	// endpoint is the server's primary one, which the plugins call.
	endpoint string
	quit     chan struct{} // closed as the server stops
	wg       sync.WaitGroup

	mu         sync.Mutex
	running    bool
	plugins    []*plugin                // in the order the file declares them
	leaving    map[string]chan struct{} // removed plugins whose process may still run, by name
	removed    map[string]*plugin       // those no longer declared, by name, listed while they have blocks
	next       int                      // numbers the plugins, for their sockets
	generation uint64
	due        *time.Timer // plugins_changed is on its way
	watching   bool        // watchPrograms runs
}

// plugin is a declared plugin; its supervisor's mu guards it.
type plugin struct {
	entry  rexlua.DeclaredPlugin
	number int
	after  <-chan struct{} // closed once a removed plugin of the same name is gone
	gone   chan struct{}   // closed once its goroutine ends

	removed bool // or the server stops
	again   bool // start it, now, whatever happened before
	retryAt time.Time
	crashes []time.Time
	cancel  context.CancelFunc // ends the run, nil while none runs
	wake    chan struct{}      // something above changed
	revive  bool               // the next run is asked for the blocks the plugin failed, too
	run     *pluginRun         // the run blocks may join, nil while there is none

	started  bool // it ran before, so the next start is a restart
	status   pluginStatus
	creators []*blockCreator
	offered  []*blockCreator // its creators as it was removed
	program  programFile     // as it last started
}

// programFile is a plugin's program as it is on disk.
type programFile struct {
	path string
	info os.FileInfo // nil when it could not be read, as one that is missing
}

func newSupervisor(s *Server) *supervisor {
	return &supervisor{s: s, endpoint: s.listeners[0].Endpoint, quit: make(chan struct{}), leaving: map[string]chan struct{}{}, removed: map[string]*plugin{}, times: pluginTimes{
		backoff: time.Second, ping: 15 * time.Second, pong: 10 * time.Second,
		grace: 5 * time.Second, stopGrace: time.Second, stop: 5 * time.Second, programs: time.Minute,
	}}
}

// Why a plugin can't run blocks, in Rex's words.
var (
	pluginStarting   = Availability{State: "starting", Reason: "plugin_starting", Message: "the plugin is starting"}
	pluginRestarting = Availability{State: "unavailable", Reason: "plugin_restarting", Message: "the plugin is restarting"}
	pluginOff        = Availability{State: "unavailable", Reason: "plugin_disabled", Message: "the plugin is disabled"}
	pluginCrashed    = Availability{State: "unavailable", Reason: "plugin_crashed", Message: "the plugin crashed"}
	pluginSilent     = Availability{State: "unavailable", Reason: "plugin_unresponsive", Message: "the plugin stopped responding"}
	pluginFailed     = Availability{State: "unavailable", Reason: "plugin_failed", Message: "the plugin failed to start"}
	pluginFlooding   = Availability{State: "unavailable", Reason: "plugin_flooding", Message: "the plugin sent more than the server accepts"}
	pluginExited     = Availability{State: "unavailable", Reason: "plugin_exited", Message: "the plugin exited"}
	pluginRemoved    = Availability{State: "unavailable", Reason: "plugin_removed", Message: "the plugin was removed"}
)

// start begins to run plugins, those of c first; before it, and after
// stop, the supervisor runs none.
func (sv *supervisor) start(c *rexlua.Config) {
	// What a server that was killed left: one server alone has the endpoint.
	os.RemoveAll(filepath.Dir(sv.runDir()))
	os.RemoveAll(filepath.Dir(sv.socketDir()))
	sv.mu.Lock()
	sv.running = true
	sv.mu.Unlock()
	sv.apply(c, true)
}

// stop ends every plugin, and waits until their processes have ended, but
// not for ever: one that cannot be killed, or whose program is on a disk
// that hangs, would keep the server from ending.
func (sv *supervisor) stop() {
	sv.mu.Lock()
	sv.running = false
	if sv.due != nil {
		sv.due.Stop()
	}
	close(sv.quit)
	for _, p := range sv.plugins {
		p.removed = true
		p.poke()
	}
	sv.mu.Unlock()
	ended := make(chan struct{})
	go func() { sv.wg.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(sv.times.stop):
		// Its directories stay for the next start to remove: a snapshot that
		// is still copied from them would be kept without what went missing.
		slog.Warn("stopping without waiting any longer for the block plugins", "waited", sv.times.stop)
		return
	}
	os.RemoveAll(sv.runDir())
	os.RemoveAll(sv.socketDir())
}

// poke ends the plugin's run, if any, and has its goroutine look again.
func (p *plugin) poke() {
	if p.cancel != nil {
		p.cancel()
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// startAgain starts the plugin, ending its run first, with its crashes
// forgotten.
func (p *plugin) startAgain() {
	if p.started {
		p.status.Restarts++ // even one that a later request overtakes, as Rex counts
	}
	p.again, p.crashes, p.retryAt = true, nil, time.Time{}
	p.poke()
}

// apply makes the plugins those a load of the configuration file declares.
// A file that failed changes none, unless it is the first load: the plugins
// declared before the error then run. An entry with a mistake leaves its
// plugin as it was, and one with no readable name keeps every plugin.
func (sv *supervisor) apply(c *rexlua.Config, first bool) {
	owners := sv.s.pluginsWithBlocks()
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if !sv.running {
		return
	}
	if c.Failed && !first {
		if len(sv.plugins) > 0 {
			slog.Warn("the configuration file failed before it finished, so no block plugin is removed until it loads again. Fix the error and run rex config reload")
		}
		return
	}
	if c.PluginUnnamed {
		slog.Warn("a rex.plugin entry has no readable name, so no block plugin is removed until it is fixed. rex config check shows the mistake")
	}
	was := slices.Clone(sv.plugins)
	var plugins []*plugin
	for _, e := range c.Plugins {
		i := slices.IndexFunc(sv.plugins, func(p *plugin) bool { return p.entry.Name == e.Name })
		if i < 0 {
			p := sv.add(e)
			if old := sv.removed[e.Name]; old != nil && owners[e.Name] {
				// As Rex: the same plugin, starting again.
				p.status, p.started = old.status, true
				p.status.PID = 0
				if e.Enabled {
					p.status.Restarts++
				} else {
					sv.offerAgain(p, old.offered)
				}
			}
			delete(sv.removed, e.Name)
			plugins = append(plugins, p)
			continue
		}
		sv.update(sv.plugins[i], e)
		plugins = append(plugins, sv.plugins[i])
		sv.plugins = slices.Delete(sv.plugins, i, i+1)
	}
	for _, p := range sv.plugins { // no longer declared
		if name := p.entry.Name; c.PluginUnnamed || slices.Contains(c.PluginsKept, name) {
			if !c.PluginUnnamed {
				slog.Warn("keeping a block plugin as it was, because its rex.plugin entry has a mistake. rex config check shows the mistake", "plugin", name)
			}
			plugins = append(plugins, p)
			continue
		}
		slog.Info("stopping a block plugin, because its entry was removed", "plugin", p.entry.Name)
		p.removed = true
		if p.entry.Enabled { // else it stays off, as in Rex
			sv.unavailable(p, pluginRemoved)
		}
		p.offered, p.status.Creators, p.creators = p.creators, nil, nil
		p.poke()
		sv.leaving[p.entry.Name], sv.removed[p.entry.Name] = p.gone, p
		sv.s.setPluginCreators(p.entry.Name, nil)
	}
	sv.plugins = plugins
	if !slices.Equal(was, plugins) {
		sv.changed()
	}
}

// offerAgain lists what a plugin offered before it was removed, now that it
// is back but off, as Rex does; under mu.
func (sv *supervisor) offerAgain(p *plugin, creators []*blockCreator) {
	others := sv.s.offered()
	for _, c := range creators {
		if !slices.ContainsFunc(others, func(o *blockCreator) bool { return o.name == c.name }) {
			p.creators, p.status.Creators = append(p.creators, c), append(p.status.Creators, c.name)
		}
	}
	slices.Sort(p.status.Creators)
	sv.s.setPluginCreators(p.entry.Name, p.creators)
	sv.unavailable(p, pluginOff)
}

// add begins to keep a newly declared plugin; under mu.
func (sv *supervisor) add(e rexlua.DeclaredPlugin) *plugin {
	p := &plugin{entry: e, number: sv.next, after: sv.leaving[e.Name], gone: make(chan struct{}), wake: make(chan struct{}, 1), again: true}
	p.status = pluginStatus{Name: e.Name, Availability: &pluginStarting}
	if !e.Enabled {
		p.status.Availability = &pluginOff
	}
	sv.next++
	if !sv.watching {
		sv.watching = true
		sv.wg.Go(sv.watchPrograms)
	}
	sv.wg.Go(func() { sv.keep(p) })
	return p
}

// update gives a plugin its entry of a new load; under mu.
func (sv *supervisor) update(p *plugin, e rexlua.DeclaredPlugin) {
	old := p.entry
	p.entry = e
	same := slices.Equal(old.Command, e.Command) && old.Module == e.Module && old.ModuleFile == e.ModuleFile && old.ModuleRoot == e.ModuleRoot &&
		slices.Equal(old.Env, e.Env) && string(old.Settings) == string(e.Settings)
	a := p.status.Availability
	why := ""
	switch {
	case !e.Enabled:
		if old.Enabled {
			slog.Info("stopping a block plugin, because its entry disables it", "plugin", e.Name)
			p.retryAt = time.Time{}
			sv.unavailable(p, pluginOff)
			p.poke()
		}
		return
	case !old.Enabled:
		why = "its entry enables it again"
	case same && old.ModuleSum != e.ModuleSum:
		why = "its Lua files changed. Its blocks are saved first, and come back when it is running again"
	case a != nil && a.State == "unavailable" && a.Reason != pluginRestarting.Reason:
		why = "it had stopped, and its entry was set again"
	case !same:
		why = "its entry changed its program, arguments, environment, or settings"
	default:
		return
	}
	if p.started {
		slog.Info("restarting a block plugin, because "+why, "plugin", e.Name)
		sv.unavailable(p, pluginRestarting)
	} else {
		sv.unavailable(p, pluginStarting)
	}
	p.startAgain()
}

// restart is server.plugin_restart's work.
func (sv *supervisor) restart(name string) error {
	if name == "" {
		return apiErr(CodeBadRequest, "name is required: use the plugin's name as server.status lists it")
	}
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if !sv.running {
		return apiErr(CodePluginsNotRunning, "block plugin %s cannot be restarted right now, because the server is starting or stopping", name)
	}
	i := slices.IndexFunc(sv.plugins, func(p *plugin) bool { return p.entry.Name == name })
	if i < 0 {
		return apiErr(CodePluginNotFound, "there is no block plugin named %q: server.status lists the plugins that the configuration file declares", name)
	}
	p := sv.plugins[i]
	if !p.entry.Enabled {
		return apiErr(CodePluginDisabled, "block plugin %s is disabled in the configuration file, so it does not run: enable it and reload the file to start it", name)
	}
	slog.Info("restarting a block plugin, because a restart was asked for", "plugin", name)
	sv.unavailable(p, pluginRestarting)
	p.revive = true
	p.startAgain()
	return nil
}

// runOf is the run of a plugin that new blocks may join, nil while there is
// none.
func (sv *supervisor) runOf(name string) *pluginRun {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	for _, p := range sv.plugins {
		if p.entry.Name == name {
			return p.run
		}
	}
	return nil
}

// rejoin brings back a new block whose plugin ended and ran again before
// the block came to its session; under the server's mu.
func (sv *supervisor) rejoin(b *block) {
	if r := sv.runOf(b.plug.plugin); r != nil && b.plug.run == nil && !b.plug.waiting && !b.plug.blocked {
		r.restore(b)
	}
}

// list is the plugins as server.status gives them, those removed last, and
// their generation.
func (sv *supervisor) list() ([]pluginStatus, uint64) {
	owners := sv.s.pluginsWithBlocks()
	sv.mu.Lock()
	defer sv.mu.Unlock()
	var out []pluginStatus
	for _, p := range sv.plugins {
		out = append(out, p.status)
	}
	for _, name := range slices.Sorted(maps.Keys(sv.removed)) {
		if owners[name] {
			out = append(out, sv.removed[name].status)
		}
	}
	return out, sv.generation
}

// unavailable says why a plugin and its creators can't run blocks; under
// mu.
func (sv *supervisor) unavailable(p *plugin, a Availability) {
	p.status.Availability = &a
	for _, c := range p.creators {
		sv.s.setCreatorAvailability(c.name, &a)
	}
	sv.changed()
}

// changed tells every client, a moment later, that the plugins changed, as
// block_creators_changed tells of the creators; under mu.
func (sv *supervisor) changed() {
	if sv.due != nil || !sv.running {
		return
	}
	sv.due = time.AfterFunc(creatorsDelay, func() {
		sv.s.mu.Lock()
		defer sv.s.mu.Unlock()
		sv.mu.Lock()
		sv.due = nil
		sv.generation++
		gen := sv.generation
		sv.mu.Unlock()
		sv.s.serverEvent("plugins_changed", pluginsChanged{Generation: gen}, "", "session", "all")
	})
}

// keep runs a plugin each time it is to start, until it is removed.
func (sv *supervisor) keep(p *plugin) {
	defer func() {
		sv.mu.Lock()
		if sv.leaving[p.entry.Name] == p.gone {
			delete(sv.leaving, p.entry.Name)
		}
		sv.mu.Unlock()
		close(p.gone)
	}()
	if p.after != nil {
		<-p.after // two runs would share the plugin's state directory
	}
	for {
		sv.mu.Lock()
		removed := p.removed
		if a := p.status.Availability; a != nil && a.State == "unavailable" {
			name, revive := p.entry.Name, p.revive
			sv.mu.Unlock()
			sv.s.strand(name, *a, revive)
			sv.mu.Lock()
		}
		if p.removed {
			sv.mu.Unlock()
			if !removed {
				continue // its blocks were told something else
			}
			return
		}
		wait := time.Until(p.retryAt)
		if !p.entry.Enabled || !p.again && (p.retryAt.IsZero() || wait > 0) {
			var retry <-chan time.Time
			if p.entry.Enabled && !p.retryAt.IsZero() {
				retry = time.After(wait)
			}
			sv.mu.Unlock()
			select {
			case <-p.wake:
			case <-retry:
			}
			continue
		}
		// What asks for another run from here on ends this one.
		ctx, cancel := context.WithCancel(context.Background())
		if !p.again {
			p.status.Restarts++
		}
		p.again, p.retryAt, p.cancel = false, time.Time{}, cancel
		p.started, p.status.UpdatePending, p.program = true, false, programFile{}
		e := p.entry
		sv.changed()
		sv.mu.Unlock()

		r := &pluginRun{s: sv.s, name: e.Name, blocks: map[string]*block{}, acks: map[string]uint64{}, wake: make(chan struct{}, 1)}
		a, failure := sv.run(ctx, p, e, r)

		sv.mu.Lock()
		// A run ended on purpose is no crash: whoever ended it said why.
		onPurpose := ctx.Err() != nil
		cancel()
		p.cancel, p.run, p.status.PID = nil, nil, 0
		if !onPurpose {
			sv.ended(p, a, failure)
		}
		sv.changed()
		why := p.status.Availability
		if why == nil { // the server stops
			why = &pluginExited
		}
		sv.mu.Unlock()
		sv.s.endRun(r, *why)
	}
}

// ended notes how a run ended by itself: a crash is retried after a delay,
// until there were too many; under mu.
func (sv *supervisor) ended(p *plugin, a Availability, failure pluginError) {
	failure.At = time.Now()
	if a == pluginCrashed || a == pluginSilent || a == pluginFlooding {
		p.crashes = append(slices.DeleteFunc(p.crashes, func(at time.Time) bool { return failure.At.Sub(at) > pluginCrashWindow }), failure.At)
		if n := len(p.crashes); n < maxPluginCrashes {
			at := failure.At.Add(sv.times.backoff << (n - 1))
			p.retryAt, a.RetryAt = at, at
		} else {
			a = pluginFailed
			failure.Message += ", and the server stopped trying after too many failures in a row"
			slog.Warn("giving up on the plugin", "plugin", p.entry.Name, "crashes", n)
		}
	}
	p.status.LastError = &failure
	sv.unavailable(p, a)
}

// run runs a plugin until it ends, by itself or as ctx does, and says why
// it then can't run blocks.
func (sv *supervisor) run(ctx context.Context, p *plugin, e rexlua.DeclaredPlugin, r *pluginRun) (Availability, pluginError) {
	if e.Module != "" {
		// Not the server's own program: the app is its server too, and would
		// open. Nor a rex found on PATH, which may be Rex's.
		rex := sv.s.opts.Program
		if rex == "" && sv.s.opts.BinDir != "" {
			rex = filepath.Join(sv.s.opts.BinDir, "rex")
		}
		if _, err := exec.LookPath(rex); err != nil {
			slog.Warn("the plugin failed to start", "plugin", e.Name, "error", "no rex CLI beside the server", "directory", sv.s.opts.BinDir)
			return pluginFailed, pluginError{Message: "this GoRex has no rex CLI to run the plugin's Lua with"}
		}
		e.Command = []string{rex, "__internal", "lua-plugin", "--root=" + e.ModuleRoot, "--file=" + e.ModuleFile, "--endpoint=" + sv.endpoint}
		slog.Info("starting a block plugin written in Lua", "plugin", e.Name, "module", e.Module, "file", e.ModuleFile, "program", rex)
	} else {
		info, _ := os.Stat(e.Command[0]) // Start says what is wrong with it
		sv.mu.Lock()
		p.program = programFile{e.Command[0], info}
		sv.mu.Unlock()
		slog.Info("starting a block plugin", "plugin", e.Name, "program", e.Command[0])
	}
	hello, err := sv.hello(p, e)
	if err != nil {
		slog.Warn("the plugin failed to start", "plugin", e.Name, "error", err)
		return pluginFailed, pluginError{Message: "the server could not make the plugin's directories"}
	}
	proc, err := blockplugin.Start(ctx, blockplugin.Config{
		Command: e.Command, Env: slices.Concat(pluginBaseEnv(), []string{"REX_SERVER=" + sv.endpoint}, e.Env), Hello: hello, OnMessage: r.hear,
		OnStart: func(pid int) {
			sv.mu.Lock()
			defer sv.mu.Unlock()
			p.status.PID = pid
			sv.changed()
		},
	})
	if ctx.Err() != nil {
		if err == nil {
			sv.shutdown(proc, p, nil)
		}
		return Availability{}, pluginError{}
	}
	if err != nil {
		return startFailure(e.Name, err)
	}
	r.proc, r.scratch = proc, hello.ScratchDir
	go r.send()
	revive, ok := sv.up(ctx, p, proc.Welcome(), r)
	if !ok {
		sv.shutdown(proc, p, nil)
		return Availability{}, pluginError{}
	}
	r.bringBack(revive)

	ping := time.NewTicker(sv.times.ping)
	defer ping.Stop()
	pinged := make(chan error, 1)
	left := proc.Left()
	for {
		select {
		case <-left: // it has a moment to exit, but is gone for everybody else
			left, pinged = nil, nil // no answer is due any more either
			ping.Stop()
			sv.mu.Lock()
			if ctx.Err() == nil {
				p.status.PID, p.run = 0, nil
				sv.unavailable(p, pluginExited)
			}
			sv.mu.Unlock()
			sv.s.endRun(r, pluginExited)
		case <-ctx.Done():
			sv.shutdown(proc, p, r)
			return Availability{}, pluginError{}
		case <-ping.C:
			go func(pinged chan<- error) {
				_, err := proc.Request(ctx, &blockplugin.Ping{RequestHeader: blockplugin.RequestHeader{TimeoutMS: sv.times.pong.Milliseconds()}})
				select {
				case pinged <- err:
				default: // an earlier answer still waits to be read
				}
			}(pinged)
		case err := <-pinged:
			select {
			case <-proc.Left(): // it said goodbye since
				continue
			default:
			}
			if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				slog.Warn("the plugin stopped answering, so it was killed", "plugin", e.Name)
				proc.Kill()
				return pluginSilent, pluginError{Message: "the plugin stopped answering, so the server stopped it"}
			}
		case <-proc.Done():
			state, reason := proc.Exit()
			err := proc.Err()
			if r.leftBehind() {
				return pluginSilent, pluginError{Message: "the plugin stopped answering, so the server stopped it"}
			}
			var flood *blockplugin.FloodError
			if errors.As(err, &flood) {
				slog.Warn("the plugin broke the protocol too often, so it was killed", "plugin", e.Name)
				return pluginFlooding, floodedError
			}
			if err != nil {
				slog.Warn("the plugin crashed", "plugin", e.Name, "error", err)
				return pluginCrashed, pluginError{Message: "the plugin crashed (" + state + ")"}
			}
			slog.Info("the plugin left", "plugin", e.Name, "reason", pluginLine(reason))
			return pluginExited, pluginError{Message: "the plugin exited on its own (" + state + ")", PluginMessage: pluginLine(reason)}
		}
	}
}

var floodedError = pluginError{Message: "the plugin sent more than the server accepts, so the server stopped it"}

// pluginBaseEnv is the server's environment as plugins inherit it: without
// what was meant for the server alone, or for the terminal it was started
// in, as Rex's do.
func pluginBaseEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(serverVars, name) || slices.Contains([]string{programresume.TokenVar, "LISTEN_FDS", "LISTEN_PID"}, name)
	})
}

// startFailure is why a plugin that did not start can't run blocks: one
// that refused is not tried again.
func startFailure(name string, err error) (Availability, pluginError) {
	slog.Warn("the plugin failed to start", "plugin", name, "error", err)
	var refused *blockplugin.RefusedError
	var revision *blockplugin.RevisionError
	var exited *blockplugin.ExitError
	var flood *blockplugin.FloodError
	switch {
	case errors.As(err, &refused):
		return pluginFailed, pluginError{Message: "the plugin refused to start", PluginMessage: pluginLine(refused.Reason)}
	case errors.As(err, &revision):
		return pluginFailed, pluginError{Message: "the plugin asked for an API revision that this server does not support, so the plugin and Rex are probably different versions"}
	case errors.Is(err, errors.ErrUnsupported):
		return pluginFailed, pluginError{Message: "block plugins cannot run on this system"}
	case errors.As(err, &flood):
		return pluginFlooding, floodedError
	case errors.As(err, &exited):
		return pluginCrashed, pluginError{Message: "the plugin crashed (" + exited.State + ")"}
	case errors.Is(err, fs.ErrNotExist):
		return pluginCrashed, pluginError{Message: "the plugin's program could not be started, because it is missing"}
	}
	return pluginCrashed, pluginError{Message: "the plugin's program could not be started"}
}

// shutdown has a plugin save the blocks of its run r, if any, then asks it
// to exit, and kills it when it does not in time, sooner once the server
// stops. One that can't save them, but as the server stops, is killed at
// once, as in Rex: they come back from what was saved before.
func (sv *supervisor) shutdown(proc *blockplugin.Plugin, p *plugin, r *pluginRun) {
	sv.mu.Lock()
	name, why := p.entry.Name, p.status.Availability
	p.run = nil
	sv.mu.Unlock()
	grace := sv.times.grace
	select {
	case <-sv.quit:
		grace = sv.times.stopGrace
		within := time.Duration(0)
		if r != nil && sv.s.opts.Restore {
			within = pluginBlockSaveStop
		}
		kill := time.AfterFunc(within+grace, proc.Kill) // also ends a write to a full pipe
		defer kill.Stop()
		proc.Send(&blockplugin.Stopping{}) // it may be gone already
		if within > 0 {
			r.saveAll(context.Background(), nil, within)
		}
	default:
		if r != nil {
			ctx, cancel := context.WithCancel(context.Background())
			go func() { // a stop meanwhile leaves them no longer than any other block
				select {
				case <-sv.quit:
					time.AfterFunc(pluginBlockSaveStop, cancel)
				case <-ctx.Done():
				}
			}()
			saved := r.saveAll(ctx, why, pluginBlockSave)
			cancel()
			if !saved {
				slog.Warn("a block plugin did not save its blocks in time, so it is killed, and its blocks come back from their last good snapshots", "plugin", name)
				proc.Kill()
				return
			}
		}
		go func() { // a stop meanwhile leaves it no longer than any other plugin
			select {
			case <-sv.quit:
				time.AfterFunc(sv.times.stopGrace, proc.Kill)
			case <-proc.Done():
			}
		}()
	}
	if err := proc.Shutdown(grace); err != nil {
		slog.Warn("the plugin did not say goodbye", "plugin", name, "grace", grace, "error", err)
	}
}

// up notes that a plugin runs in r, and offers its creators, unless the run
// was ended meanwhile. It says whether the blocks the plugin failed are to
// be tried again.
func (sv *supervisor) up(ctx context.Context, p *plugin, w blockplugin.Welcome, r *pluginRun) (revive, ok bool) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if ctx.Err() != nil {
		return false, false
	}
	revive, p.revive, p.run = p.revive, false, r
	name := p.entry.Name
	p.creators = nil
	var names []string
	for _, offered := range w.Creators {
		c, err := pluginCreator(name, offered)
		for _, o := range sv.plugins {
			if err == nil && slices.ContainsFunc(o.creators, func(have *blockCreator) bool { return have.name == c.name }) {
				err = fmt.Errorf("plugin %s already offers a creator with this name", o.entry.Name)
				if o == p {
					err = errors.New("the plugin offers it more than once")
				}
			}
		}
		if err != nil {
			slog.Warn("leaving out a block creator the plugin offers", "plugin", name, "creator", pluginLine(offered.Name), "error", err)
			continue
		}
		p.creators, names = append(p.creators, c), append(names, c.name)
	}
	slices.Sort(names)
	p.status.Version, p.status.Creators, p.status.Availability = pluginLine(w.Version), names, nil
	sv.s.setPluginCreators(name, p.creators)
	slog.Info("plugin is up", "plugin", name, "pid", p.status.PID, "version", p.status.Version, "revision", w.APIRevision, "creators", len(names))
	sv.changed()
	return revive, true
}

var (
	creatorName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	pluginFlavor = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
)

// pluginCreator is a creator a plugin offers, or why it is left out.
func pluginCreator(plugin string, w blockplugin.Creator) (*blockCreator, error) {
	switch {
	case !creatorName.MatchString(w.Name):
		return nil, errors.New("the name must be lowercase labels of letters, digits, and dashes, separated by dots, such as com.example.counter")
	case strings.HasPrefix(w.Name, "com.superlogical."):
		return nil, errors.New("names that begin with com.superlogical. are reserved for creators built into Rex")
	case strings.TrimSpace(w.Title) == "":
		return nil, errors.New("creator title is required")
	case strings.TrimSpace(w.Description) == "":
		return nil, errors.New("creator description is required")
	case len(w.Flavors) == 0:
		return nil, errors.New("the creator offers no flavors")
	}
	c := &blockCreator{name: w.Name, title: w.Title, description: w.Description, plugin: plugin, declared: &blockAPI{}}
	for _, f := range w.Flavors {
		switch {
		case !pluginFlavor.MatchString(f.Name):
			return nil, fmt.Errorf("the flavor name %q must start with a letter or underscore and hold only letters, digits, underscores, and dashes", f.Name)
		case strings.TrimSpace(f.Title) == "":
			return nil, fmt.Errorf("flavor %q title is required", f.Name)
		case strings.TrimSpace(f.Description) == "":
			return nil, fmt.Errorf("flavor %q description is required", f.Name)
		}
		options := any(true) // any options, as Rex lists a flavor that gives no schema
		switch {
		case string(f.OptionsSchema) == "null":
			options = false // as Rex has it
		case len(f.OptionsSchema) > 0:
			if err := json.Unmarshal(f.OptionsSchema, new(jsonschema.Schema)); err != nil {
				return nil, fmt.Errorf("flavor %q: decoding options schema: %w", f.Name, err)
			}
			options = f.OptionsSchema
		}
		made := flavor{Name: f.Name, Flavor: w.Name + "." + f.Name, Title: f.Title, Description: f.Description, OptionsSchema: options, UI: f.UI}
		if i := slices.IndexFunc(c.flavors, func(have flavor) bool { return have.Name == f.Name }); i >= 0 {
			c.flavors[i] = made // the last of a name counts, as in Rex
			continue
		}
		c.flavors = append(c.flavors, made)
	}
	slices.SortFunc(c.flavors, func(a, b flavor) int { return strings.Compare(a.Name, b.Name) }) // as Rex lists them
	if len(w.API) > 0 {
		if err := json.Unmarshal(w.API, c.declared); err != nil {
			return nil, fmt.Errorf("the creator's API: %w", err)
		}
		methods, actions, err := pluginMethods(c.declared)
		if err != nil {
			return nil, fmt.Errorf("the creator's API: %w", err)
		}
		c.methods, c.actions = func() map[string]*blockMethod { return methods }, actions
	}
	return c, nil
}

// pluginLine is text a plugin gave as the server passes it on: one line of
// at most 256 bytes, its control characters replaced by spaces, as Rex's.
func pluginLine(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD")))
	if len(s) > 256 {
		s = s[:256]
		for !utf8.ValidString(s) { // cut inside a character
			s = s[:len(s)-1]
		}
	}
	return strings.TrimSpace(s)
}

// socketDir holds the sockets of the plugins' data connections, short
// enough for a socket's path; runDir what they keep while the server runs.
func (sv *supervisor) socketDir() string {
	return filepath.Join(Dir(), "plugins", endpointHash(sv.endpoint)[:8], strconv.Itoa(os.Getpid()))
}

func (sv *supervisor) dir() string {
	return filepath.Join(serversDir(sv.s.opts.StateDir), endpointHash(sv.endpoint), "plugins")
}

func (sv *supervisor) runDir() string {
	return filepath.Join(sv.dir(), "run", strconv.Itoa(os.Getpid()))
}

// hello makes a plugin's directories, and is the first line it reads.
func (sv *supervisor) hello(p *plugin, e rexlua.DeclaredPlugin) (blockplugin.Hello, error) {
	h := blockplugin.Hello{
		APIRevision: apiRevision, RexVersion: Version, Name: e.Name, HostID: sv.s.hostID, SessionsSaved: sv.s.opts.Restore, Settings: e.Settings,
		StateDir:     filepath.Join(sv.dir(), "state", e.Name),
		ScratchDir:   filepath.Join(sv.runDir(), "scratch", e.Name),
		DataEndpoint: filepath.Join(sv.socketDir(), strconv.Itoa(p.number)+".sock"),
	}
	if n := len(h.DataEndpoint); n > maxSocketPath {
		return h, fmt.Errorf("the data stream socket path %q is %d bytes, longer than the %d a socket path may have; use a shorter directory", h.DataEndpoint, n, maxSocketPath)
	}
	return h, errors.Join(os.MkdirAll(h.StateDir, 0o700), os.MkdirAll(h.ScratchDir, 0o700))
}

// watchPrograms starts a plugin again once its program on disk is another
// file than the one that last started, or was written to, as Rex does
// within a minute: whether it runs, left, or was given up, and one that was
// missing once it is there.
func (sv *supervisor) watchPrograms() {
	tick := time.NewTicker(sv.times.programs)
	defer tick.Stop()
	for {
		select {
		case <-sv.quit:
			return
		case <-tick.C:
		}
		sv.mu.Lock()
		was := map[*plugin]programFile{}
		for _, p := range sv.plugins {
			if p.program.path != "" && p.entry.Enabled && !p.status.UpdatePending {
				was[p] = p.program
			}
		}
		sv.mu.Unlock()
		// The disk may be slow: it is read without the lock.
		maps.DeleteFunc(was, func(_ *plugin, old programFile) bool {
			now, err := os.Stat(old.path)
			return err != nil || old.info != nil && os.SameFile(old.info, now) && old.info.Size() == now.Size() && old.info.ModTime().Equal(now.ModTime())
		})
		sv.mu.Lock()
		for p, old := range was {
			if p.program != old || p.removed || !p.entry.Enabled {
				continue // it started again meanwhile, or is not to
			}
			slog.Info("restarting a block plugin to run the new version of its program", "plugin", p.entry.Name)
			p.status.UpdatePending = true
			sv.unavailable(p, pluginRestarting)
			p.startAgain()
		}
		sv.mu.Unlock()
	}
}
