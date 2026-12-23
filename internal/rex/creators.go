//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"gorex/internal/programresume"
	"slices"
	"strings"
	"sync"
	"time"
)

// blockCreator is a creator GoRex has: the flavors it makes blocks from,
// and its blocks' methods, called as <name>.<method>, and events. It is
// what block_creator.list and help.all's block_types say of it.
type blockCreator struct {
	name, title, description string
	// plugin is the block plugin that offers the creator, empty for one
	// built into GoRex.
	plugin  string
	flavors []flavor
	methods func() map[string]*blockMethod
	events  func() map[string]any
	// actions are the methods a key may run as they are, with no
	// arguments, which client.keymap lists by their titles.
	actions []clientAction
	// declared is the methods and events a plugin's creator says its
	// blocks have, nil for one built into GoRex.
	declared *blockAPI
}

// creators are the creators built into GoRex, sorted by name.
var creators = []*blockCreator{audio, fsCreator, onboarding, terminal, tunnel}

// pluginCreators is what of the creators changes while the server runs,
// as Rex's API revision 43 has it: those block plugins offer, why any of
// them can't make blocks now, and the list's generation.
type pluginCreators struct {
	mu          sync.Mutex
	offered     []*blockCreator
	unavailable map[string]*Availability // by creator name
	generation  uint64
	due         bool // block_creators_changed is on its way
}

// creatorsDelay is how long the server waits after the list of creators
// changes before it tells the clients, so a burst arrives as one event and
// at most one comes a second, as Rex's.
const creatorsDelay = time.Second

// offered are the creators the server offers, sorted by name: the built-in
// ones, but the fs block's with NoFS, as Rex's with --no-fs, and the
// plugins'.
func (s *Server) offered() []*blockCreator {
	out := slices.Clone(creators)
	if s.opts.NoFS {
		out = slices.DeleteFunc(out, func(c *blockCreator) bool { return c == fsCreator })
	}
	s.plugins.mu.Lock()
	out = append(out, s.plugins.offered...)
	s.plugins.mu.Unlock()
	slices.SortFunc(out, func(a, b *blockCreator) int { return strings.Compare(a.name, b.name) })
	return out
}

// creatorOf returns the creator that provides a flavor the server offers.
func (s *Server) creatorOf(name string) (*blockCreator, error) {
	if name == "" {
		return nil, apiErr(CodeBadRequest, "a block needs a flavor")
	}
	for _, c := range s.offered() {
		if slices.ContainsFunc(c.flavors, func(f flavor) bool { return f.Flavor == name }) {
			return c, nil
		}
	}
	return nil, apiErr(CodeNotFound, "block flavor not found: %q", name)
}

// creatable returns the creator that provides a flavor for a new block:
// one that can't make blocks now fails with block_unavailable, as Rex's.
func (s *Server) creatable(name string) (*blockCreator, error) {
	c, err := s.creatorOf(name)
	if err != nil {
		return nil, err
	}
	if a := s.creatorAvailability(c); a != nil {
		return nil, noBlock(name, newID("block"), a)
	}
	return c, nil
}

// creatorAvailability is why a creator can't make blocks now, nil while
// it can.
func (s *Server) creatorAvailability(c *blockCreator) *Availability {
	s.plugins.mu.Lock()
	defer s.plugins.mu.Unlock()
	return s.plugins.unavailable[c.name]
}

// setPluginCreators makes a block plugin's creators cs, none taking them
// away, as the account's configuration adds or removes the plugin.
func (s *Server) setPluginCreators(plugin string, cs []*blockCreator) {
	if plugin == "" {
		panic("rex: a plugin needs a name")
	}
	s.plugins.mu.Lock()
	defer s.plugins.mu.Unlock()
	s.plugins.offered = slices.DeleteFunc(s.plugins.offered, func(c *blockCreator) bool {
		if c.plugin == plugin {
			delete(s.plugins.unavailable, c.name)
			return true
		}
		return false
	})
	for _, c := range cs {
		if c.plugin != plugin {
			panic(fmt.Sprintf("rex: creator %s is plugin %q's, not %q's", c.name, c.plugin, plugin))
		}
		s.plugins.offered = append(s.plugins.offered, c)
	}
	s.creatorsChanged()
}

// setCreatorAvailability says why a plugin's creator can't make blocks
// now, nil once it can. A creator built into GoRex never has one.
func (s *Server) setCreatorAvailability(name string, a *Availability) {
	if a != nil && a.State != "unavailable" {
		panic("rex: a creator's availability is always unavailable, not " + a.State)
	}
	s.plugins.mu.Lock()
	defer s.plugins.mu.Unlock()
	if !slices.ContainsFunc(s.plugins.offered, func(c *blockCreator) bool { return c.name == name }) {
		panic("rex: no plugin offers creator " + name)
	}
	if old := s.plugins.unavailable[name]; old == a || old != nil && a != nil && *old == *a {
		return
	}
	if a == nil {
		delete(s.plugins.unavailable, name)
	} else {
		if s.plugins.unavailable == nil {
			s.plugins.unavailable = map[string]*Availability{}
		}
		s.plugins.unavailable[name] = a
	}
	s.creatorsChanged()
}

// creatorsChanged counts a change to the list of creators and, a moment
// later, tells every connected client, as Rex's block_creators_changed;
// under plugins.mu.
func (s *Server) creatorsChanged() {
	s.plugins.generation++
	if s.plugins.due {
		return
	}
	s.plugins.due = true
	time.AfterFunc(creatorsDelay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.plugins.mu.Lock()
		gen := s.plugins.generation
		s.plugins.due = false
		s.plugins.mu.Unlock()
		s.serverEvent("block_creators_changed", creatorsChangedEvent{Generation: gen}, "", "session", "all")
	})
}

// creatorsChangedEvent is the payload of block_creators_changed.
type creatorsChangedEvent struct {
	Generation uint64 `json:"generation"`
}

var terminal = &blockCreator{
	name: TerminalCreator, title: "Terminal", description: "A terminal that runs a shell, or a program of your choosing.",
	flavors: []flavor{{Name: "shell", Flavor: ShellFlavor, Title: "Shell",
		Description: "A terminal running your shell, or the command you give.", OptionsSchema: optionsSchema(), UI: []string{"terminal"}}},
	methods: terminalMethods, events: terminalEvents,
	actions: []clientAction{
		{Name: "clear", Title: "Clear Terminal", Description: "Clear the screen and the scrollback, but for the line the cursor is on.",
			Category: "Pane", Keywords: "terminal clear screen scrollback erase cmd+k ctrl+l"},
		{Name: "reset", Title: "Reset Terminal", Description: "Put the terminal back as it started, clearing the screen and the scrollback.",
			Category: "Pane", Keywords: "terminal reset clear scrollback emulator can ris"},
	},
}

// creatorCalled returns the creator a block method's full name names,
// and the method's short name; nil when the name is no creator's.
func (s *Server) creatorCalled(name string) (*blockCreator, string) {
	for _, c := range slices.Backward(s.offered()) { // a.b.c before a.b, which a plugin may offer beside it
		if short, ok := strings.CutPrefix(name, c.name+"."); ok {
			return c, short
		}
	}
	return nil, ""
}

// startBlock starts a block of a flavor its creator provides, for a
// session and the client c asking, nil when none does.
func (s *Server) startBlock(id, session, flavor string, o BlockOptions, c *ctrl) (*block, error) {
	cr, err := s.creatorOf(flavor)
	if err != nil {
		return nil, err
	}
	if cr == onboarding {
		return s.startOnboarding(id, o.Step), nil
	}
	if cr == tunnel {
		return s.startTunnel(id, session, flavor, o.raw)
	}
	if cr == fsCreator {
		return s.startFS(id, o.raw)
	}
	if cr == audio {
		return s.startAudio(id, flavor), nil
	}
	if cr.plugin != "" {
		return s.startPluginBlock(id, session, flavor, cr, o.raw, c)
	}
	if o.Shell == "" {
		o.Shell = s.opts.Shell
	}
	if s.opts.Restore {
		o.token = programresume.NewToken()
	}
	if s.agents != nil {
		o.agentSock = s.agents.path("t", id)
	}
	b, err := newBlock(id, o, s.sock, s.opts.BinDir, s.term)
	if err != nil {
		return nil, err
	}
	b.rules = &s.rules
	b.creator, b.flavor = cr, flavor
	return b, nil
}

// methodSet and eventSet are the methods and the event schemas of the
// creator's blocks, made when first asked for; a creator with none, as
// the fs creator has no events and a plugin's lists none here, has nil.
func (c *blockCreator) methodSet() map[string]*blockMethod {
	if c.methods == nil {
		return nil
	}
	return c.methods()
}

func (c *blockCreator) eventSet() map[string]any {
	if c.events == nil {
		return nil
	}
	return c.events()
}

// api is the methods and events of the creator's blocks.
func (c *blockCreator) api() blockAPI {
	if c.declared != nil {
		return *c.declared
	}
	api := blockAPI{Methods: map[string]apiMethod{}}
	api.Events = c.eventSet()
	for _, m := range c.methodSet() {
		am := apiMethod{Description: m.description, InputSchema: m.args, OutputSchema: m.output}
		for _, a := range c.actions {
			if a.Name == m.name {
				am.Actions = append(am.Actions, action{Name: a.Name, Title: a.Title, Description: a.Description, Category: a.Category,
					Keywords: a.Keywords, Repeats: a.Repeats})
			}
		}
		api.Methods[m.name] = am
	}
	return api
}

// blockType is what help.all says of a creator.
func (c *blockCreator) blockType() blockType {
	t := blockType{Creator: c.name, Methods: []blockMethodHelp{}}
	for _, f := range c.flavors {
		t.Flavors = append(t.Flavors, f.Flavor)
	}
	for _, m := range c.methodSet() {
		full := c.name + "." + m.name
		t.Methods = append(t.Methods, blockMethodHelp{
			Name: m.name, Description: m.description, Invoke: Invoke{full}, ArgsSchema: m.args, OutputSchema: m.output,
			ValidationNotes: []string{"Call it as " + full + " with session_id, block_id, and its own arguments under args."},
		})
	}
	slices.SortFunc(t.Methods, func(a, b blockMethodHelp) int { return strings.Compare(a.Name, b.Name) })
	return t
}

func blockTypes(cs []*blockCreator) []blockType {
	out := []blockType{}
	for _, c := range cs {
		out = append(out, c.blockType())
	}
	return out
}

// ui is the kinds of user interface a block presents: its flavor's.
func (b *block) ui() []string {
	if b.plug != nil {
		return b.plug.ui
	}
	i := slices.IndexFunc(b.creator.flavors, func(f flavor) bool { return f.Flavor == b.flavor })
	return b.creator.flavors[i].UI
}

// farHost is the host of the host list the block runs on, empty for this
// server's own.
func (b *block) farHost() string {
	if b.far == nil {
		return ""
	}
	return b.far.host
}

// hostOf is the host_id of the machine a block runs on; s.mu is held.
func (s *Server) hostOf(b *block) string {
	if b.far == nil {
		return s.hostID
	}
	return b.far.hostID
}

// availabilityChanged is the payload of block_availability_changed.
type availabilityChanged struct {
	BlockID      string        `json:"block_id"`
	Availability *Availability `json:"availability,omitempty"`
}

// setAvailability says why a block of a session can't take calls or
// input, nil once it can, and tells the session's clients, as Rex's
// block_availability_changed; for a block in a window the view changes
// too. The blocks of GoRex's own creators are always available.
func (s *Server) setAvailability(rs *rsession, b *block, a *Availability) {
	if !rs.hasBlock(b.id) {
		panic("rex: block " + b.id + " is not in session " + rs.model.ID)
	}
	b.availability = a
	s.emit(rs, "block_availability_changed", availabilityChanged{BlockID: b.id, Availability: a})
	if rs.placedIn(b.id) != nil {
		s.bump(rs)
	}
}

// kindOf returns the creator and flavor of a block of a session's model.
func (s *Server) kindOf(id string) (creator, flavor string) {
	b := s.blocks[id]
	if b == nil {
		panic("rex: block " + id + " is in a session but not the server's")
	}
	return b.creator.name, b.flavor
}
