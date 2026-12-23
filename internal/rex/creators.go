//go:build darwin || freebsd || linux || windows

package rex

import (
	"gorex/internal/programresume"
	"slices"
	"strings"
)

// blockCreator is a creator GoRex has: the flavors it makes blocks from,
// and its blocks' methods, called as <name>.<method>, and events. It is
// what block_creator.list and help.all's block_types say of it.
type blockCreator struct {
	name, title, description string
	flavors                  []flavor
	methods                  map[string]*blockMethod
	events                   map[string]any
	// actions are the methods a key may run as they are, with no
	// arguments, which client.keymap lists by their titles.
	actions []clientAction
}

// creators are the creators GoRex has, sorted by name.
var creators = []*blockCreator{audio, fsCreator, onboarding, terminal, tunnel}

// offered are the creators the server offers: all but the fs block's
// with NoFS, as Rex's with --no-fs.
func (s *Server) offered() []*blockCreator {
	if s.opts.NoFS {
		return slices.DeleteFunc(slices.Clone(creators), func(c *blockCreator) bool { return c == fsCreator })
	}
	return creators
}

// creatorOf returns the creator that provides a flavor the server offers.
func (s *Server) creatorOf(name string) (*blockCreator, error) {
	c, err := creatorOf(name)
	if c == fsCreator && s.opts.NoFS {
		return nil, apiErr(CodeNotFound, "block flavor not found: %q", name)
	}
	return c, err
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

// creatorOf returns the creator that provides a flavor.
func creatorOf(name string) (*blockCreator, error) {
	if name == "" {
		return nil, apiErr(CodeBadRequest, "a block needs a flavor")
	}
	for _, c := range creators {
		if slices.ContainsFunc(c.flavors, func(f flavor) bool { return f.Flavor == name }) {
			return c, nil
		}
	}
	return nil, apiErr(CodeNotFound, "block flavor not found: %q", name)
}

// creatorCalled returns the creator a block method's full name names,
// and the method's short name; nil when the name is no creator's.
func creatorCalled(name string) (*blockCreator, string) {
	for _, c := range creators {
		if short, ok := strings.CutPrefix(name, c.name+"."); ok {
			return c, short
		}
	}
	return nil, ""
}

// startBlock starts a block of a flavor its creator provides, for a
// session.
func (s *Server) startBlock(id, session, flavor string, o BlockOptions) (*block, error) {
	c, err := s.creatorOf(flavor)
	if err != nil {
		return nil, err
	}
	if c == onboarding {
		return s.startOnboarding(id, o.Step), nil
	}
	if c == tunnel {
		return s.startTunnel(id, session, flavor, o.raw)
	}
	if c == fsCreator {
		return s.startFS(id, o.raw)
	}
	if c == audio {
		return s.startAudio(id, flavor), nil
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
	b.creator, b.flavor = c, flavor
	return b, nil
}

// api is the methods and events of the creator's blocks.
func (c *blockCreator) api() blockAPI {
	api := blockAPI{Methods: map[string]apiMethod{}, Events: c.events}
	for _, m := range c.methods {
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
	for _, m := range c.methods {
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
	i := slices.IndexFunc(b.creator.flavors, func(f flavor) bool { return f.Flavor == b.flavor })
	return b.creator.flavors[i].UI
}

// availabilityChanged is the payload of block_availability_changed.
type availabilityChanged struct {
	BlockID      string        `json:"block_id"`
	Availability *Availability `json:"availability,omitempty"`
}

// setAvailability says why a block of a session can't take calls or
// input, nil once it can, and tells the session's clients, as Rex's
// block_availability_changed; for a block in a window the view changes
// too. GoRex's blocks are always available until a creator runs in a
// plugin: the plugin issues call it.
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
