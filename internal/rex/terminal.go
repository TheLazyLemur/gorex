//go:build darwin || linux || windows

package rex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

// blockMethod is a method a terminal block provides, called by its short
// name through block.method, or by its full name.
type blockMethod struct {
	name, description string
	args, output      *jsonschema.Schema
	run               func(s *Server, c *ctrl, b *block, args json.RawMessage) (any, error)
}

// bdef makes a block method whose arguments decode into In and whose
// result is an Out.
func bdef[In, Out any](name, description string, fn func(*Server, *ctrl, *block, In) (Out, error)) *blockMethod {
	m := &blockMethod{name: name, description: description, args: schemaOf[In](), output: schemaOf[Out]()}
	m.run = func(s *Server, c *ctrl, b *block, args json.RawMessage) (any, error) {
		var in In
		if err := decode(m.args, args, &in); err != nil {
			return nil, err
		}
		return fn(s, c, b, in)
	}
	return m
}

// terminalMethods are the terminal blocks' methods, by short name.
// shortcut: only those the app needs to type, size and name its panes; unit 4 brings the rest.
var terminalMethods = func() map[string]*blockMethod {
	out := map[string]*blockMethod{}
	for _, m := range []*blockMethod{
		bdef("write", "Type text into the terminal, as a person at its keyboard would. The call returns once the text is queued for the program.", (*Server).terminalWrite),
		bdef("resize", "Ask for a size of the terminal, in columns and rows, and of its cells in pixels.", (*Server).terminalResize),
		bdef("process", "Describe the terminal's processes: the one it started, the one in the foreground, and how its program exited.", (*Server).terminalProcess),
	} {
		out[m.name] = m
	}
	return out
}()

type writeIn struct {
	Data string `json:"data" jsonschema:"The text to type; escape sequences type keys that are not text, as \u001b[A the up arrow."`
}

type writeOut struct {
	BytesWritten int `json:"bytes_written" jsonschema:"How many bytes were queued: data's length in UTF-8."`
}

type resizeIn struct {
	Columns    uint32  `json:"columns" jsonschema:"Columns, from 1 to 65535."`
	Rows       uint32  `json:"rows" jsonschema:"Rows, from 1 to 65535."`
	CellWidth  *uint32 `json:"cell_width_px,omitempty" jsonschema:"A cell's width in pixels, from 1 to 65535, sent with cell_height_px or not at all."`
	CellHeight *uint32 `json:"cell_height_px,omitempty" jsonschema:"A cell's height in pixels, from 1 to 65535, sent with cell_width_px or not at all."`
}

type processOut struct {
	LastExit   *lastExit     `json:"last_exit" jsonschema:"How the program exited; null while it runs."`
	Child      *processDesc  `json:"child,omitempty" jsonschema:"The process the terminal started, often a shell."`
	Foreground *processDesc  `json:"foreground,omitempty" jsonschema:"The process in the foreground: the shell at its prompt, or what it runs."`
	Ancestors  []processDesc `json:"ancestors,omitempty" jsonschema:"The processes from the foreground's parent up to the child, nearest first."`
	Home       string        `json:"home,omitempty" jsonschema:"The home directory the program inherited."`
}

type lastExit struct {
	ExitCode int    `json:"exit_code" jsonschema:"The exit code, or -1 when it has none."`
	Error    string `json:"error,omitempty" jsonschema:"Why the program failed, left out when it succeeded."`
}

type processDesc struct {
	PID         int    `json:"pid" jsonschema:"The process ID."`
	UserID      int    `json:"user_id" jsonschema:"The Unix user ID it runs as; 0 on Windows."`
	User        string `json:"user,omitempty" jsonschema:"The account it runs as, when known."`
	Name        string `json:"name" jsonschema:"The executable's file name, or the system's name for the process."`
	Path        string `json:"path,omitempty" jsonschema:"The executable's absolute path, when known."`
	InvokedPath string `json:"invoked_path,omitempty" jsonschema:"The path the executable was started by, before links were followed."`
	Argv0       string `json:"argv0,omitempty" jsonschema:"The first argument, cut to 256 bytes; never the others."`
	Script      string `json:"script,omitempty" jsonschema:"The absolute path of the script an interpreter runs."`
	CWD         string `json:"cwd,omitempty" jsonschema:"The working directory, when it can be read."`
}

func (s *Server) terminalWrite(_ *ctrl, b *block, in writeIn) (writeOut, error) {
	b.input([]byte(in.Data))
	return writeOut{BytesWritten: len(in.Data)}, nil
}

// terminalResize keeps the size a client asks for, and sizes the block
// at once when the client owns it or none does; otherwise the block
// takes it when the client becomes its owner.
func (s *Server) terminalResize(c *ctrl, b *block, in resizeIn) (struct{}, error) {
	inRange := func(v uint32) bool { return v >= 1 && v <= 0xFFFF }
	switch {
	case !inRange(in.Columns) || !inRange(in.Rows):
		return struct{}{}, apiErr(CodeBadRequest, "columns and rows must be from 1 to 65535")
	case (in.CellWidth == nil) != (in.CellHeight == nil):
		return struct{}{}, apiErr(CodeBadRequest, "send cell_width_px and cell_height_px together")
	case in.CellWidth != nil && (!inRange(*in.CellWidth) || !inRange(*in.CellHeight)):
		return struct{}{}, apiErr(CodeBadRequest, "cell_width_px and cell_height_px must be from 1 to 65535")
	}
	sz := termSize{cols: int(in.Columns), rows: int(in.Rows)}
	if in.CellWidth != nil {
		sz.cellW, sz.cellH = int(*in.CellWidth), int(*in.CellHeight)
	}
	s.mu.Lock()
	if b.desired == nil {
		b.desired = map[*ctrl]termSize{}
	}
	b.desired[c] = sz
	apply := b.owner == nil || b.owner == c
	owner := ""
	if b.owner != nil {
		owner = b.owner.id
	}
	s.mu.Unlock()
	if apply {
		b.applySize(sz, owner)
	}
	return struct{}{}, nil
}

func (s *Server) terminalProcess(_ *ctrl, b *block, _ struct{}) (processOut, error) {
	b.mu.Lock()
	exited, code := b.exited, b.code
	b.mu.Unlock()
	home, _ := os.UserHomeDir()
	out := processOut{Home: home}
	if exited {
		out.LastExit = &lastExit{ExitCode: code}
		return out, nil
	}
	pid := b.p.pid()
	child := describe(pid)
	out.Child = &child
	if fg := b.p.foreground(); fg > 0 && fg != pid {
		d := describe(fg)
		out.Foreground = &d
	} else {
		out.Foreground = &child
	}
	return out, nil
}

// describe describes a process as Rex's process method does.
func describe(pid int) processDesc {
	p := inspect(pid)
	d := processDesc{PID: pid, UserID: uidOf(pid), Name: p.name, CWD: p.dir}
	if len(p.args) > 0 {
		d.Argv0 = p.args[0]
		if len(d.Argv0) > 256 {
			d.Argv0 = d.Argv0[:256]
		}
		d.Script = p.script()
	}
	return d
}

// script returns the absolute path of the script an interpreter runs:
// its first argument that is not a flag.
func (p procInfo) script() string {
	if !interpreters[strings.TrimPrefix(p.name, "-")] {
		return ""
	}
	for _, a := range p.args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if !filepath.IsAbs(a) && p.dir != "" {
			a = filepath.Join(p.dir, a)
		}
		return a
	}
	return ""
}

type blockMethodIn struct {
	SessionID string          `json:"session_id" jsonschema:"The session of the block."`
	BlockID   string          `json:"block_id" jsonschema:"The block whose method to call."`
	Method    string          `json:"method" jsonschema:"The block method's short name, as write."`
	Args      json.RawMessage `json:"args,omitempty" jsonschema:"The block method's arguments; left out, none."`
}

// blockCallIn is the arguments of a block method called by its full name.
type blockCallIn struct {
	SessionID string          `json:"session_id"`
	BlockID   string          `json:"block_id"`
	Args      json.RawMessage `json:"args,omitempty"`
}

func blockMethods() []*method {
	m := def("block.method", "Call a method of a block, returning its result.", (*Server).blockMethod).
		example(blockMethodIn{SessionID: exSession, BlockID: exBlock, Method: "write", Args: json.RawMessage(`{"data":"ls\n"}`)}, json.RawMessage(`{"bytes_written":3}`)).
		note("method is the short name, as write; help.all lists each creator's methods under block_types, with their args_schema and output_schema.",
			"A block method may also be called by its full name, as com.superlogical.terminal.write, with session_id, block_id and args. The full name names a creator: on a block another creator made, it fails with conflict.",
			"The result is the block method's own, as its output_schema says; block.method has no schema of its own for it.",
			"A missing block_id fails with bad_request, a session that does not exist with session_not_found, a block not in the session with not_found, a method the block lacks with method_not_found, and args that break the method's schema with bad_request.")
	// The result is the block method's, so block.method has no schema of
	// its own for it, as in Rex.
	m.output, m.respond = nil, ""
	m.readOnly = true
	return []*method{m}
}

func (s *Server) blockMethod(c *ctrl, in blockMethodIn) (json.RawMessage, error) {
	return s.callBlock(c, in.SessionID, in.BlockID, in.Method, in.Args)
}

// callBlockByName calls a block method by its full name.
func (s *Server) callBlockByName(c *ctrl, name string, params json.RawMessage) (any, error) {
	var in blockCallIn
	if err := decode(&jsonschema.Schema{Required: []string{"session_id", "block_id"}}, params, &in); err != nil {
		return nil, err
	}
	return s.callBlock(c, in.SessionID, in.BlockID, strings.TrimPrefix(name, TerminalCreator+"."), in.Args)
}

func (s *Server) callBlock(c *ctrl, sessionID, blockID, name string, args json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	rs, err := s.rsession(sessionID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	b := s.blocks[blockID]
	if !rs.hasBlock(blockID) || b == nil {
		s.mu.Unlock()
		return nil, apiErr(CodeNotFound, "no block %q in the session", blockID)
	}
	s.mu.Unlock()
	m := terminalMethods[name]
	if m == nil {
		return nil, apiErr(CodeMethodNotFound, "%s blocks have no method %q", TerminalCreator, name)
	}
	out, err := m.run(s, c, b, args)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// blockType is what help.all says of a creator.
type blockType struct {
	Creator string            `json:"creator"`
	Flavors []string          `json:"flavors"`
	Methods []blockMethodHelp `json:"methods"`
}

type blockMethodHelp struct {
	Name            string             `json:"name"`
	Description     string             `json:"description"`
	Invoke          Invoke             `json:"invoke"`
	ArgsSchema      *jsonschema.Schema `json:"args_schema"`
	OutputSchema    *jsonschema.Schema `json:"output_schema"`
	ValidationNotes []string           `json:"validation_notes"`
}

func blockTypes() []blockType {
	t := blockType{Creator: TerminalCreator, Flavors: []string{ShellFlavor}}
	for _, m := range terminalMethods {
		full := TerminalCreator + "." + m.name
		t.Methods = append(t.Methods, blockMethodHelp{
			Name: m.name, Description: m.description, Invoke: Invoke{full}, ArgsSchema: m.args, OutputSchema: m.output,
			ValidationNotes: []string{"Call it as " + full + " with session_id, block_id, and its own arguments under args."},
		})
	}
	slices.SortFunc(t.Methods, func(a, b blockMethodHelp) int { return strings.Compare(a.Name, b.Name) })
	return []blockType{t}
}
