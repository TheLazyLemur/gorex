//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"gorex/internal/keys"
)

// blockMethod is a method a creator's blocks provide, called by its
// short name through block.method, or by its full name. Every block is a
// terminal so far, so it takes one.
type blockMethod struct {
	name, description string
	args, output      *jsonschema.Schema
	// rexIn is the type, package and all, that Rex decodes the arguments
	// into, when it is known; then they are decoded as Rex does.
	rexIn    string
	resolved func() (*jsonschema.Resolved, error)
	run      func(s *Server, c *ctrl, b *block, args json.RawMessage) (any, error)
}

// bdef makes a block method whose arguments decode into In and whose
// result is an Out.
func bdef[In, Out any](name, description string, fn func(*Server, *ctrl, *block, In) (Out, error)) *blockMethod {
	m := &blockMethod{name: name, description: description, args: schemaOf[In](), output: schemaOf[Out]()}
	m.resolved = sync.OnceValues(func() (*jsonschema.Resolved, error) { return lenient(m.args).Resolve(nil) })
	m.run = func(s *Server, c *ctrl, b *block, args json.RawMessage) (any, error) {
		var in In
		var err error
		if m.rexIn != "" {
			err = decodeInput(args, &in, m.rexIn, m.resolved)
		} else {
			err = decode(m.args, args, &in)
		}
		if err != nil {
			return nil, err
		}
		return fn(s, c, b, in)
	}
	return m
}

// terminalInputs are the types Rex decodes terminal methods' arguments
// into that are not the method's name in Go's case with Req after it.
var terminalInputs = map[string]string{"set_theme": "term.DefaultColors"}

// terminalMethods are the terminal blocks' methods, by short name.
var terminalMethods = sync.OnceValue(func() map[string]*blockMethod {
	out := map[string]*blockMethod{}
	for _, m := range []*blockMethod{
		bdef("write", "Type text into the terminal, as a person at its keyboard would. The call returns once the text is queued for the program.", (*Server).terminalWrite),
		bdef("resize", "Ask for a size of the terminal, in columns and rows, and of its cells in pixels.", (*Server).terminalResize),
		bdef("process", "Describe the terminal's processes: the one it started, the one in the foreground, and how its program exited.", (*Server).terminalProcess),
		bdef("format", "Give the screen and scrollback as plain text, HTML, or escape sequences.", (*Server).terminalFormat),
		bdef("blob_read", "Read a part of a result too large for one reply, as format's with max_bytes; each is kept for about five minutes.", (*Server).terminalBlobRead),
		bdef("clipboard_read", "Read text a program in the terminal copied to the clipboard; each copy is kept for about a minute, for text too large for an event.", (*Server).terminalClipboardRead),
		bdef("title", "Give the terminal's title and the process that set it.", (*Server).terminalTitle),
		bdef("pwd", "Give the working directory a program in the terminal reported last; process tells where each process is.", (*Server).terminalPwd),
		sizeMethod(),
		bdef("reset", "Bring the terminal back to how it started, its screen and scrollback cleared; the program runs on, and the size and default colours stay.", (*Server).terminalReset),
		bdef("clear", "Clear the screen and scrollback, the cursor's line kept at the top; nothing changes while a full-screen program runs.", (*Server).terminalClear),
		bdef("set_theme", "Replace the terminal's default colours; as with resize, they apply at once when the caller owns the block or no client does, else when it becomes the owner.", (*Server).terminalSetTheme),
		bdef("modes", "List the modes programs can set in the terminal, such as the alternate screen, bracketed paste and mouse reporting, each with its name, number and whether it is on.", (*Server).terminalModes),
		programStatusMethod(),
		resumeRecordsMethod(),
		bdef("download_begin", "Open a file of the terminal's machine for download, and issue a ticket for the rex.data.bytes.v1 data connection that carries its bytes. A relative path is from the working directory of the foreground process. Only regular files download.", (*Server).terminalDownload),
		bdef("upload_begin", "Reserve a place on the terminal's machine for a file to upload, as one dropped on the terminal, and issue a ticket for the rex.data.bytes.v1 data connection that carries its bytes. Once its batch has arrived, the terminal types the files' paths, as if pasted.", (*Server).terminalUpload),
		bdef("input", "Type text, pastes and key presses into the terminal in one write, so nothing else typed lands between them; a paste then enter submits whether or not the program has bracketed paste on. A part of a kind the server does not know fails the call, and nothing is sent.", (*Server).terminalInput),
		portsMethod(),
		bdef("list_dir", "List the subdirectories of a directory, and optionally its files. A relative path or ~ is resolved the way a program in the terminal would resolve it.", (*Server).terminalListDir),
		bdef("input_mode", "Tell how the terminal takes what is typed, such as whether it shows it; fails with not_found on Windows.", (*Server).terminalInputMode),
	} {
		m.rexIn = terminalInputs[m.name]
		if m.rexIn == "" {
			m.rexIn = "terminal." + goCase(m.name) + "Req"
		}
		out[m.name] = m
	}
	return out
})

// sizeMethod is size, whose desired is never null and whose times are
// date-times, as in Rex, which its Go types cannot say.
func sizeMethod() *blockMethod {
	m := bdef("size", "Give the terminal's size, its owner, and the size each client asked for last.", (*Server).terminalSize)
	d := m.output.Properties["desired"]
	d.Type, d.Types = "array", nil
	d.Items.Properties["updated_at"].Format = "date-time"
	return m
}

type writeIn struct {
	Data string `json:"data" jsonschema:"The text to type; escape sequences type keys that are not text, as \u001b[A the up arrow."`
}

type writeOut struct {
	BytesWritten int `json:"bytes_written" jsonschema:"How many bytes were queued: data's length in UTF-8."`
}

type inputIn struct {
	Parts []inputPart `json:"parts" jsonschema:"What to send, in order, each part one of text, paste or key, all in one write." rex:"[]terminal.InputPart"`
}

type inputPart struct {
	Text  *string `json:"text,omitempty" jsonschema:"Text to send as it is, as write's data, escape sequences and all."`
	Paste *string `json:"paste,omitempty" jsonschema:"Text to send as a paste: in paste markers when the program has bracketed paste on, else with each newline a carriage return; control characters that could act as commands become spaces."`
	Key   *string `json:"key,omitempty" jsonschema:"A key to press and release, written as a key binding is, as enter or ctrl+c; encoded for the program's keyboard modes, past every key binding."`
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

// terminalInput encodes every part before it sends any, so that a part
// it refuses sends nothing.
func (s *Server) terminalInput(_ *ctrl, b *block, in inputIn) (writeOut, error) {
	if len(in.Parts) == 0 {
		return writeOut{}, apiErr(CodeBadRequest, "invalid input: parts is empty, so there is nothing to send")
	}
	var data []byte
	for i, p := range in.Parts {
		var part []byte
		var err error
		switch {
		case len(slices.DeleteFunc([]*string{p.Text, p.Paste, p.Key}, func(v *string) bool { return v == nil })) > 1:
			return writeOut{}, apiErr(CodeBadRequest, "invalid input: parts[%d] has more than one of text, paste, and key, but each part must have exactly one", i)
		case p.Text != nil:
			part = []byte(*p.Text)
		case p.Paste != nil:
			payload, _ := json.Marshal(pasteEvent{Text: *p.Paste})
			part, err = b.encode("paste", payload)
		case p.Key != nil:
			part, err = b.encodePress(i, *p.Key)
		default:
			return writeOut{}, apiErr(CodeBadRequest, "invalid input: parts[%d] has none of text, paste, or key, so nothing was sent (the caller may be newer than this server)", i)
		}
		if err != nil {
			return writeOut{}, err
		}
		data = append(data, part...)
	}
	if len(data) > 0 {
		b.input(data)
	}
	return writeOut{BytesWritten: len(data)}, nil
}

// encodePress encodes the press and release of a key written as a key
// binding is, the input method's part i.
func (b *block) encodePress(i int, binding string) ([]byte, error) {
	k, err := keys.ParseEvent(binding)
	if err != nil {
		return nil, apiErr(CodeBadRequest, "invalid input: parts[%d]: key %q: %v", i, binding, err)
	}
	var out []byte
	for _, action := range []string{"press", "release"} {
		k.Action = action
		if action == "release" {
			// A key types nothing as it is let go.
			k.Text, k.ConsumedMods = "", ""
		}
		payload, _ := json.Marshal(k)
		data, err := b.encode("key", payload)
		if err != nil {
			return nil, err
		}
		out = append(out, data...)
	}
	return out, nil
}

// terminalResize keeps the size a client asks for, and sizes the block
// at once when the client owns it or none does; otherwise the block
// takes it when the client becomes its owner.
func (s *Server) terminalResize(c *ctrl, b *block, in TerminalSize) (struct{}, error) {
	sz, err := in.check()
	if err != nil {
		return struct{}{}, apiErr(CodeBadRequest, "input: validating: %v", err)
	}
	sz.at = time.Now()
	s.mu.Lock()
	who := c.principal
	c = b.actor(s, c)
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
		b.applySize(sz, owner, c.id, &who)
	}
	return struct{}{}, nil
}

func (s *Server) terminalProcess(_ *ctrl, b *block, _ struct{}) (processOut, error) {
	if b.tui != nil {
		return processOut{}, nil
	}
	b.mu.Lock()
	exited, code, why := b.exited, b.code, b.why
	b.mu.Unlock()
	out := processOut{Home: b.home()}
	if exited {
		out.LastExit = &lastExit{ExitCode: code, Error: why}
		return out, nil
	}
	child, fg, ancestors, _ := b.processes()
	out.Child, out.Foreground, out.Ancestors = &child, fg, ancestors
	return out, nil
}

// home is the home directory the program inherited: its options' HOME,
// as in Rex, or the server's.
func (b *block) home() string {
	if h := b.opts.Env["HOME"]; h != nil {
		return *h
	}
	home, _ := os.UserHomeDir()
	return home
}

// processes describes the terminal's program, the process in its
// foreground, the program itself when it cannot tell, and the processes
// from the foreground's parent up to the program.
//
// A foreground that has exited, reaped or not, as when a program ends
// before its shell takes the terminal back or the first command of a
// pipeline before the rest, is none, as Rex has it; gone reports it.
func (b *block) processes() (child processDesc, fg *processDesc, ancestors []processDesc, gone bool) {
	pid := b.p.pid()
	child = describe(pid)
	fgPID := b.p.foreground()
	if fgPID <= 0 || fgPID == pid {
		return child, &child, nil, false
	}
	if !processAlive(fgPID) || inspect(fgPID).zombie {
		return child, nil, nil, true
	}
	d := describe(fgPID)
	for up := inspect(fgPID).ppid; up > 1 && len(ancestors) < 64; up = inspect(up).ppid {
		if up == pid {
			ancestors = append(ancestors, child)
			break
		}
		ancestors = append(ancestors, describe(up))
	}
	return child, &d, ancestors, false
}

// check checks a size and returns it as the server keeps it.
func (in TerminalSize) check() (termSize, error) {
	inRange := func(v uint32) bool { return v >= 1 && v <= 0xFFFF }
	switch {
	case !inRange(in.Columns):
		return termSize{}, errors.New("columns must be between 1 and 65535")
	case !inRange(in.Rows):
		return termSize{}, errors.New("rows must be between 1 and 65535")
	case (in.CellWidth == nil) != (in.CellHeight == nil):
		return termSize{}, errors.New("cell_width_px and cell_height_px must be provided together")
	case in.CellWidth != nil && (!inRange(*in.CellWidth) || !inRange(*in.CellHeight)):
		return termSize{}, errors.New("cell_width_px and cell_height_px must be between 1 and 65535")
	}
	sz := termSize{cols: int(in.Columns), rows: int(in.Rows)}
	if in.CellWidth != nil {
		sz.cellW, sz.cellH = int(*in.CellWidth), int(*in.CellHeight)
	}
	return sz, nil
}

// describe describes a process as Rex's process method does.
func describe(pid int) processDesc {
	p := inspect(pid)
	d := processDesc{PID: pid, UserID: uidOf(pid), User: p.user, Name: p.name, Path: p.path, InvokedPath: p.invoked, CWD: p.dir}
	if runtime.GOOS != "windows" {
		d.User = userName(d.UserID)
	}
	if len(p.args) > 0 {
		d.Argv0 = p.args[0]
		if len(d.Argv0) > 256 {
			d.Argv0 = d.Argv0[:256]
		}
		d.Script = p.script()
	}
	return d
}

// userNames are the accounts' names by user ID, as looked up.
var userNames sync.Map

// userName returns the name of a user's account, empty when unknown.
func userName(uid int) string {
	if v, ok := userNames.Load(uid); ok {
		return v.(string)
	}
	name := ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	}
	userNames.Store(uid, name)
	return name
}

// script returns the absolute path of the script an interpreter runs:
// its first argument that is not a flag.
func (p procInfo) script() string {
	if !interpreters[exeName(strings.TrimPrefix(p.name, "-"))] {
		return ""
	}
	for _, a := range p.args[1:] {
		if a == "-c" || a == "-e" {
			return "" // the program is in the arguments, not a file
		}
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
	// As Rex, a missing method is one of no name, which the block lacks,
	// and a missing session_id names no session, which it looks for once
	// it has a block_id.
	return []*method{m.optional("method", "session_id")}
}

func (s *Server) blockMethod(c *ctrl, in blockMethodIn) (json.RawMessage, error) {
	return s.callBlock(c, in.SessionID, in.BlockID, nil, in.Method, in.Args)
}

// callBlockByName calls a block method by its full name.
func (s *Server) callBlockByName(c *ctrl, name string, params json.RawMessage) (any, error) {
	var in blockCallIn
	if err := decode(&jsonschema.Schema{Required: []string{"block_id"}}, params, &in); err != nil {
		return nil, err
	}
	cr, short := s.creatorCalled(name)
	return s.callBlock(c, in.SessionID, in.BlockID, cr, short, in.Args)
}

// callBlock calls a block's method by its short name; a creator named
// in the method's full name must be the block's.
func (s *Server) callBlock(c *ctrl, sessionID, blockID string, cr *blockCreator, name string, args json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	rs, err := s.rsession(sessionID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	b := s.blocks[blockID]
	if !rs.hasBlock(blockID) || b == nil {
		s.mu.Unlock()
		return nil, apiErr(CodeNotFound, "block not found: %s", quotedID("block", blockID))
	}
	if b.plug != nil && b.plug.settled != nil {
		settled := b.plug.settled // it is being restored, for 30 s at most
		s.mu.Unlock()
		<-settled
		return s.callBlock(c, sessionID, blockID, cr, name, args)
	}
	a, is := b.availability, b.creator
	if b.plug != nil {
		is = b.plug.creator
	}
	m, ui := b.method(is, name)
	s.mu.Unlock()
	// The terminal of a terminal UI is the server's, and answers whatever its
	// program does; and what the block lacks it lacks then too, as in Rex.
	if a != nil && !ui && (m != nil || b.tui == nil) {
		return nil, a.refusal(blockID)
	}
	if cr != nil && cr.name != is.name {
		return nil, apiErr(CodeConflict, "block %s is not a %s block", blockID, cr.name)
	}
	if b.far != nil {
		return s.callFar(c, sessionID, b, name, args)
	}
	if m == nil {
		return nil, apiErr(CodeMethodNotFound, "method not found: %q", name)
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
