package agentskill

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/tailscale/hujson"
)

// hookKind is a kind of hook setup installs: the agent event it runs on
// and the command, which also marks a handler as one setup installed,
// whichever rex wrote it.
type hookKind struct{ event, command string }

var (
	sessionStart = hookKind{"SessionStart", "rex __internal session-start"}
	promptSubmit = hookKind{"UserPromptSubmit", "rex __internal prompt-submit"}
	// hookKinds are the hooks of an agent, in Rex's order.
	hookKinds = []hookKind{sessionStart, promptSubmit}
)

// handler is a command hook handler, its fields in Rex's order.
type handler struct {
	Type          string   `json:"type"`
	Command       string   `json:"command"`
	Args          []string `json:"args,omitempty"`
	Timeout       int      `json:"timeout"`
	StatusMessage string   `json:"statusMessage,omitempty"`
}

// group is an entry of an event's array, holding handlers.
type group struct {
	Hooks []handler `json:"hooks"`
}

// handler is the handler of hook k setup installs for a. Only the
// SessionStart hook carries the session naming.
func (a *agent) handler(k hookKind, naming bool) handler {
	flag, message := "", a.promptMessage
	if k == sessionStart {
		message = a.statusMessage
		if !naming {
			flag = noNaming
		}
	}
	if runtime.GOOS == "windows" {
		// Run without a shell, as Rex's there.
		return handler{
			Type:          "command",
			Command:       "rex",
			Args:          strings.Fields(strings.TrimPrefix(k.command, "rex ") + " --agent " + a.id + flag),
			Timeout:       5,
			StatusMessage: message,
		}
	}
	return handler{
		Type:          "command",
		Command:       "/bin/sh -c '" + k.command + " --agent " + a.id + flag + " 2>/dev/null || true'",
		Timeout:       5,
		StatusMessage: message,
	}
}

// hookDoc is a hook file as read: the document, kept with its comments
// and layout, whether the file was there, and the handlers setup
// installed, by kind and their JSON pointers.
type hookDoc struct {
	path, indent string
	v            hujson.Value
	exists       bool
	owned        map[hookKind][]string
}

// readHooks reads the hook file at path, or the empty one it would be.
func readHooks(path string) (*hookDoc, error) {
	d := &hookDoc{path: path, owned: map[hookKind][]string{}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		b = []byte("{}")
	case err != nil:
		return nil, err
	default:
		d.exists = true
	}
	if d.v, err = hujson.Parse(b); err != nil {
		return nil, fmt.Errorf("%s: %v; mend the file by hand", path, err)
	}
	d.indent = indentOf(b)
	if _, ok := d.v.Value.(*hujson.Object); !ok {
		return nil, fmt.Errorf("%s: this is no JSON object; mend the file by hand", path)
	}
	// What setup would add to is refused when it is of another type, as
	// Rex refuses it: a patch would write into it.
	if _, ok := d.find("/hooks").(*hujson.Object); !ok && d.find("/hooks") != nil {
		return nil, fmt.Errorf(`%s: "hooks" is not an object; fix it or edit it by hand`, path)
	}
	for _, k := range hookKinds {
		if _, ok := d.find("/hooks/" + k.event).(*hujson.Array); !ok && d.find("/hooks/"+k.event) != nil {
			return nil, fmt.Errorf(`%s: "hooks.%s" is not an array; fix it or edit it by hand`, path, k.event)
		}
		for i := range d.array("/hooks/" + k.event) {
			g := fmt.Sprintf("/hooks/%s/%d/hooks", k.event, i)
			for j := range d.array(g) {
				p := fmt.Sprintf("%s/%d", g, j)
				if h, ok := d.handlerAt(p); ok && strings.Contains(strings.Join(append([]string{h.Command}, h.Args...), " "), k.command) {
					d.owned[k] = append(d.owned[k], p)
				}
			}
		}
	}
	return d, nil
}

// array is the elements of the array at ptr, none when it is no array.
func (d *hookDoc) array(ptr string) []hujson.ArrayElement {
	if a, ok := d.find(ptr).(*hujson.Array); ok {
		return a.Elements
	}
	return nil
}

// find is the value at ptr, or nil, as also for a null there.
func (d *hookDoc) find(ptr string) hujson.ValueTrimmed {
	v := d.v.Find(ptr)
	if v == nil {
		return nil
	}
	if l, ok := v.Value.(hujson.Literal); ok && l.Kind() == 'n' {
		return nil
	}
	return v.Value
}

// state is the state of hook k in d for a, naming the session or not.
func (d *hookDoc) state(k hookKind, a *agent, naming bool) string {
	switch {
	case len(d.owned[k]) == 0:
		return Missing
	case d.holds(k, a.handler(k, naming)):
		return Current
	}
	return Outdated
}

// handlerAt is the handler at ptr, if it is one.
func (d *hookDoc) handlerAt(ptr string) (handler, bool) {
	v := d.v.Find(ptr)
	if v == nil {
		return handler{}, false
	}
	c := v.Clone()
	c.Standardize()
	var h handler
	return h, json.Unmarshal(c.Pack(), &h) == nil
}

// holds reports whether the first handler of kind k setup installed is
// h, as Rex judges one: by its type, command, arguments and timeout alone, so that
// the words each app's agents show as the hook runs keep either app's
// setup current.
func (d *hookDoc) holds(k hookKind, h handler) bool {
	have, ok := d.handlerAt(d.owned[k][0])
	return ok && have.Type == h.Type && have.Command == h.Command && slices.Equal(have.Args, h.Args) && have.Timeout == h.Timeout
}

// install puts a's handler of kind k in place of the first one setup
// installed, or adds it in a group of its own, and returns the change.
func (d *hookDoc) install(k hookKind, a *agent, naming bool) (string, error) {
	h := a.handler(k, naming)
	g := group{Hooks: []handler{h}}
	event := "/hooks/" + k.event
	change, op := Created, map[string]any{"op": "add", "path": event + "/-", "value": g}
	switch {
	case len(d.owned[k]) > 0:
		if d.holds(k, h) {
			return Unchanged, nil
		}
		change, op = Updated, map[string]any{"op": "replace", "path": d.owned[k][0], "value": h}
	case d.find("/hooks") == nil:
		op = map[string]any{"op": "add", "path": "/hooks", "value": map[string]any{k.event: []group{g}}}
	case d.find(event) == nil:
		op = map[string]any{"op": "add", "path": event, "value": []group{g}}
	}
	return change, d.patch(op)
}

// uninstall takes away every handler setup installed, and each group,
// event and hooks that leaves empty. Those the user left empty stay.
func (d *hookDoc) uninstall() error {
	for _, k := range hookKinds {
		if len(d.owned[k]) == 0 {
			continue
		}
		var ops []any
		for i := len(d.owned[k]) - 1; i >= 0; i-- {
			ops = append(ops, map[string]any{"op": "remove", "path": d.owned[k][i]})
		}
		if err := d.patch(ops...); err != nil {
			return err
		}
		event := "/hooks/" + k.event
		ops = nil
		for i := len(d.array(event)) - 1; i >= 0; i-- {
			g := fmt.Sprintf("%s/%d/", event, i)
			had := slices.ContainsFunc(d.owned[k], func(p string) bool { return strings.HasPrefix(p, g) })
			if hs, ok := d.find(g + "hooks").(*hujson.Array); had && ok && len(hs.Elements) == 0 {
				ops = append(ops, map[string]any{"op": "remove", "path": fmt.Sprintf("%s/%d", event, i)})
			}
		}
		if err := d.patch(ops...); err != nil {
			return err
		}
		if g, ok := d.find(event).(*hujson.Array); ok && len(g.Elements) == 0 {
			if err := d.patch(map[string]any{"op": "remove", "path": event}); err != nil {
				return err
			}
		}
	}
	if h, ok := d.find("/hooks").(*hujson.Object); ok && len(h.Members) == 0 {
		return d.patch(map[string]any{"op": "remove", "path": "/hooks"})
	}
	return nil
}

func (d *hookDoc) patch(ops ...any) error {
	if len(ops) == 0 {
		return nil
	}
	b, err := marshal(ops)
	if err != nil {
		return err
	}
	return d.v.Patch(b)
}

// marshal is v as JSON, with <, > and & as they are.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimSpace(b.Bytes()), err
}

// write saves d: a file of plain JSON laid out again with the indent it
// had, one with comments formatted as HuJSON, so that the rest of the
// file reads as before.
func (d *hookDoc) write() error {
	var b []byte
	if d.v.IsStandard() {
		// Laid out afresh, with what followed it in the file kept.
		after := []byte("\n")
		if d.exists {
			after = d.v.AfterExtra
		}
		var out bytes.Buffer
		if err := json.Indent(&out, bytes.TrimSpace(d.v.Pack()), "", d.indent); err != nil {
			return err
		}
		b = append(out.Bytes(), after...)
	} else {
		d.v.Format()
		b = d.v.Pack()
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o755); err != nil {
		return err
	}
	return replaceFile(d.path, b, 0o600)
}

// indentOf is the indent of the first indented line of b, two spaces
// when none is.
func indentOf(b []byte) string {
	for _, l := range strings.Split(string(b), "\n")[1:] {
		if t := strings.TrimLeft(l, " \t"); t != l && t != "" {
			return l[:len(l)-len(t)]
		}
	}
	return "  "
}
