package rexlua

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// hashInput is what Rex 1.1.0-preview.2 hashes of a load
// (internal/config.hashInput): the configuration file's layer of the
// keymap, and the actions it defines. Its fields are named and ordered
// as Rex's, which have no JSON tags.
type hashInput struct {
	Layer struct {
		Name         string
		Scope        uint8
		Origin       uint8
		Platform     string
		Silent       bool
		Entries      []hashEntry
		Removals     []hashRemoval
		Diagnostics  []Diagnostic
		Modes        []hashMode
		ScriptAction string
	}
	Actions []Action
}

type hashSource struct {
	File string
	Line int
}

// hashEntry is a binding: its first key, the rest of a sequence, and,
// for one to a Lua function, no action but Script.
type hashEntry struct {
	Key    string
	Rest   []string
	Action string
	Args   json.RawMessage
	Script bool
	Source hashSource
	Mode   string
}

type hashRemoval struct {
	Key    string
	Rest   []string
	Action string
	Source hashSource
	Mode   string
}

type hashMode struct {
	Name      string
	Exclusive bool
	Source    hashSource
}

// KeymapHash is Rex's hash of the keymap c loaded, with diags, the
// diagnostics of a load: a load that produces the same keymap has the
// same hash, whatever else the file or the modules it required say. It is
// the SHA-256 of hashInput as Go's encoding/json writes it, newline and
// all, or, as Rex's, 32 random bytes for arguments nested deeper than
// encoding/json goes.
func (c *Config) KeymapHash(diags []Diagnostic) string {
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(c.hashInput(diags)); err != nil {
		b := make([]byte, sha256.Size)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hashInput is what KeymapHash hashes.
func (c *Config) hashInput(diags []Diagnostic) hashInput {
	var in hashInput
	l := &in.Layer
	l.Name, l.Scope = filepath.Base(c.Path), 1
	for _, b := range c.Bindings {
		key, rest := splitKeys(b.Keys)
		e := hashEntry{Key: key, Rest: rest, Action: b.Action, Args: b.Args, Source: hashSourceOf(b.Source), Mode: b.Mode}
		if b.Action == Forward {
			e.Action, e.Script = "", true
		}
		l.Entries = append(l.Entries, e)
	}
	for _, r := range c.Removals {
		key, rest := splitKeys(r.Keys)
		l.Removals = append(l.Removals, hashRemoval{Key: key, Rest: rest, Action: r.Action, Source: hashSourceOf(r.Source), Mode: r.Mode})
	}
	if len(diags) > 0 {
		l.Diagnostics = diags
	}
	for _, m := range c.Modes {
		l.Modes = append(l.Modes, hashMode{Name: m.Name, Exclusive: m.Exclusive, Source: hashSourceOf(m.Source)})
	}
	// A file that stopped leaves neither its actions nor any Lua to run
	// later: an action, a function bound to a key or a timer.
	if !c.Failed {
		in.Actions = c.Actions
		if c.Lua != nil {
			l.ScriptAction = Forward
		}
	}
	return in
}

// splitKeys is a binding's keys as Rex keeps them: the first, and the
// rest of a sequence, nil for one key. A removal of a whole mode has no
// keys, which Rex spells as its zero key, "unidentified".
func splitKeys(keys []string) (string, []string) {
	if len(keys) == 0 {
		return "unidentified", nil
	}
	if len(keys) == 1 {
		return keys[0], nil
	}
	return keys[0], keys[1:]
}

// hashSourceOf is a source, as init.lua:3, as Rex keeps it.
func hashSourceOf(source string) hashSource {
	if source == "" {
		return hashSource{}
	}
	i := strings.LastIndexByte(source, ':')
	if i < 0 {
		panic(fmt.Sprintf("rexlua: source %q is not file:line", source))
	}
	line, err := strconv.Atoi(source[i+1:])
	if err != nil {
		panic(fmt.Sprintf("rexlua: source %q is not file:line", source))
	}
	return hashSource{File: source[:i], Line: line}
}
