//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// methodSchemas are a method's schemas as help.all gives them, and
// whether only a local client may call it.
type methodSchemas struct {
	Name   string `json:"name"`
	Local  bool   `json:"local"`
	Input  any    `json:"input_schema"`
	Output any    `json:"output_schema"`
}

// helpSchemas are help.all's methods and block methods; a block method
// goes by its full name, its arguments' schema as its input's.
type helpSchemas struct {
	Methods    []methodSchemas `json:"methods"`
	BlockTypes []struct {
		Methods []struct {
			Invoke Invoke `json:"invoke"`
			Args   any    `json:"args_schema"`
			Output any    `json:"output_schema"`
		} `json:"methods"`
	} `json:"block_types"`
}

func (h helpSchemas) all() []methodSchemas {
	out := h.Methods
	for _, t := range h.BlockTypes {
		for _, m := range t.Methods {
			out = append(out, methodSchemas{Name: m.Invoke.Method, Input: m.Args, Output: m.Output})
		}
	}
	return out
}

// TestParity checks GoRex's methods and block methods against those of
// the Rex running on this machine, when one is: each is one of Rex's,
// with Rex's schemas of arguments and result, descriptions aside, local
// where Rex's is.
func TestParity(t *testing.T) {
	// given
	// ... Rex's methods, from its server, and a GoRex server
	rex := rexMethods(t)
	c, _ := serve(t, testDir(t))
	defer c.Shutdown()

	// when
	// ... GoRex's help.all is asked for
	var help helpSchemas
	if err := c.Call("help.all", map[string]any{}, &help); err != nil {
		t.Fatal(err)
	}
	ours := help.all()

	// then
	// ... every method of GoRex's has Rex's name and schemas
	var diffs []string
	for _, m := range ours {
		diffs = append(diffs, methodDiff(m, rex)...)
	}
	if len(help.Methods) == 0 || len(help.BlockTypes) == 0 || len(diffs) > 0 {
		t.Errorf("%d methods, %d differ from Rex's:\n%s", len(ours), len(diffs), strings.Join(diffs, "\n"))
	}
}

// TestInputsNameRexTypes checks that a field of a method's arguments
// given the wrong type fails naming one of Rex's types, never GoRex's:
// a field of a type of GoRex's own has a rex tag naming Rex's, decodes
// itself, or is an ID, which checkIDs refuses.
func TestInputsNameRexTypes(t *testing.T) {
	// given
	// ... every method's arguments, and GoRex's package
	ours := reflect.TypeFor[method]().PkgPath()
	unmarshaler := reflect.TypeFor[json.Unmarshaler]()

	// when
	// ... the fields of a type of GoRex's own are looked at
	var leaks []string
	for name, m := range methods() {
		if m.inType == nil || m.inType.Kind() != reflect.Struct {
			continue
		}
		for _, f := range reflect.VisibleFields(m.inType) {
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			ft := f.Type
			for ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice {
				ft = ft.Elem()
			}
			if !f.IsExported() || f.Anonymous || tag == "-" || idKinds[tag] != "" || f.Tag.Get("rex") != "" ||
				ft.PkgPath() != ours || reflect.PointerTo(ft).Implements(unmarshaler) {
				continue
			}
			leaks = append(leaks, fmt.Sprintf("%s's %s, a %s", name, tag, f.Type))
		}
	}

	// then
	// ... none would name GoRex's type
	if len(leaks) > 0 {
		t.Errorf("fields with no rex tag naming Rex's type:\n%s", strings.Join(leaks, "\n"))
	}
}

// TestParityEvents checks the terminal's and the audio blocks' events,
// as block_creator.list lists them, against those of a throwaway Rex:
// the same events, each with Rex's schema, descriptions aside.
func TestParityEvents(t *testing.T) {
	// given
	// ... the events as the Rex on this machine lists them, and a GoRex server
	// A throwaway Rex, never the user's live one.
	t.Setenv("GOREX_DIR", startRex(t))
	rex := eventSchemas(t)
	t.Setenv("GOREX_DIR", testDir(t))
	c, _ := serve(t, os.Getenv("GOREX_DIR"))
	defer c.Shutdown()

	// when
	// ... GoRex lists its creators
	ours := eventSchemas(t)

	// then
	// ... GoRex's blocks send Rex's events, each with Rex's schema
	if diffs := schemaDiff("events", rex, ours); len(diffs) > 0 {
		t.Errorf("the events differ from Rex's:\n%s", strings.Join(diffs, "\n"))
	}
}

// eventSchemas returns the terminal and audio creators' events from the
// server Dial reaches, by creator and name.
func eventSchemas(t *testing.T) map[string]any {
	t.Helper()
	c, err := Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	type creator struct {
		Name string `json:"name"`
		API  struct {
			Events map[string]any `json:"events"`
		} `json:"api"`
	}
	var out struct {
		Creators []creator `json:"creators"`
	}
	if err := c.Call("block_creator.list", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
	events := map[string]any{}
	for _, name := range []string{TerminalCreator, AudioCreator} {
		i := slices.IndexFunc(out.Creators, func(cr creator) bool { return cr.Name == name })
		if i < 0 {
			t.Fatalf("no %s creator", name)
		}
		events[name] = out.Creators[i].API.Events
	}
	return events
}

// rexMethods fetches the methods of a throwaway Rex server, never the
// user's live one, and skips the test when no rex is installed.
func rexMethods(t *testing.T) map[string]methodSchemas {
	t.Helper()
	sock := socketIn(startRex(t))
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	res, err := hc.Get("http://rex/api/help")
	if err != nil {
		t.Skipf("no Rex server reachable at %s: %v", sock, err)
	}
	defer res.Body.Close()
	var help helpSchemas
	if err := json.NewDecoder(res.Body).Decode(&help); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("Rex's help: %s %v", res.Status, err)
	}
	out := map[string]methodSchemas{}
	for _, m := range help.all() {
		out[m.Name] = m
	}
	return out
}

// methodDiff lists where a method of GoRex's differs from Rex's.
func methodDiff(ours methodSchemas, rex map[string]methodSchemas) []string {
	theirs, ok := rex[ours.Name]
	if !ok {
		return []string{ours.Name + ": Rex has no such method"}
	}
	diffs := append(schemaDiff(ours.Name+" input_schema", theirs.Input, ours.Input),
		schemaDiff(ours.Name+" output_schema", theirs.Output, ours.Output)...)
	if ours.Local != theirs.Local {
		diffs = append(diffs, fmt.Sprintf("%s local: Rex has %v, GoRex %v", ours.Name, theirs.Local, ours.Local))
	}
	return diffs
}

// schemaDiff lists the paths where two schemas differ, leaving out
// descriptions, and taking lists of strings, such as required and type,
// as sets.
func schemaDiff(path string, rex, ours any) []string {
	switch r := rex.(type) {
	case map[string]any:
		o, ok := ours.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s: Rex has an object, GoRex %s", path, show(ours))}
		}
		var keys []string
		for k := range r {
			keys = append(keys, k)
		}
		for k := range o {
			if _, ok := r[k]; !ok {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		var out []string
		for _, k := range keys {
			rv, rok := r[k]
			ov, ook := o[k]
			_, rdesc := rv.(string)
			_, odesc := ov.(string)
			switch {
			case k == "description" && (rdesc || odesc):
			case !ook:
				out = append(out, fmt.Sprintf("%s.%s: Rex has %s, GoRex nothing", path, k, show(rv)))
			case !rok:
				out = append(out, fmt.Sprintf("%s.%s: GoRex has %s, Rex nothing", path, k, show(ov)))
			default:
				out = append(out, schemaDiff(path+"."+k, rv, ov)...)
			}
		}
		return out
	case []any:
		o, ok := ours.([]any)
		if !ok || len(o) != len(r) {
			return []string{fmt.Sprintf("%s: Rex has %s, GoRex %s", path, show(rex), show(ours))}
		}
		r, o = sortStrings(r), sortStrings(o)
		var out []string
		for i := range r {
			out = append(out, schemaDiff(fmt.Sprintf("%s[%d]", path, i), r[i], o[i])...)
		}
		return out
	}
	if !reflect.DeepEqual(rex, ours) {
		return []string{fmt.Sprintf("%s: Rex has %s, GoRex %s", path, show(rex), show(ours))}
	}
	return nil
}

// sortStrings sorts a copy of a list when it holds only strings.
func sortStrings(l []any) []any {
	ss := make([]string, len(l))
	for i, v := range l {
		s, ok := v.(string)
		if !ok {
			return l
		}
		ss[i] = s
	}
	slices.Sort(ss)
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func show(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}
