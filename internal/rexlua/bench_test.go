package rexlua

import (
	gocontext "context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// benchHost answers every call with a small constant, so the benchmarks
// measure Lua and its bindings, not a server.
type benchHost struct{}

func (benchHost) Call(string, json.RawMessage) (json.RawMessage, error) {
	return json.RawMessage(`{"sessions":[]}`), nil
}

func (benchHost) Invoke(string, json.RawMessage, Scope) (json.RawMessage, error) {
	return nil, errors.New("not in a benchmark")
}

func (benchHost) Perform(string, json.RawMessage) error { return errors.New("not in a benchmark") }

func (benchHost) Prompt(gocontext.Context, string, Prompt, time.Duration) Answer {
	return Answer{}
}

// BenchmarkScript runs each script in testdata/bench as rex do runs one:
// a new Lua state, its top level, and the state's end. A script is one
// workload, sized to take a few milliseconds, and "empty" is what the rest
// pay for the state alone. The same files run under Rex's rex do for the
// comparison in #247.
func BenchmarkScript(b *testing.B) {
	files, err := filepath.Glob("testdata/bench/*.lua")
	if err != nil || len(files) == 0 {
		b.Fatalf("no benchmark scripts: %v", err)
	}
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(strings.TrimSuffix(filepath.Base(file), ".lua"), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s := NewScript(ScriptOptions{Source: src, Name: file, Host: benchHost{}, Err: io.Discard})
				_, err := s.Run()
				s.Close()
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
