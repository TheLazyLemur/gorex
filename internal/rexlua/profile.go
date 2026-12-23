package rexlua

import (
	"fmt"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// rex.profile.start([opts]) and rex.profile.stop(), as Rex 1.1.0-preview.3
// has them: a profile samples the line the run's Lua runs, in whatever it
// runs, until stopped. Waits for a timer, a program or a server pause it.

func init() {
	bodies["rex.profile.start"] = (*run).profileStart
	bodies["rex.profile.stop"] = (*run).profileStop
}

func (r *run) profileStart(L *lua.LState) int {
	const fn = "rex.profile.start"
	interval := 0.001
	switch opts := L.Get(1).(type) {
	case *lua.LNilType:
	case *lua.LTable:
		var unknown []string
		opts.ForEach(func(k, _ lua.LValue) {
			if name := lua.LVAsString(k); name != "interval" {
				unknown = append(unknown, name)
			}
		})
		slices.Sort(unknown)
		for _, u := range unknown {
			r.warn(r.where(L), fmt.Sprintf("%s: option %q is not supported by this version of Rex and was ignored", fn, u))
		}
		switch v := opts.RawGetString("interval").(type) {
		case *lua.LNilType:
		case lua.LNumber:
			switch {
			case !(v >= 0):
				L.RaiseError("%s: interval must be zero or more, got %v", fn, v)
			case v == 0:
				L.RaiseError("%s: interval must be greater than zero, got 0", fn)
			}
			interval = min(max(float64(v), 0.0001), 3600)
		default:
			L.RaiseError("%s: interval must be a number, got %s", fn, v.Type())
		}
	default:
		L.RaiseError("%s: options must be a table, got %s", fn, opts.Type())
	}
	if !L.StartProfile(interval) {
		L.RaiseError("%s: a profile is already running. End it with rex.profile.stop first", fn)
	}
	return 0
}

// profileStop gives the profile as a table that tostring shows as
// profileText, or nil when none runs.
func (r *run) profileStop(L *lua.LState) int {
	p := L.StopProfile()
	if p == nil {
		L.Push(lua.LNil)
		return 1
	}
	lines := L.CreateTable(len(p.Lines), 0)
	for _, l := range p.Lines {
		t := L.CreateTable(0, 3)
		t.RawSetString("source", lua.LString(l.Source))
		t.RawSetString("line", lua.LNumber(l.Line))
		t.RawSetString("samples", lua.LNumber(l.Samples))
		lines.Append(t)
	}
	funcs := L.CreateTable(len(p.Functions), 0)
	for _, f := range p.Functions {
		t := L.CreateTable(0, 5)
		t.RawSetString("name", lua.LString(f.Name))
		t.RawSetString("source", lua.LString(f.Source))
		t.RawSetString("line", lua.LNumber(f.Line))
		t.RawSetString("self", lua.LNumber(f.Self))
		t.RawSetString("total", lua.LNumber(f.Total))
		funcs.Append(t)
	}
	t := L.CreateTable(0, 6)
	t.RawSetString("duration", lua.LNumber(p.Duration))
	t.RawSetString("interval", lua.LNumber(p.Interval))
	t.RawSetString("samples", lua.LNumber(p.Samples))
	t.RawSetString("dropped", lua.LNumber(p.Dropped))
	t.RawSetString("lines", lines)
	t.RawSetString("functions", funcs)
	text := lua.LString(profileText(p))
	meta := L.NewTable()
	meta.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(text)
		return 1
	}))
	L.SetMetatable(t, meta)
	L.Push(t)
	return 1
}

// profileText is a profile as Rex prints it: a line of totals, then the
// 20 slowest lines of code.
func profileText(p *lua.Profile) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d samples in %.2f s, each for %.4g ms", p.Samples, p.Duration, p.Interval*1000)
	for i, l := range p.Lines {
		if i == 20 {
			fmt.Fprintf(&b, "\nand %d more lines", len(p.Lines)-i)
			break
		}
		fmt.Fprintf(&b, "\n%5.1f%%%9.1f ms  %s:%d", float64(l.Samples)/float64(p.Samples)*100, float64(l.Samples)*p.Interval*1000, l.Source, l.Line)
	}
	return b.String()
}
