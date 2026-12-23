package lua

import (
	"cmp"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// A profile samples the line the state's Lua runs, in any of its threads,
// about once an interval, as Rex's fork of gopher-lua does for
// rex.profile. While none runs the main loops are the ones without it:
// a loop turns to profiledLoop as it starts, or after a Go function it
// calls has started a profile.

// profileLimit is how many lines, and how many functions, a profile keeps,
// as Rex's; a sample of a line past them is dropped.
const profileLimit = 4096

// profileNameLimit is how many bytes of a name or a source a profile keeps.
const profileNameLimit = 256

// Profile is what a profile found: its samples, each standing for
// Interval seconds, by line and by function, slowest first.
type Profile struct {
	Duration, Interval float64
	Samples, Dropped   int64
	Lines              []ProfileLine
	Functions          []ProfileFunction
}

type ProfileLine struct {
	Source  string
	Line    int
	Samples int64
}

// ProfileFunction is a Lua function's samples: Self those taken in it,
// Total those taken in it or in what it called.
type ProfileFunction struct {
	Name, Source string
	Line         int
	Self, Total  int64
}

type profileLineKey struct {
	source string
	line   int
}

type profileFuncKey struct {
	name, source string
	line         int
}

type profiler struct {
	interval float64
	start    time.Time
	// due counts the samples the timer took since the loop last looked,
	// and flag tells the loop there are some. live is how many loops run
	// Lua since the wait under way began, if one is: the timer takes
	// samples only while it is above zero.
	due  atomic.Int64
	flag atomic.Bool
	live atomic.Int32

	mu      sync.Mutex
	timer   *time.Timer
	next    time.Time
	stopped bool

	// The rest is the loop's alone.
	samples, dropped int64
	lines            map[profileLineKey]int64
	funcs            map[profileFuncKey]*ProfileFunction
	seen             []profileFuncKey
}

// StartProfile starts a profile of all the Lua the state runs, a sample
// about every interval seconds, at random; false when one runs already.
func (ls *LState) StartProfile(interval float64) bool {
	if ls.G.profile != nil {
		return false
	}
	p := &profiler{interval: interval, start: time.Now(), lines: map[profileLineKey]int64{}, funcs: map[profileFuncKey]*ProfileFunction{}}
	p.mu.Lock()
	gap := p.gap()
	p.next = p.start.Add(gap)
	p.timer = time.AfterFunc(gap, p.fire)
	p.mu.Unlock()
	ls.G.profile = p
	return true
}

// StopProfile ends the profile and returns it, nil when none runs.
func (ls *LState) StopProfile() *Profile {
	p := ls.G.profile
	if p == nil {
		return nil
	}
	ls.G.profile = nil
	p.close()
	return p.result()
}

// PauseProfile stops the profile's samples while the Go function that
// calls it waits, until the function it returns is called. Lua that runs
// meanwhile, as a callback, is still sampled.
func (ls *LState) PauseProfile() (resume func()) {
	p := ls.G.profile
	if p == nil {
		return func() {}
	}
	// Every loop below the wait waits with it, as those of a pcall or a
	// coroutine that sleeps.
	n := p.live.Swap(0)
	return func() { p.live.Add(n) }
}

func (p *profiler) close() {
	p.mu.Lock()
	p.stopped = true
	p.timer.Stop()
	p.mu.Unlock()
}

// gap is the time to the next sample: the interval on average.
func (p *profiler) gap() time.Duration {
	return time.Duration(p.interval * (0.5 + rand.Float64()) * float64(time.Second))
}

// fire is the timer's: it counts each sample due by now, as a late timer
// still owes them, and sets the next.
func (p *profiler) fire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	now := time.Now()
	for !p.next.After(now) {
		if p.live.Load() > 0 {
			p.due.Add(1)
			p.flag.Store(true)
		}
		p.next = p.next.Add(p.gap())
	}
	p.timer.Reset(p.next.Sub(now))
}

func (p *profiler) enter() {
	if p != nil {
		p.live.Add(1)
	}
}

func (p *profiler) leave() {
	if p != nil {
		p.live.Add(-1)
	}
}

// check records the samples due at the instruction L ran last.
func (p *profiler) check(L *LState) {
	p.flag.Store(false)
	n := p.due.Swap(0)
	if n == 0 || L.G.profile != p {
		return
	}
	p.samples += n
	cf := L.currentFrame
	line := profileLineKey{truncateProfileName(cf.Fn.Proto.SourceName), cf.Fn.Proto.DbgSourcePositions[max(cf.Pc-1, 0)]}
	if _, ok := p.lines[line]; ok || len(p.lines) < profileLimit {
		p.lines[line] += n
	} else {
		p.dropped += n
	}
	// Each Lua function on the stack, through the threads that resumed
	// this one, once however often it recurses; the first is the one
	// running.
	p.seen = p.seen[:0]
	for t := L; t != nil; t = t.Parent {
		for fr := t.currentFrame; fr != nil; fr = fr.Parent {
			if fr.Fn.IsG {
				continue
			}
			key := profileFuncKey{truncateProfileName(t.rawFrameFuncName(fr)), truncateProfileName(fr.Fn.Proto.SourceName), fr.Fn.Proto.LineDefined}
			if slices.Contains(p.seen, key) {
				continue
			}
			p.seen = append(p.seen, key)
			f := p.funcs[key]
			if f == nil {
				if len(p.funcs) >= profileLimit {
					continue
				}
				f = &ProfileFunction{Name: key.name, Source: key.source, Line: key.line}
				p.funcs[key] = f
			}
			if len(p.seen) == 1 {
				f.Self += n
			}
			f.Total += n
		}
	}
}

func (p *profiler) result() *Profile {
	r := &Profile{Duration: time.Since(p.start).Seconds(), Interval: p.interval, Samples: p.samples, Dropped: p.dropped}
	for k, n := range p.lines {
		r.Lines = append(r.Lines, ProfileLine{Source: k.source, Line: k.line, Samples: n})
	}
	slices.SortFunc(r.Lines, func(a, b ProfileLine) int {
		return cmp.Or(cmp.Compare(b.Samples, a.Samples), strings.Compare(a.Source, b.Source), cmp.Compare(a.Line, b.Line))
	})
	for _, f := range p.funcs {
		r.Functions = append(r.Functions, *f)
	}
	slices.SortFunc(r.Functions, func(a, b ProfileFunction) int {
		return cmp.Or(cmp.Compare(b.Self, a.Self), cmp.Compare(b.Total, a.Total), strings.Compare(a.Source, b.Source),
			cmp.Compare(a.Line, b.Line), strings.Compare(a.Name, b.Name))
	})
	return r
}

// truncateProfileName cuts s to profileNameLimit bytes, at a character.
func truncateProfileName(s string) string {
	if len(s) <= profileNameLimit {
		return s
	}
	i := profileNameLimit
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}
