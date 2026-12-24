package lua

import "strings"

func OpenCoroutine(L *LState) int {
	// TODO: Tie module name to contents of linit.go?
	mod := L.RegisterModule(CoroutineLibName, coFuncs)
	L.Push(mod)
	return 1
}

var coFuncs = map[string]LGFunction{
	"create":  coCreate,
	"yield":   coYield,
	"resume":  coResume,
	"running": coRunning,
	"status":  coStatus,
	"wrap":    coWrap,
}

func coCreate(L *LState) int {
	fn := L.CheckFunction(1)
	if fn.IsG {
		fn = coBuiltin(L, fn)
	}
	newthread, _ := L.NewThread()
	base := 0
	newthread.stack.Push(callFrame{
		Fn:         fn,
		Pc:         0,
		Base:       base,
		LocalBase:  base + 1,
		ReturnBase: base,
		NArgs:      0,
		NRet:       MultRet,
		Parent:     nil,
		TailCall:   0,
	})
	L.Push(newthread)
	return 1
}

// coBuiltinSource makes a Lua function that calls a Go function with its
// arguments and returns all that returns.
const coBuiltinSource = `local fn, select, unpack = ...
local function pack(...) return select("#", ...), {...} end
return function(...) local n, r = pack(fn(...)) return unpack(r, 1, n) end`

// coBuiltinName names coBuiltinSource's chunk.
const coBuiltinName = "=(coroutine body)"

// coBuiltin is fn in a Lua function, so that a Go function, even yield,
// can be a coroutine's body, as in Lua 5.1.
func coBuiltin(L *LState, fn *LFunction) *LFunction {
	chunk, err := L.Load(strings.NewReader(coBuiltinSource), coBuiltinName)
	if err != nil {
		panic(err)
	}
	L.Push(chunk)
	L.Push(fn)
	L.Push(L.NewFunction(baseSelect))
	L.Push(L.NewFunction(baseUnpack))
	L.Call(3, 1)
	wrapped := L.ToFunction(-1)
	L.Pop(1)
	return wrapped
}

func coYield(L *LState) int {
	if L.Parent != nil && L.cCalls > 0 {
		L.RaiseError("attempt to yield across metamethod/C-call boundary")
	}
	return -1
}

func coResume(L *LState) int {
	th := L.CheckThread(1)
	if L.G.CurrentThread == th {
		msg := "can not resume a running thread"
		if th.wrapped {
			L.RaiseError(msg)
			return 0
		}
		L.Push(LFalse)
		L.Push(LString(msg))
		return 2
	}
	if th.Dead {
		msg := "can not resume a dead thread"
		if th.wrapped {
			L.RaiseError(msg)
			return 0
		}
		L.Push(LFalse)
		L.Push(LString(msg))
		return 2
	}
	th.Parent = L
	L.G.CurrentThread = th
	// What ends the thread that resumes it ends it too, not what would have
	// ended the one that made it.
	th.mainLoop, th.ctx, th.done = L.mainLoop, L.ctx, L.done
	if !th.isStarted() {
		cf := th.stack.Last()
		th.currentFrame = cf
		th.SetTop(0)
		nargs := L.GetTop() - 1
		L.XMoveTo(th, nargs)
		cf.NArgs = nargs
		th.initCallFrame(cf)
		th.Panic = panicWithoutTraceback
	} else {
		nargs := L.GetTop() - 1
		L.XMoveTo(th, nargs)
		th.fitResults()
	}
	top := L.GetTop()
	threadRun(th)
	return L.GetTop() - top
}

func coRunning(L *LState) int {
	if L.G.MainThread == L {
		L.Push(LNil)
		return 1
	}
	L.Push(L.G.CurrentThread)
	return 1
}

func coStatus(L *LState) int {
	L.Push(LString(L.Status(L.CheckThread(1))))
	return 1
}

func wrapaux(L *LState) int {
	L.Insert(L.ToThread(UpvalueIndex(1)), 1)
	return coResume(L)
}

func coWrap(L *LState) int {
	coCreate(L)
	L.CheckThread(L.GetTop()).wrapped = true
	v := L.Get(L.GetTop())
	L.Pop(1)
	L.Push(L.NewClosure(wrapaux, v))
	return 1
}

//
