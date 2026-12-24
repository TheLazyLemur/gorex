# gopher-lua, GoRex's fork

github.com/yuin/gopher-lua v1.1.2 (MIT, see LICENSE), which go.mod
replaces with this directory, as Rex's own server does with its fork.
The changes make its Lua 5.1 compute, print and fail as Rex's does
(stories 94 and 95 of docs/specs/rex-parity/3-actions-lua.md);
`git log -- third_party/gopher-lua` lists them. It also has what Rex
1.1.0-preview.3 adds to Lua 5.1: `bit` (`bitlib.go`), `utf8` (`utf8lib.go`),
`table.move`, `table.pack` and `table.unpack` (`tablelib.go`),
`string.pack`, `string.unpack` and `string.packsize` (`packlib.go`) and
`buffer` (`bufferlib.go`), and the sampling profiler behind `rex.profile`
(`profile.go`, with the main loops of `vm.go` turning to `profiledLoop` only
while a profile runs);
A string pattern that would take for ever ends with its state's context
(`pattern.go`), and an error in a coroutine `LState.Resume` runs has its
traceback (`failedAt` in `vm.go` and `state.go`).
`internal/rexlua/libs_test.go` checks them against what Rex printed for
the scripts of `internal/rexlua/testdata/libs`. Upstream's tests, command,
tools and the templates `vm.go` and `state.go` were generated from are left
out: those two files are edited directly.
