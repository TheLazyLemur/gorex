# gopher-lua, GoRex's fork

github.com/yuin/gopher-lua v1.1.2 (MIT, see LICENSE), which go.mod
replaces with this directory, as Rex's own server does with its fork.
The changes make its Lua 5.1 compute, print and fail as Rex's does
(stories 94 and 95 of docs/specs/rex-parity/3-actions-lua.md);
`git log -- third_party/gopher-lua` lists them. Upstream's tests, command,
tools and the templates `vm.go` and `state.go` were generated from are left
out: those two files are edited directly.
