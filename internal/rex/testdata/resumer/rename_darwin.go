//go:build darwin

package main

import (
	"unsafe"

	"github.com/ebitengine/purego"
)

// rename overwrites the process's argument area with title and NULs, as
// a program that sets its process title does (node's process.title, pi's),
// which kern.procargs2 then shows.
func rename(title string) {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		panic(err)
	}
	var getArgc, getArgv func() uintptr
	purego.RegisterLibFunc(&getArgc, lib, "_NSGetArgc")
	purego.RegisterLibFunc(&getArgv, lib, "_NSGetArgv")
	argc := int(*(*int32)(unsafe.Pointer(getArgc())))
	argv := *(*uintptr)(unsafe.Pointer(getArgv()))
	word := func(i int) uintptr { return *(*uintptr)(unsafe.Pointer(argv + uintptr(i)*unsafe.Sizeof(argv))) }
	start, last := word(0), word(argc-1)
	end := last
	for *(*byte)(unsafe.Pointer(end)) != 0 {
		end++
	}
	area := unsafe.Slice((*byte)(unsafe.Pointer(start)), end-start+1)
	if len(title) >= len(area) {
		panic("title longer than the argument area")
	}
	clear(area)
	copy(area, title)
}
