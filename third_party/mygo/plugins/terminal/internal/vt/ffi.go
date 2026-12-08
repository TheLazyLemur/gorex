//go:build darwin || (linux && (amd64 || arm64)) || (windows && (amd64 || arm64))

package vt

import "github.com/ebitengine/purego"

// Supported reports whether the platform can load the library.
const Supported = true

// call calls a C function whose arguments are integers or pointers. Go
// pointers converted in the call, as in uintptr(unsafe.Pointer(&x)), are
// moved to the heap and kept alive until it returns (go:uintptrescapes):
// otherwise stack growth could move x while the library uses it.
//
//go:uintptrescapes
func call(fn uintptr, args ...uintptr) uintptr {
	r, _, _ := purego.SyscallN(fn, args...)
	return r
}

// callWith is call with up to three arguments, for the calls made for
// every row and cell of a frame: it passes them in buf, which the caller
// keeps on the heap, where call's own arguments are a slice made there on
// every call.
//
//go:uintptrescapes
func callWith(buf *[3]uintptr, n int, fn, a, b, c uintptr) uintptr {
	*buf = [3]uintptr{a, b, c}
	r, _, _ := purego.SyscallN(fn, buf[:n]...)
	return r
}

func registerFunc(fptr any, addr uintptr) { purego.RegisterFunc(fptr, addr) }

func newCallback(fn any) uintptr { return purego.NewCallback(fn) }
