package rex

import (
	"encoding/binary"
	"os/exec"
	"slices"
	"testing"
)

// TestExitingProcess checks that a process the kernel is taking down,
// not yet a zombie but its path, arguments and directory gone, counts as
// exited, as a zombie does: process_changed would otherwise name a
// foreground that has ended, which Rex's never does.
func TestExitingProcess(t *testing.T) {
	// given
	// ... short-lived processes
	var cmds []*exec.Cmd
	for range 20 {
		cmd := exec.Command("/bin/sleep", "0.1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
	}

	// when
	// ... each is looked at from its start until it has ended
	var seen []procInfo
	for _, cmd := range cmds {
		seen = append(seen, untilEnded(cmd.Process.Pid)...)
		cmd.Wait()
	}

	// then
	// ... each look either found the process whole or counted it exited
	if len(seen) == 0 || slices.ContainsFunc(seen, func(p procInfo) bool { return !p.zombie && p.path == "" }) {
		t.Errorf("a live process with no path among %d looks", len(seen))
	}
}

// untilEnded looks at a process from when it has its path, once it has
// started its program, until it is a zombie or gone.
func untilEnded(pid int) []procInfo {
	var seen []procInfo
	for p := inspect(pid); p.name != "" && !p.zombie; p = inspect(pid) {
		if p.path != "" || len(seen) > 0 {
			seen = append(seen, p)
		}
	}
	return seen
}

// TestParseProcargsRenamed checks that the environment of a process that
// renamed itself, which left its arguments a title and NULs, is still
// read, and that its arguments are the title alone, as for a program
// that renames itself, such as pi.
func TestParseProcargsRenamed(t *testing.T) {
	for name, argc := range map[string]uint32{"one argument": 1, "three arguments": 3} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... kern.procargs2 of a process whose arguments were overwritten with "pi" and NULs, then its environment
			b := binary.LittleEndian.AppendUint32(nil, argc)
			b = append(b, "/usr/bin/node\x00\x00\x00pi\x00\x00\x00\x00\x00\x00\x00\x00\x00PATH=/usr/bin\x00HOME=/h\x00\x00"...)

			// when
			// ... it is read
			exe, args, env := parseProcargs(b)

			// then
			// ... the executable and the title are found, and the environment follows the padding
			if exe != "/usr/bin/node" || !slices.Equal(args, []string{"pi"}) || !slices.Equal(env, []string{"PATH=/usr/bin", "HOME=/h"}) {
				t.Errorf("read %q %q %q", exe, args, env)
			}
		})
	}
}

// procargs is kern.procargs2 as the kernel lays it out: argc, the
// executable's path, padding NULs, the arguments, then the environment.
func procargs(argc uint32, tail string) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, argc), tail...)
}

// TestParseProcargsOrdinary checks that, for a process that has not
// renamed itself, the arguments are exactly its first argc strings and
// the environment is everything after them, however the path is padded.
func TestParseProcargsOrdinary(t *testing.T) {
	for name, pad := range map[string]string{"no padding": "", "padded": "\x00\x00\x00\x00"} {
		t.Run(name, func(t *testing.T) {
			// given
			// ... a process with a blank argument in the middle, and an environment
			b := procargs(3, "/bin/x\x00"+pad+"x\x00\x00a=b\x00A=1\x00B=2\x00\x00")

			// when
			// ... it is read
			exe, args, env := parseProcargs(b)

			// then
			// ... no environment entry is an argument, and no argument an entry
			if exe != "/bin/x" || !slices.Equal(args, []string{"x", "", "a=b"}) || !slices.Equal(env, []string{"A=1", "B=2"}) {
				t.Errorf("read %q %q %q", exe, args, env)
			}
		})
	}
}

// FuzzParseProcargs checks that no buffer a process can leave in its
// arguments, truncated or hostile, panics the parse, or yields more
// arguments than argc.
func FuzzParseProcargs(f *testing.F) {
	for _, tail := range []string{"", "/bin/x", "/bin/x\x00", "/bin/x\x00\x00\x00", "/bin/x\x00x\x00A=1\x00", "\x00\x00\x00\x00"} {
		for _, argc := range []uint32{0, 1, 3, 1 << 31, 1<<32 - 1} {
			f.Add(binary.LittleEndian.AppendUint32(nil, argc), tail)
		}
	}
	f.Add([]byte{}, "")
	f.Add([]byte{1, 0}, "")
	f.Fuzz(func(t *testing.T, head []byte, tail string) {
		// given
		// ... any bytes, as argc and what follows
		b := append(head, tail...)

		// when
		// ... they are read
		_, args, _ := parseProcargs(b)

		// then
		// ... it returns, with no more arguments than argc says
		if len(b) >= 4 && uint64(len(args)) > uint64(binary.LittleEndian.Uint32(b)) {
			t.Errorf("%d arguments for argc %d", len(args), binary.LittleEndian.Uint32(b))
		}
	})
}
