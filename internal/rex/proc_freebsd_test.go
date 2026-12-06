package rex

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestKinfoProcAsTheKernelGivesIt checks the offsets read from struct
// kinfo_proc against what the running kernel reports by other means: a
// wrong offset reads another field, so the values disagree.
func TestKinfoProcAsTheKernelGivesIt(t *testing.T) {
	// given
	// ... a child that has exited but not been waited for, and one on a terminal of its own
	exited := exec.Command("/usr/bin/true")
	if err := exited.Start(); err != nil {
		t.Fatal(err)
	}
	var status syscall.WaitStatus
	// WNOWAIT leaves the child a zombie once it has exited.
	if _, err := syscall.Wait4(exited.Process.Pid, &status, syscall.WNOWAIT, nil); err != nil {
		t.Fatal(err)
	}
	defer exited.Wait()
	p, err := startPTY("", "/bin/sleep", []string{"sleep", "10"}, testDir(t), nil, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	defer p.kill()
	ps, err := exec.Command("ps", "-o", "tty=", "-p", strconv.Itoa(p.pid())).Output()
	if err != nil {
		t.Fatal(err)
	}
	want := "/dev/" + strings.TrimSpace(string(ps))

	// when
	// ... each process is read
	self, zombie, tty := inspect(os.Getpid()), inspect(exited.Process.Pid), terminalOf(p.pid())

	// then
	// ... the parent, user, state and controlling terminal are the kernel's
	if self.ppid != os.Getppid() || uidOf(os.Getpid()) != os.Getuid() || self.zombie || !zombie.zombie || tty != want {
		t.Errorf("ppid %d (want %d), uid %d (want %d), zombie %v and %v, terminal %q (want %q)",
			self.ppid, os.Getppid(), uidOf(os.Getpid()), os.Getuid(), self.zombie, zombie.zombie, tty, want)
	}
}
