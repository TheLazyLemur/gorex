package rexlua

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// os/exec closes the handle ResumeThread needs, so the process is resumed whole.
var procNtResumeProcess = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")

// assignToJob is replaced by a test, to refuse.
var assignToJob = windows.AssignProcessToJobObject

// start starts cmd in a job, so that stopping it stops the programs it
// started, and without a console window, but in a rex do that has a console
// shares that, all as Rex does. It is suspended until it is in the job, so
// that it can start none outside it.
func (c *command) start(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED}
	if _, err := windows.GetConsoleCP(); c.group || err != nil { // err: there is no console
		cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var status uintptr
	err := cmd.Process.WithHandle(func(h uintptr) {
		job, err := newJob(windows.Handle(h))
		if err != nil {
			// Security software can forbid jobs: the command runs all the same,
			// and stopping it leaves what it started.
			log.Printf("rex.exec: %s runs outside a job: %v", cmd.Path, err)
		}
		c.job = uintptr(job)
		status, _, _ = procNtResumeProcess.Call(h)
	})
	if err == nil && status != 0 {
		err = fmt.Errorf("resuming the process: %w", windows.NTStatus(status))
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		c.ended()
	}
	return err
}

// newJob makes a job that holds process and the programs it starts, but
// one that asks to leave it, as a server that is to outlive the command
// does. Closing the job's handle leaves its programs running.
func newJob(process windows.Handle) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("CreateJobObject: %w", err)
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	if err := assignToJob(job, process); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	return job, nil
}

// ended closes the job of a program that ended; those it left running go
// on, as on macOS and Linux.
func (c *command) ended() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.job != 0 {
		windows.CloseHandle(windows.Handle(c.job))
		c.job = 0
	}
}

// exited says whether the program has ended, though one it left running may
// still hold its output open.
func (c *command) exited() bool {
	over := true // without a handle it was waited for
	c.cmd.Process.WithHandle(func(h uintptr) {
		r, _ := windows.WaitForSingleObject(windows.Handle(h), 0)
		over = r == windows.WAIT_OBJECT_0
	})
	return over
}

// signal ends the program, with those it started when it has a job:
// Windows has no signals. Those a program that ended by itself left
// running go on, as Rex's do.
func (c *command) signal(syscall.Signal) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exited() {
		return os.ErrProcessDone
	}
	if c.job != 0 {
		return windows.TerminateJobObject(windows.Handle(c.job), 1)
	}
	return c.cmd.Process.Kill()
}
