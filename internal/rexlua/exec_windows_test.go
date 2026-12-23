package rexlua

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A command Windows will not resume is ended, not left suspended, and its
// start fails.
func TestCommandNotResumedIsEnded(t *testing.T) {
	// given
	// ... a Windows whose resuming answers with a failure, as this
	// ... process's ID is not the 0 of success
	resume := procNtResumeProcess
	procNtResumeProcess = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentProcessId")
	t.Cleanup(func() { procNtResumeProcess = resume })
	c, cmd := &command{}, exec.Command("cmd.exe", "/c", "exit")

	// when
	// ... a command starts
	err := c.start(cmd)

	// then
	// ... it says so, the process has ended and its job is closed
	if err == nil || !strings.Contains(err.Error(), "resuming the process") {
		t.Errorf("start: %v", err)
	}
	if cmd.ProcessState == nil {
		t.Error("the process was not waited for")
	}
	if c.job != 0 {
		t.Error("its job is still open")
	}
}

// A command Windows lets into no job runs all the same, the refusal is
// logged, and its timeout still stops it.
func TestCommandOutsideAJob(t *testing.T) {
	// given
	// ... a Windows that refuses to put a program in a job
	assign := assignToJob
	assignToJob = func(windows.Handle, windows.Handle) error { return errors.New("refused") }
	t.Cleanup(func() { assignToJob = assign })
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ping := filepath.Join(os.Getenv("SystemRoot"), "System32", "ping.exe")
	src := fmt.Sprintf(`return rex.exec({%q, "-n", "30", "127.0.0.1"}, { timeout = 2 })`, ping)
	s := NewScript(ScriptOptions{Source: []byte(src), Name: "-e", Dir: t.TempDir(), Host: benchHost{}, Err: io.Discard})
	defer s.Close()

	// when
	// ... a script runs one for longer than its timeout
	began := time.Now()
	res, err := s.Run()
	if err != nil {
		t.Fatal(err)
	}

	// then
	// ... it ran, was stopped at the timeout, and the log says why it had no job
	var got struct {
		Stdout   string `json:"stdout"`
		TimedOut bool   `json:"timed_out"`
	}
	if err := json.Unmarshal(res, &got); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); !got.TimedOut || !strings.Contains(got.Stdout, "127.0.0.1") || took > 10*time.Second {
		t.Errorf("after %v: %s", took, res)
	}
	if !strings.Contains(logged.String(), "ping.exe runs outside a job") {
		t.Errorf("the log: %s", &logged)
	}
}
