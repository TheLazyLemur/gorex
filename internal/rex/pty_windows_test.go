package rex

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCtrlC checks that a typed Ctrl-C interrupts a program in a console
// even though the server runs detached, in a process group that ignores
// Ctrl-C. The test binary is the test, the server and the program, by
// GOREX_TEST_CTRLC.
func TestCtrlC(t *testing.T) {
	switch os.Getenv("GOREX_TEST_CTRLC") {
	case "server":
		ctrlCServer(t)
		return
	case "program":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		fmt.Println("ready")
		select {
		case <-sig:
			fmt.Println("interrupted")
		case <-time.After(20 * time.Second):
		}
		return
	}

	// given
	// ... the test binary started as the server is, detached
	cmd := exec.Command(os.Args[0], "-test.run=^TestCtrlC$", "-test.v")
	cmd.Env = append(os.Environ(), "GOREX_TEST_CTRLC=server")
	cmd.SysProcAttr = detached()

	// when
	// ... it types Ctrl-C into a program in its console
	out, err := cmd.CombinedOutput()

	// then
	// ... the program was interrupted
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// ctrlCServer starts the program in a pseudo console, waits for it to
// be ready, types Ctrl-C and waits for it to say it was interrupted.
func ctrlCServer(t *testing.T) {
	os.Setenv("GOREX_TEST_CTRLC", "program")
	// In the package's directory, where the test binary finds its testdata.
	wd, _ := os.Getwd()
	p, err := startPTY("", os.Args[0], []string{os.Args[0], "-test.run=^TestCtrlC$"}, wd, os.Environ(), 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	chunks := make(chan string)
	go func() {
		defer close(chunks)
		b := make([]byte, 4096)
		for {
			n, err := p.read(b)
			if n > 0 {
				chunks <- string(b[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	var output string
	waitFor := func(s string) bool {
		deadline := time.After(10 * time.Second)
		for !strings.Contains(output, s) {
			select {
			case c, ok := <-chunks:
				if !ok {
					return false
				}
				output += c
			case <-deadline:
				return false
			}
		}
		return true
	}
	if !waitFor("ready") {
		t.Fatalf("the program did not start: %q", output)
	}
	if _, err := p.write([]byte{3}); err != nil {
		t.Fatal(err)
	}
	if !waitFor("interrupted") {
		t.Fatalf("Ctrl-C did not interrupt the program: %q", output)
	}
}

// TestBrokenOpenConsoleFallsBack checks that an OpenConsole.exe beside
// the server that will not start leaves a terminal in Windows's own
// pseudo console rather than failing it.
func TestBrokenOpenConsoleFallsBack(t *testing.T) {
	// given
	// ... an OpenConsole.exe that is no program
	broken := filepath.Join(testDir(t), "OpenConsole.exe")
	if err := os.WriteFile(broken, []byte("not a program"), 0o755); err != nil {
		t.Fatal(err)
	}
	was := openConsolePath
	openConsolePath = func() string { return broken }
	t.Cleanup(func() { openConsolePath = was })

	// when
	// ... a terminal runs a program that says something
	cmd := os.Getenv("COMSPEC")
	p, err := startPTY("", cmd, []string{cmd, "/c", "echo fell back"}, testDir(t), os.Environ(), 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	// Closing the console ends a read that would wait on it for ever.
	time.AfterFunc(10*time.Second, func() { p.close() })
	var output []byte
	b := make([]byte, 4096)
	for !bytes.Contains(output, []byte("fell back")) {
		n, err := p.read(b)
		output = append(output, b[:n]...)
		if err != nil {
			break
		}
	}

	// then
	// ... it ran in Windows's pseudo console
	if p.hosted != nil || !bytes.Contains(output, []byte("fell back")) {
		t.Errorf("hosted %v, output %q", p.hosted, output)
	}
}
