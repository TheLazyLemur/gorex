package rex

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// x/sys's attribute-list helper passes a pointer to the value, but the
// pseudo-console attribute wants the HPCON itself; and nothing in x/sys
// wraps SetConsoleCtrlHandler.
var (
	procUpdateProcThreadAttribute = kernel32.NewProc("UpdateProcThreadAttribute")
	procSetConsoleCtrlHandler     = kernel32.NewProc("SetConsoleCtrlHandler")
)

// pty is a ConPTY pseudo console and the program started in it.
type pty struct {
	mu        sync.Mutex
	console   windows.Handle // the HPCON; 0 once closed
	hosted    *hostedConsole // what console points to when OpenConsole.exe hosts it
	process   windows.Handle // the program; 0 once waited for
	in, out   *os.File       // in: typed input for the console; out: what it shows
	processID int
}

// startPTY starts path in a new cols×rows pseudo console.
func startPTY(_, path string, argv []string, dir string, env []string, cols, rows int) (*pty, error) {
	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, fmt.Errorf("pty: %w", err)
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		windows.CloseHandle(inR)
		windows.CloseHandle(inW)
		return nil, fmt.Errorf("pty: %w", err)
	}
	var hpc windows.Handle
	var hosted *hostedConsole
	var err error
	if path := openConsolePath(); path != "" {
		if hosted, err = startOpenConsole(path, coord(cols, rows), inR, outW); err == nil {
			hpc = windows.Handle(uintptr(unsafe.Pointer(hosted)))
		} else {
			// A host that will not start leaves the terminal Windows's own.
			log.Printf("%v; using Windows's pseudo console", err)
		}
	}
	if hosted == nil {
		if err = windows.CreatePseudoConsole(coord(cols, rows), inR, outW, 0, &hpc); err != nil {
			err = fmt.Errorf("pty: CreatePseudoConsole: %w", err)
		}
	}
	// The console holds its own copies; ours would keep read from seeing EOF.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)
	if err != nil {
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
		return nil, err
	}
	p := &pty{console: hpc, hosted: hosted, in: os.NewFile(uintptr(inW), "conpty-in"), out: os.NewFile(uintptr(outR), "conpty-out")}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir, _ = os.UserHomeDir()
	}
	if err := p.spawn(path, argv, dir, env); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

// spawn starts path attached to p's console.
func (p *pty) spawn(path string, argv []string, dir string, env []string) error {
	list, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return fmt.Errorf("pty: %w", err)
	}
	defer list.Delete()
	if r, _, err := procUpdateProcThreadAttribute.Call(uintptr(unsafe.Pointer(list.List())), 0,
		windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(p.console), unsafe.Sizeof(p.console), 0, 0); r == 0 {
		return fmt.Errorf("pty: UpdateProcThreadAttribute: %w", err)
	}
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = list.List()
	// Without explicit invalid handles the program inherits the server's
	// own standard handles (its log) rather than the console's.
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = windows.InvalidHandle, windows.InvalidHandle, windows.InvalidHandle
	app, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	cmdline, err := windows.UTF16PtrFromString(commandLine(argv))
	if err != nil {
		return err
	}
	wdir, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	block := environmentBlock(env)
	// The server runs in its own process group, which ignores Ctrl-C, and
	// its children inherit that; turning Ctrl-C back on here lets a typed
	// Ctrl-C interrupt programs in the console.
	procSetConsoleCtrlHandler.Call(0, 0)
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, cmdline, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT,
		&block[0], wdir, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("pty: starting %s: %w", path, err)
	}
	windows.CloseHandle(pi.Thread)
	p.mu.Lock()
	p.process, p.processID = pi.Process, int(pi.ProcessId)
	p.mu.Unlock()
	return nil
}

// read reads what the console shows; it ends once the console is closed
// and drained.
func (p *pty) read(b []byte) (int, error) { return p.out.Read(b) }

// write types b into the console; Ctrl-C is byte 3.
func (p *pty) write(b []byte) (int, error) { return p.in.Write(b) }

// close closes the console, which ends the programs in it. A second call
// does nothing.
func (p *pty) close() error {
	p.mu.Lock()
	hpc := p.console
	p.console = 0
	p.mu.Unlock()
	if hpc == 0 {
		return nil
	}
	p.in.Close()
	// Before Windows 11 24H2, ClosePseudoConsole waits until its last output
	// has been read, and the reader may be waiting on our caller; so close it
	// elsewhere, and close out only after it so read drains what remains.
	go func() {
		if p.hosted != nil {
			p.hosted.close()
		} else {
			windows.ClosePseudoConsole(hpc)
		}
		p.out.Close()
	}()
	return nil
}

// resize sets the console's size.
func (p *pty) resize(cols, rows int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.console == 0 {
		return os.ErrClosed
	}
	if p.hosted != nil {
		return p.hosted.resize(coord(cols, rows))
	}
	return windows.ResizePseudoConsole(p.console, coord(cols, rows))
}

// pid is the program's process ID.
func (p *pty) pid() int { return p.processID }

// wait waits for the program to exit and reports how it ended.
func (p *pty) wait() (code int, why string) {
	p.mu.Lock()
	h := p.process
	p.mu.Unlock()
	if _, err := windows.WaitForSingleObject(h, windows.INFINITE); err != nil {
		return -1, err.Error()
	}
	var c uint32
	err := windows.GetExitCodeProcess(h, &c)
	// Zeroed under the lock so kill never uses the closed handle.
	p.mu.Lock()
	windows.CloseHandle(h)
	p.process = 0
	p.mu.Unlock()
	switch {
	case err != nil:
		return -1, err.Error()
	case c != 0:
		return int(c), fmt.Sprintf("exit status %d", c)
	}
	return 0, ""
}

// hangup ends the session as closing a console window does: closing the
// console ends its programs.
func (p *pty) hangup() { p.close() }

// kill terminates the program itself, not what it started.
func (p *pty) kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.process != 0 {
		windows.TerminateProcess(p.process, 1)
	}
}

// inputMode is unknown on Windows: a console has no termios.
func (p *pty) inputMode() (echo, canonical, signals bool, err error) {
	return false, false, false, errors.New("not supported on Windows")
}

// foreground is the program the shell is running, or, as Rex has it,
// the terminal's own program when it runs nothing. A batch file runs
// inside cmd.exe, so the search goes on into cmd.exe's own newest child.
func (p *pty) foreground() int {
	tree := processTree()
	var found uint32
	for at := uint32(p.processID); ; {
		child := tree.newestChild(at)
		if child == 0 {
			break
		}
		found = child
		if !strings.EqualFold(tree.name[child], "cmd.exe") {
			break
		}
		at = child
	}
	if found == 0 {
		return p.processID
	}
	return int(found)
}

// coord is a console size, each side kept within 1..32767.
func coord(cols, rows int) windows.Coord {
	return windows.Coord{X: int16(min(max(cols, 1), 0x7FFF)), Y: int16(min(max(rows, 1), 0x7FFF))}
}

// commandLine is argv as a Windows command line, its program's name as
// it was given, as in Rex, or a rawLine as it is.
func commandLine(argv []string) string {
	if line, ok := strings.CutPrefix(argv[0], rawLine); ok {
		return line
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = windows.EscapeArg(a)
	}
	return strings.Join(parts, " ")
}

// environmentBlock is env as CreateProcess takes it with
// CREATE_UNICODE_ENVIRONMENT: NUL-terminated UTF-16 entries, then a NUL.
// It is never empty.
func environmentBlock(env []string) []uint16 {
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0)
}

// loginShell returns $SHELL: a Windows account has no login shell.
func loginShell() string { return os.Getenv("SHELL") }

// shellCommand resolves cmd, or with no cmd the default shell: $SHELL
// when Windows can run it (Git Bash's /usr/bin/bash it cannot), then
// PowerShell 7, Windows PowerShell, %COMSPEC% and cmd.exe.
func shellCommand(cmd []string) (path string, argv []string, name string, err error) {
	if len(cmd) > 0 {
		path, err = exec.LookPath(cmd[0])
		if err != nil {
			return "", nil, "", err
		}
		return path, cmd, exeName(cmd[0]), nil
	}
	for _, c := range []string{os.Getenv("SHELL"), "pwsh.exe", "powershell.exe", os.Getenv("COMSPEC"), "cmd.exe"} {
		if c == "" {
			continue
		}
		if path, err = exec.LookPath(c); err != nil {
			continue
		}
		name = exeName(c)
		argv = []string{path}
		if strings.EqualFold(name, "pwsh") || strings.EqualFold(name, "powershell") {
			argv = append(argv, "-NoExit", "-Command", powershellPrompt)
		}
		return path, argv, name, nil
	}
	return "", nil, "", errors.New("rex: no shell found")
}

// powershellPrompt makes PowerShell keep its process's working directory
// at its location: cd moves only the location, and processParams reads the
// process's directory. It wraps the prompt the profile set, so the prompt
// looks the same and still sees whether the last command failed.
const powershellPrompt = `$global:GoRexSavedPrompt = ${function:prompt}; ` +
	`function global:prompt { ` +
	`$lastOK = $global:?; ` +
	`if ($PWD.Provider.Name -eq 'FileSystem') { try { [System.IO.Directory]::SetCurrentDirectory($PWD.ProviderPath) } catch {} }; ` +
	`if (-not $lastOK) { Write-Error -Message 'last command failed' -ErrorAction Ignore }; ` +
	`& $global:GoRexSavedPrompt }`

// processAlive reports whether pid is a running process this user may
// query.
func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	r, err := windows.WaitForSingleObject(h, 0)
	return err == nil && r == uint32(windows.WAIT_TIMEOUT)
}

// canEnter reports whether the server may make dir a program's working
// directory.
func canEnter(dir string) bool {
	st, err := os.Stat(dir)
	return err == nil && st.IsDir()
}

// setupCgroups is Linux's alone.
func setupCgroups() {}

// noWindow starts cmd without the console window Windows would open for a
// console program of the server's, which has no console itself.
func noWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

// ownGroup does nothing: Windows has no login shell to start.
func ownGroup(*exec.Cmd) {}
