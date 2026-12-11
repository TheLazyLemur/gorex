package rex

import (
	"path/filepath"
	"regexp"
	"strings"
)

// procInfo is what inspect finds of a process, each field zero when it
// cannot be read: path is the executable with links followed, invoked the
// path it was started by, and zombie marks one that has exited, or is
// exiting, and is not yet reaped.
type procInfo struct {
	name          string
	args, env     []string
	dir           string
	path, invoked string
	user          string // the account, where the system says it alone
	ppid          int
	zombie        bool
}

// interpreters run a script named by an argument, which names the
// program better than they do.
var interpreters = map[string]bool{
	"node": true, "bun": true, "deno": true, "python": true, "python3": true,
	"ruby": true, "perl": true, "php": true, "sh": true, "bash": true, "dash": true,
}

// versionName is a process name that is a version, such as 2.1.325: Claude
// Code's file is named by its version, which names no program.
var versionName = regexp.MustCompile(`^\d+(\.\d+)+$`)

// exeName is path's last element without a trailing .exe, in any case.
func exeName(path string) string {
	base := filepath.Base(path)
	if ext := filepath.Ext(base); strings.EqualFold(ext, ".exe") {
		return base[:len(base)-len(ext)]
	}
	return base
}

// programName is the name the process is best known by, without the
// .exe a Windows program's name ends with.
func (p procInfo) programName() string {
	name := exeName(strings.TrimPrefix(p.name, "-"))
	if len(p.args) > 0 {
		arg0 := strings.TrimPrefix(filepath.Base(p.args[0]), "-")
		if strings.HasSuffix(strings.ToLower(arg0), ".exe") {
			arg0 = arg0[:len(arg0)-len(".exe")]
		}
		// The kernel cuts a process's name short (macOS at 16 bytes), so a
		// longer argv[0] that starts with it is the whole name; a version
		// is no name, and argv[0] is the program's.
		if arg0 != "" && (versionName.MatchString(name) || len(arg0) > len(name) && strings.HasPrefix(arg0, name)) {
			name = arg0
		}
	}
	if !interpreters[name] || len(p.args) < 2 {
		return name
	}
	for _, a := range p.args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		// Only an installed tool's script names it: not a script run by
		// hand, such as node demo/snake.mjs.
		slashed := strings.ReplaceAll(a, `\`, "/")
		if !strings.Contains(slashed, "/bin/") && !strings.Contains(slashed, "node_modules") {
			break
		}
		script := filepath.Base(slashed)
		for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".py", ".rb"} {
			if strings.HasSuffix(script, ext) {
				script = strings.TrimSuffix(script, ext)
				break
			}
		}
		return strings.TrimSuffix(script, "-cli")
	}
	return name
}
