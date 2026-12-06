//go:build darwin || freebsd || linux || windows

package rex

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// standinBin is testdata/standin, which TestMain builds: a program a
// test's terminal runs that is the same on every system, where a shell
// would differ.
var standinBin = filepath.Join(sshDir, "standin"+exeSuffix)

// standin is a command that runs standinBin with steps.
func standin(steps ...string) []string { return append([]string{standinBin}, steps...) }

// standinJSON is standin's command as a JSON array.
func standinJSON(steps ...string) string {
	words := make([]string, 0, len(steps)+1)
	for _, w := range standin(steps...) {
		words = append(words, jsonString(w))
	}
	return "[" + strings.Join(words, ",") + "]"
}

// catCmd is cat, standin's.
var catCmd = standin("cat")

// waitFile waits until a standin step has made file, 20 seconds at most.
func waitFile(file string) {
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(file); err == nil {
			return
		}
	}
}

// envWritten is the environment standin's env step wrote to file, once it
// has.
func envWritten(file string) []string {
	waitFile(file)
	b, _ := os.ReadFile(file)
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// envValue is the value of the variable name in env, or nothing.
func envValue(env []string, name string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}
