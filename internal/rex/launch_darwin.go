//go:build darwin

package rex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// launchVars are the variables of the app's environment its server's
// job keeps: the server's directory, and the home, launchd's own but in
// tests.
var launchVars = []string{"GOREX_DIR", "HOME"}

// launchPath is the PATH Rex gives the server its app starts.
const launchPath = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

// launchLabel is the launchd label of the server listening on sock, made
// from its endpoint as Rex makes its own server's.
func launchLabel(sock string) string {
	sum := sha256.Sum256([]byte(Endpoint(sock)))
	return "dev.gorex.server." + hex.EncodeToString(sum[:])
}

// launch starts the app's server as a launchd agent of the user's, as
// Rex's app starts its server, this executable run with args. The server
// then has launchd's environment, not the app's, which is that of
// whatever opened it: a GoRex opened with open -a from a shell would
// otherwise give its terminals that shell's variables. A job a server
// that exited left is replaced; one that runs is left to answer.
func launch(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	domain := "gui/" + strconv.Itoa(os.Getuid())
	label := launchLabel(SocketPath())
	if out, err := exec.Command("launchctl", "print", domain+"/"+label).Output(); err == nil {
		if strings.Contains(string(out), "state = running") {
			return nil
		}
		exec.Command("launchctl", "bootout", domain+"/"+label).Run()
	}
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	env := map[string]string{"PATH": launchPath}
	for _, name := range launchVars {
		if v, ok := os.LookupEnv(name); ok {
			env[name] = v
		}
	}
	// The working directory is the app's, / when opened as apps are.
	wd, err := os.Getwd()
	if err != nil {
		wd = "/"
	}
	plist := filepath.Join(Dir(), label+".plist")
	if err := os.WriteFile(plist, jobPlist(label, append([]string{exe}, args...), env, wd, filepath.Join(Dir(), "server.log")), 0o600); err != nil {
		return err
	}
	defer os.Remove(plist)
	if out, err := exec.Command("launchctl", "bootstrap", domain, plist).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// jobPlist is the property list of a launchd job that runs argv once in
// dir, with env, its output appended to log.
func jobPlist(label string, argv []string, env map[string]string, dir, log string) []byte {
	var b strings.Builder
	str := func(s string) {
		b.WriteString("<string>")
		xml.EscapeText(&b, []byte(s))
		b.WriteString("</string>")
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key>`)
	str(label)
	b.WriteString("<key>ProgramArguments</key><array>")
	for _, a := range argv {
		str(a)
	}
	b.WriteString("</array><key>EnvironmentVariables</key><dict>")
	for k, v := range env {
		b.WriteString("<key>")
		xml.EscapeText(&b, []byte(k))
		b.WriteString("</key>")
		str(v)
	}
	b.WriteString("</dict><key>WorkingDirectory</key>")
	str(dir)
	b.WriteString("<key>RunAtLoad</key><true/><key>StandardOutPath</key>")
	str(log)
	b.WriteString("<key>StandardErrorPath</key>")
	str(log)
	b.WriteString("</dict></plist>\n")
	return []byte(b.String())
}
