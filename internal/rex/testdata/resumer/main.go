// Command resumer stands in for a coding agent in Program Resume tests:
// copied as claude or codex, it reports a command with OSC 7577, signed
// with the terminal's OSC7577_TOKEN, sets the title MARK, and waits, as
// an agent does at its prompt. It never starts a real agent.
//
// REPORT_ARGV is the command, its words parted by |, or else the
// process's own; REPORT_RAW is a report's body before its MAC, and
// REPORT_RAW2 a second report, PID and NOW in them standing for the
// process ID and the time; REPORT_MAC replaces the MAC and REPORT_BEL
// ends the report with BEL. Unless QUIET is set, it first prints its
// arguments, directory and kept variable, and the variables SHOW_VARS
// names, parted by spaces.
//
// With RENAME_TO set (macOS), it first overwrites its arguments with that
// title, as a program that renames its process does.
//
// With LONG_ARGS set to a number (Unix), it first starts itself again with
// that many long directories after --add-dir.
//
// With NO_REPORT set, it reports nothing and waits, as a program that
// never reports.
//
// With HOOK set, it runs a hook instead, as an agent runs its
// SessionStart hook: HOOK under /bin/sh, or cmd on Windows, with
// HOOK_STDIN on its stdin, and waits a moment once it has ended.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	if n, _ := strconv.Atoi(os.Getenv("LONG_ARGS")); n > 0 {
		longArgs(n)
	}
	if title := os.Getenv("RENAME_TO"); title != "" {
		rename(title)
	}
	if hook := os.Getenv("HOOK"); hook != "" {
		cmd := hookCmd(hook)
		cmd.Stdin = strings.NewReader(os.Getenv("HOOK_STDIN"))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Run()
		time.Sleep(500 * time.Millisecond)
		return
	}
	if os.Getenv("NO_REPORT") != "" {
		time.Sleep(time.Hour)
		return
	}
	argv := strings.Split(os.Getenv("REPORT_ARGV"), "|")
	if os.Getenv("REPORT_ARGV") == "" {
		argv = os.Args
	}
	if os.Getenv("QUIET") == "" {
		wd, _ := os.Getwd()
		var vars []string
		for _, k := range strings.Fields(os.Getenv("SHOW_VARS")) {
			vars = append(vars, k+"="+os.Getenv(k))
		}
		fmt.Printf("ARGV:%q CWD:%s CCD:%s VARS:%q\r\n", os.Args, wd, os.Getenv("CLAUDE_CONFIG_DIR"), vars)
	}
	var words []string
	for _, a := range argv {
		words = append(words, base64.StdEncoding.EncodeToString([]byte(a)))
	}
	body := fmt.Sprintf("pid=PID:time=NOW:argv=%s:", strings.Join(words, ","))
	if raw := os.Getenv("REPORT_RAW"); raw != "" {
		body = raw
	}
	report(body, os.Getenv("REPORT_MAC"), os.Getenv("REPORT_BEL") != "")
	if raw := os.Getenv("REPORT_RAW2"); raw != "" {
		time.Sleep(300 * time.Millisecond)
		report(raw, "", false)
	}
	time.Sleep(300 * time.Millisecond)
	fmt.Print("\x1b]2;MARK\x07")
	time.Sleep(time.Hour)
}

// report writes a report of body, signed, or with mac when given.
func report(body, mac string, bel bool) {
	body = strings.ReplaceAll(body, "PID", fmt.Sprint(os.Getpid()))
	body = strings.ReplaceAll(body, "NOW", fmt.Sprint(time.Now().Unix()))
	if mac == "" {
		mac = fmt.Sprintf("%x", sha256.Sum256([]byte(body+os.Getenv("OSC7577_TOKEN"))))
	}
	end := "\x1b\\"
	if bel {
		end = "\a"
	}
	fmt.Printf("\x1b]7577;%smac=%s%s", body, mac, end)
}
