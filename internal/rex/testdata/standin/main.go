// Command standin stands in for the shell commands a test's terminal
// runs, the same program on every system, where a shell would differ. It
// does its arguments' steps in turn, each a word and its argument, if it
// takes one. With STANDIN_STEPS set, it does that variable's steps, words
// between spaces, whatever its arguments, so that it can stand in for a
// program whose arguments are not the test's to choose:
//
//	cd DIR          changes its directory to DIR
//	pwd             writes its directory
//	print TEXT      writes TEXT
//	eprint TEXT     writes TEXT to its standard error
//	hex HEX         writes the bytes HEX spells, two hexadecimal digits a
//	                byte, so that a command line typed into any shell can
//	                write control characters
//	seq N WIDTH     writes the numbers 1 to N, each a line, with zeros
//	                before them to WIDTH digits
//	lines N TEXT    writes TEXT and each number from 1 to N, a line each
//	repeat N TEXT   writes TEXT N times
//	sleep SECONDS   waits
//	cat             copies its input to its output until the input ends
//	files FILE...   copies each file its other arguments name to its output
//	self            writes the path of the file it runs from
//	args FILE       writes the arguments it was started with to FILE, a
//	                line each
//	catv            cat, showing control characters as cat -v does
//	discard         reads its input for ever, past its ends, and drops it;
//	                the keys that interrupt, quit or suspend a program do
//	                nothing, and interrupting keeps what was typed
//	raw             puts its terminal in raw mode, without echo
//	noecho          turns its terminal's echo off, as stty -echo does
//	readline        reads its input up to the end of a line
//	titles          sets its terminal's title to each line it reads, until
//	                its input ends
//	printenv NAME   writes the variable NAME's value, or unset
//	env FILE        writes its environment to FILE, a line a variable, sorted
//	touch FILE      makes FILE, empty
//	write FILE B64  makes FILE, holding what the base64 B64 decodes to
//	start FILE SECONDS
//	                starts a program that shares its output and sleeps
//	                SECONDS, and writes the program's PID to FILE
//	startaway FILE SECONDS
//	                start, with the program in a session of its own, or on
//	                Windows out of this one's job
//	run PROGRAM ARG...
//	                runs a program with the rest of its arguments, in its
//	                terminal, and ends as it does
//	window FILE     writes to FILE whether it has a console window: window
//	                or none
//	exit N          ends with status N
//	kill            kills itself, as SIGKILL does
//	term            sends itself SIGTERM, or, where there are no signals,
//	                kills itself
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

func main() {
	steps := os.Args[1:]
	if s := os.Getenv("STANDIN_STEPS"); s != "" {
		steps = strings.Fields(s)
	}
	next := func() string {
		if len(steps) == 0 {
			fmt.Fprintln(os.Stderr, "standin: a step lacks its argument")
			os.Exit(2)
		}
		w := steps[0]
		steps = steps[1:]
		return w
	}
	number := func() float64 {
		n, err := strconv.ParseFloat(next(), 64)
		if err != nil {
			fmt.Fprintln(os.Stderr, "standin:", err)
			os.Exit(2)
		}
		return n
	}
	for len(steps) > 0 {
		switch step := next(); step {
		case "cd":
			if err := os.Chdir(next()); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "print":
			os.Stdout.WriteString(next())
		case "eprint":
			os.Stderr.WriteString(next())
		case "hex":
			b, err := hex.DecodeString(next())
			if err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(2)
			}
			os.Stdout.Write(b)
		case "seq":
			n, width := int(number()), int(number())
			var b strings.Builder
			for i := 1; i <= n; i++ {
				fmt.Fprintf(&b, "%0*d\n", width, i)
			}
			os.Stdout.WriteString(b.String())
		case "lines":
			n, text := int(number()), next()
			var b strings.Builder
			for i := 1; i <= n; i++ {
				fmt.Fprintf(&b, "%s%d\n", text, i)
			}
			os.Stdout.WriteString(b.String())
		case "pwd":
			dir, _ := os.Getwd()
			os.Stdout.WriteString(dir)
		case "repeat":
			n := int(number())
			os.Stdout.WriteString(strings.Repeat(next(), n))
		case "sleep":
			time.Sleep(time.Duration(number() * float64(time.Second)))
		case "cat":
			io.Copy(os.Stdout, os.Stdin)
		case "files":
			for len(steps) > 0 {
				b, err := os.ReadFile(next())
				if err != nil {
					fmt.Fprintln(os.Stderr, "standin:", err)
					os.Exit(1)
				}
				os.Stdout.Write(b)
			}
		case "self":
			self, _ := os.Executable()
			os.Stdout.WriteString(self)
		case "args":
			if err := os.WriteFile(next(), []byte(strings.Join(os.Args[1:], "\n")), 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "catv":
			buf := make([]byte, 4096)
			for {
				n, err := os.Stdin.Read(buf)
				os.Stdout.WriteString(visible(buf[:n]))
				if err != nil {
					break
				}
			}
		case "raw":
			if _, err := term.MakeRaw(int(os.Stdin.Fd())); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "discard":
			holdOn()
			buf := make([]byte, 4096)
			for {
				if _, err := os.Stdin.Read(buf); err != nil && err != io.EOF {
					break
				}
			}
		case "noecho":
			if err := noEcho(); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "readline":
			b := make([]byte, 1)
			for {
				n, err := os.Stdin.Read(b)
				if err != nil || n == 1 && (b[0] == '\n' || b[0] == '\r') {
					break
				}
			}
		case "titles":
			for line := []byte{}; ; {
				b := make([]byte, 1)
				if _, err := os.Stdin.Read(b); err != nil {
					break
				}
				if b[0] != '\n' && b[0] != '\r' {
					line = append(line, b[0])
					continue
				}
				os.Stdout.WriteString("\x1b]0;" + string(line) + "\a")
				line = line[:0]
			}
		case "printenv":
			v, ok := os.LookupEnv(next())
			if !ok {
				v = "unset"
			}
			os.Stdout.WriteString(v)
		case "env":
			file, env := next(), os.Environ()
			slices.Sort(env)
			writeWhole(file, strings.Join(env, "\n")+"\n")
		case "start", "startaway":
			file := next()
			cmd := exec.Command(os.Args[0], "sleep", next())
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if step == "startaway" {
				cmd.SysProcAttr = away()
			}
			if err := cmd.Start(); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
			writeWhole(file, strconv.Itoa(cmd.Process.Pid))
		case "run":
			program := next()
			cmd := exec.Command(program, steps...)
			// The program's steps are its arguments.
			cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "STANDIN_STEPS=") })
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
			os.Exit(0)
		case "window":
			text := "none"
			if hasWindow() {
				text = "window"
			}
			writeWhole(next(), text)
		case "touch":
			if err := os.WriteFile(next(), nil, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "write":
			file := next()
			b, err := base64.StdEncoding.DecodeString(next())
			if err == nil {
				err = os.WriteFile(file, b, 0o600)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "standin:", err)
				os.Exit(1)
			}
		case "kill":
			p, _ := os.FindProcess(os.Getpid())
			p.Kill()
			time.Sleep(time.Hour)
		case "term":
			p, _ := os.FindProcess(os.Getpid())
			if p.Signal(syscall.SIGTERM) != nil {
				p.Kill()
			}
			time.Sleep(time.Hour)
		case "exit":
			os.Exit(int(number()))
		default:
			fmt.Fprintf(os.Stderr, "standin: no step %q\n", step)
			os.Exit(2)
		}
	}
}

// writeWhole makes file, holding text: written aside, then renamed, so
// that a reader never sees it half written.
func writeWhole(file, text string) {
	err := os.WriteFile(file+".tmp", []byte(text), 0o600)
	if err == nil {
		err = os.Rename(file+".tmp", file)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin:", err)
		os.Exit(1)
	}
}

// visible is b as cat -v shows it.
func visible(b []byte) string {
	var out strings.Builder
	for _, c := range b {
		if c >= 0x80 {
			out.WriteString("M-")
			c -= 0x80
		}
		switch {
		case c == 0x7f:
			out.WriteString("^?")
		case c < 0x20 && c != '\t' && c != '\n':
			out.WriteByte('^')
			out.WriteByte(c + 0x40)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}
