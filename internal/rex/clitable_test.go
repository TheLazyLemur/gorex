//go:build darwin || freebsd || linux || windows

package rex

import (
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// cliTable is phase 0's table of Rex's commands and flags, which GoRex's
// CLI is checked against too.
const cliTable = "../../docs/specs/rex-parity/cli-commands.txt"

var (
	// helpCommand is a command in a help page's list of them, with its
	// aliases.
	helpCommand = regexp.MustCompile(`^  ([a-z][a-z0-9-]*)((?:, [a-z0-9-]+)*)\s{2,}`)
	// helpFlag is a flag in a help page's options: its short and long
	// names, the name of its value, and what it does.
	helpFlag = regexp.MustCompile(`^\s+(?:-(\S), )?--([a-z0-9-]+)(?: (\S+))?\s{2,}(.*)$`)
	// helpDefault is the default a flag's description ends with.
	helpDefault = regexp.MustCompile(`\(default ([^,()]+)\)$`)
	// helpWrap is where a help page carries a description on to the next
	// line, as Rex 1.0.2's does past 100 columns.
	helpWrap = regexp.MustCompile(`\n {8,}`)
)

// tableEntries reads the table's entries, as tableEntry writes them, a
// usage line then a line for each alias and flag, without its comments
// or the lines they mark as GoRex's to do.
func tableEntries(t *testing.T, keepMarked bool) []string {
	t.Helper()
	b, err := os.ReadFile(cliTable)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	skip := false
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		body, _, marked := strings.Cut(l, "  # ")
		if !strings.HasPrefix(l, "\t") {
			skip = marked && !keepMarked
		}
		if !skip && (!marked || keepMarked) {
			out = append(out, body)
		}
	}
	return out
}

// tableEntry is how the table writes a command: its usage line, then its
// aliases and flags, a line each, in order.
func tableEntry(usage string, aliases, flags []string) []string {
	slices.Sort(aliases)
	slices.SortFunc(flags, func(a, b string) int { return strings.Compare(longName(a), longName(b)) })
	out := []string{usage}
	for _, a := range aliases {
		out = append(out, "\talias "+a)
	}
	for _, f := range flags {
		out = append(out, "\t"+f)
	}
	return out
}

// longName is a flag line's long name.
func longName(flag string) string {
	_, long, _ := strings.Cut(flag, "--")
	return strings.Fields(long)[0]
}

// rexHelpTable walks Rex's help, from rex --help down, and returns what
// it says of each command as the table writes it.
func rexHelpTable(t *testing.T, sock string) []string {
	t.Helper()
	type command struct {
		usage          string
		aliases, flags []string
	}
	commands := map[string]*command{}
	var walk func(path string, aliases []string)
	walk = func(path string, aliases []string) {
		stdout, stderr, err := rexCLI(t, sock, append(strings.Fields(path), "--help")...)
		if err != nil {
			t.Fatalf("rex %s --help: %v\n%s", path, err, stderr)
		}
		c := &command{aliases: aliases}
		commands[path] = c
		section, usageSeen, children := "", false, map[string][]string{}
		for _, l := range strings.Split(helpWrap.ReplaceAllString(stdout, " "), "\n") {
			if l != "" && !strings.HasPrefix(l, " ") && strings.HasSuffix(l, ":") {
				section, usageSeen = l, usageSeen || l == "Usage:"
				continue
			}
			switch {
			case section == "Usage:" && c.usage == "":
				c.usage = strings.TrimSpace(l)
			case section == "Options:":
				if m := helpFlag.FindStringSubmatch(l); m != nil && m[2] != "help" {
					c.flags = append(c.flags, flagLine(m[1], m[2], m[3], helpDefault.FindStringSubmatch(m[4])))
				}
			case usageSeen && section != "Global options:" && section != "Examples:":
				// A list of commands follows the usage line; lists of
				// values come before it.
				if m := helpCommand.FindStringSubmatch(l); m != nil {
					children[strings.TrimSpace(path+" "+m[1])] = strings.FieldsFunc(m[2], func(r rune) bool { return r == ',' || r == ' ' })
				}
			}
		}
		for child, aliases := range children {
			walk(child, aliases)
		}
	}
	walk("", nil)
	var out []string
	for _, path := range slices.Sorted(maps.Keys(commands)) {
		c := commands[path]
		out = append(out, tableEntry(c.usage, c.aliases, c.flags)...)
	}
	return out
}

// flagLine writes a flag as the table does: -s, --long VALUE (default D).
func flagLine(short, long, value string, def []string) string {
	l := "--" + long
	if short != "" {
		l = "-" + short + ", " + l
	}
	if value != "" {
		l += " " + value
	}
	if def != nil {
		l += " (default " + def[1] + ")"
	}
	return l
}

// TestCLITableRex checks the table against the help of the Rex installed
// here, without keeping Rex's own copy: a difference is a newer Rex's, or
// a mistake in the table.
func TestCLITableRex(t *testing.T) {
	// given
	// ... a socket for Rex's CLI to be pointed at, which its help never
	// connects to, and the table
	dir := testDir(t)
	testHome(t)
	l, err := net.Listen("unix", filepath.Join(dir, "server.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	want := tableEntries(t, true)

	// when
	// ... Rex's help is read for every command
	got := rexHelpTable(t, filepath.Join(dir, "server.sock"))

	// then
	// ... it says what the table says
	if !slices.Equal(got, want) {
		t.Errorf("Rex's help and the table differ:\n%s", lineDiff(want, got))
	}
}

// lineDiff lists the lines only want has, then those only got has.
func lineDiff(want, got []string) string {
	var b strings.Builder
	for _, l := range want {
		if !slices.Contains(got, l) {
			b.WriteString("- " + l + "\n")
		}
	}
	for _, l := range got {
		if !slices.Contains(want, l) {
			b.WriteString("+ " + l + "\n")
		}
	}
	if b.Len() == 0 {
		return "the same lines, in another order"
	}
	return b.String()
}
