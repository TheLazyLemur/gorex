package cli

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// cliTable is phase 0's table of Rex's commands and flags.
const cliTable = "../../docs/specs/rex-parity/cli-commands.txt"

// tableLines reads the table's lines for what GoRex has: those no comment
// marks as to do, under a command no comment marks so.
func tableLines(t *testing.T) []string {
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
		_, _, marked := strings.Cut(l, "  # ")
		if !strings.HasPrefix(l, "\t") {
			skip = marked
		}
		if !skip && !marked {
			out = append(out, l)
		}
	}
	return out
}

// commandLines writes a command as the table does: its usage line, then
// its aliases and its own flags, a line each, sorted.
func commandLines(cmd *cobra.Command) []string {
	aliases := slices.Sorted(slices.Values(cmd.Aliases))
	var flags []*pflag.Flag
	cmd.NonInheritedFlags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "help" && !f.Hidden {
			flags = append(flags, f)
		}
	})
	slices.SortFunc(flags, func(a, b *pflag.Flag) int { return strings.Compare(a.Name, b.Name) })
	out := []string{usageLine(cmd)}
	for _, a := range aliases {
		out = append(out, "\talias "+a)
	}
	for _, f := range flags {
		l := "--" + f.Name
		if f.Shorthand != "" {
			l = "-" + f.Shorthand + ", " + l
		}
		if value, _ := pflag.UnquoteUsage(f); value != "" {
			l += " " + value
		}
		if !slices.Contains([]string{"", "false", "0", "0s", "[]"}, f.DefValue) {
			l += " (default " + f.DefValue + ")"
		}
		out = append(out, "\t"+l)
	}
	return out
}

// TestCommandTable checks that GoRex's CLI has every command and flag the
// table does not mark as to do, spelt as Rex spells them, and nothing
// else.
func TestCommandTable(t *testing.T) {
	// given
	// ... the table, and GoRex's commands, help among them
	want := tableLines(t)
	root := newRoot(&globals{})
	root.InitDefaultHelpCmd()

	// when
	// ... each command is written as the table writes it, in the table's order
	byPath := map[string]*cobra.Command{}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		byPath[strings.TrimSpace(strings.TrimPrefix(c.CommandPath(), "rex"))] = c
		for _, sub := range c.Commands() {
			if !sub.Hidden {
				walk(sub)
			}
		}
	}
	walk(root)
	var got []string
	for _, path := range slices.Sorted(maps.Keys(byPath)) {
		got = append(got, commandLines(byPath[path])...)
	}

	// then
	// ... GoRex's commands are the table's
	if !slices.Equal(got, want) {
		t.Errorf("GoRex's CLI and the table differ:\nthe table's: %q\nGoRex's:     %q", want, got)
	}
}
