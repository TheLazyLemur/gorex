package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// helpWidth is the widest a line of help is, as Rex 1.0.2's.
const helpWidth = 100

// rootSections are the sections rex --help lists its commands in, in
// Rex's order; a command below another lists its own under Commands.
var rootSections = []struct {
	title string
	names []string
}{
	{"Common commands", []string{"new", "ls", "run", "split", "do", "send", "send-key", "capture", "kill", "open", "cp", "forward"}},
	{"Layout", []string{"focus", "zoom", "move", "swap", "resize"}},
	{"Resources", []string{"session", "window", "block", "client"}},
	{"Automation", []string{"events", "wait", "api", "actions"}},
	{"Server", []string{"server", "config", "keymap", "hosts", "whoami"}},
	{"Other", []string{"completion", "terminfo", "skill", "microphone", "speaker", "help", "version"}},
}

// writeHelp writes cmd's help laid out as Rex's: its description, its usage,
// the commands under it, its options, then the global ones, each line
// carried on past helpWidth columns.
func writeHelp(cmd *cobra.Command, _ []string) {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(cmp.Or(cmd.Long, cmd.Short)), "\n") {
		if utf8.RuneCountInString(l) > helpWidth {
			l = wrap(l[:len(l)-len(strings.TrimLeft(l, " "))], l)
		}
		b.WriteString(l + "\n")
	}
	b.WriteString("\nUsage:\n  " + usageLine(cmd) + "\n")
	for _, s := range commandSections(cmd) {
		b.WriteString("\n" + s.title + ":\n")
		width := 0
		for _, c := range s.commands {
			width = max(width, len(commandNames(c)))
		}
		for _, c := range s.commands {
			b.WriteString(wrap(fmt.Sprintf("  %-*s  ", width, commandNames(c)), c.Short) + "\n")
		}
	}
	if fs := cmd.LocalFlags(); fs.HasAvailableFlags() {
		b.WriteString("\nOptions:\n" + flagUsages(fs))
	}
	// Rex lists the global options in the order they are defined, though
	// it completes them sorted, as InheritedFlags visits them.
	if fs := cmd.InheritedFlags(); fs.HasAvailableFlags() {
		fs.SortFlags = false
		b.WriteString("\nGlobal options:\n" + flagUsages(fs))
	}
	fmt.Fprint(cmd.OutOrStdout(), b.String())
}

// commandSection is a titled list of commands in help.
type commandSection struct {
	title    string
	commands []*cobra.Command
}

// commandSections are the commands cmd's help lists: the root's in
// rootSections, any other's under Commands.
func commandSections(cmd *cobra.Command) []commandSection {
	var listed []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.IsAvailableCommand() || c.Name() == "help" {
			listed = append(listed, c)
		}
	}
	if len(listed) == 0 {
		return nil
	}
	if cmd.HasParent() {
		return []commandSection{{"Commands", listed}}
	}
	var sections []commandSection
	placed := 0
	for _, s := range rootSections {
		section := commandSection{title: s.title}
		for _, name := range s.names {
			i := slices.IndexFunc(listed, func(c *cobra.Command) bool { return c.Name() == name })
			if i < 0 {
				panic(fmt.Sprintf("help: rootSections lists %q, which rex does not have", name))
			}
			section.commands = append(section.commands, listed[i])
		}
		placed += len(section.commands)
		sections = append(sections, section)
	}
	if placed != len(listed) {
		panic(fmt.Sprintf("help: rootSections places %d of rex's %d commands", placed, len(listed)))
	}
	return sections
}

// commandNames is a command's name and its aliases, as help lists them.
func commandNames(c *cobra.Command) string {
	return strings.Join(append([]string{c.Name()}, c.Aliases...), ", ")
}

// flagUsages lists the flags of fs as Rex's help does: names and value,
// then, two spaces past the longest, what the flag does and any default
// that is not its type's zero.
func flagUsages(fs *pflag.FlagSet) string {
	var names, usages []string
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		name := "      --" + f.Name
		if f.Shorthand != "" {
			name = "  -" + f.Shorthand + ", --" + f.Name
		}
		value, usage := pflag.UnquoteUsage(f)
		if value != "" {
			name += " " + value
		}
		switch f.DefValue {
		case "", "false", "0", "0s", "[]":
		default:
			usage += " (default " + f.DefValue + ")"
		}
		names = append(names, name)
		usages = append(usages, usage)
	})
	width := 0
	for _, n := range names {
		width = max(width, len(n))
	}
	var b strings.Builder
	for i, n := range names {
		b.WriteString(wrap(fmt.Sprintf("%-*s  ", width, n), usages[i]) + "\n")
	}
	return b.String()
}

// wrap is text after prefix, broken at spaces into lines of at most
// helpWidth columns, each after the first indented as far as prefix
// reaches. A word wider than a line has one of its own.
func wrap(prefix, text string) string {
	indent := strings.Repeat(" ", utf8.RuneCountInString(prefix))
	line, lines, empty := prefix, []string(nil), true
	for _, w := range strings.Fields(text) {
		switch {
		case empty:
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) > helpWidth:
			lines, line = append(lines, line), indent
		default:
			line += " "
		}
		line, empty = line+w, false
	}
	return strings.Join(append(lines, line), "\n")
}
