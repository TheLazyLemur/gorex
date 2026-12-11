//go:build darwin || freebsd || linux || windows

package rex

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode/utf8"
)

// helpWidth is the widest a line of Rex 1.0.2's help is.
const helpWidth = 100

// helpCases are each command's --help, every command of the table's that
// GoRex has, compared by helpShape, leaving out of Rex's the commands and
// flags the table marks as GoRex's to do.
func helpCases() []cliCase {
	b, err := os.ReadFile(cliTable)
	if err != nil {
		panic(err)
	}
	var paths []string
	ignore := map[string][]string{}
	current := ""
	for _, l := range strings.Split(string(b), "\n") {
		body, _, marked := strings.Cut(l, "  # ")
		switch {
		case strings.HasPrefix(l, "rex"):
			path := strings.Fields(commandPath.FindString(l))[1:]
			current = strings.Join(path, " ")
			if marked {
				parent := strings.Join(path[:len(path)-1], " ")
				ignore[parent] = append(ignore[parent], path[len(path)-1])
				continue
			}
			paths = append(paths, current)
		case strings.HasPrefix(l, "\t-") && marked:
			ignore[current] = append(ignore[current], "--"+longName(body))
		}
	}
	var cases []cliCase
	for _, p := range paths {
		left := ignore[p]
		cases = append(cases, cliCase{args: append(strings.Fields(p), "--help"), prose: func(out string) string { return helpShape(out, left) }})
	}
	return cases
}

// helpShape is a help page's shape: from its usage line on, its section
// headings, the commands each lists with their aliases, and the flags with
// their value names and defaults, in order, but those named in left; and
// whether every line fits in helpWidth columns. What comes before the
// usage line, a command's description and examples, and what each command
// and flag is said to do, are each CLI's own words. Text with no usage
// line is as it is.
func helpShape(out string, left []string) string {
	_, usage, found := strings.Cut(out, "Usage:\n")
	if !found {
		return out
	}
	widest := 0
	for _, l := range strings.Split(out, "\n") {
		widest = max(widest, utf8.RuneCountInString(l))
	}
	shape := []string{"Usage:"}
	section := "Usage:"
	for _, l := range strings.Split(helpWrap.ReplaceAllString(usage, " "), "\n") {
		if l != "" && !strings.HasPrefix(l, " ") {
			section = l
			shape = append(shape, l)
			continue
		}
		switch {
		case section == "Options:" || section == "Global options:":
			if m := helpFlag.FindStringSubmatch(l); m != nil && !slices.Contains(left, "--"+m[2]) {
				shape = append(shape, "  "+flagLine(m[1], m[2], m[3], helpDefault.FindStringSubmatch(m[4])))
			}
		case section != "Usage:":
			if m := helpCommand.FindStringSubmatch(l); m != nil && !slices.Contains(left, m[1]) {
				shape = append(shape, "  "+m[1]+m[2])
			}
		default:
			shape = append(shape, l)
		}
	}
	return strings.Join(shape, "\n") + fmt.Sprintf("\nwithin %d columns: %v", helpWidth, widest <= helpWidth)
}
