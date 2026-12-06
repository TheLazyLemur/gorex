//go:build darwin || freebsd || linux

package rex

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// completionCases are unit 2.5's cases for completion: the scripts, and
// what rex __complete, which they run, answers. Commands and flags are
// compared by name alone, their descriptions being each CLI's own words;
// the root's commands are not, GoRex having fewer so far.
func completionCases() []cliCase {
	label := func(t *testing.T, c *Client) {
		must(t, c, "client.set_label", map[string]any{"label": "tester"}, nil)
	}
	return []cliCase{
		{args: []string{"completion", "bash"}},
		{args: []string{"completion", "zsh"}},
		{args: []string{"completion", "fish"}},
		{args: []string{"completion", "powershell"}},
		// Nushell's script is each CLI's own; TestNuCompletion runs both.
		{args: []string{"completion", "nu"}, exitOnly: true},
		{args: []string{"completion"}, exitOnly: true},
		{args: []string{"completion", "bogus"}},
		{args: []string{"completion", "bash", "extra"}},
		{args: []string{"__complete", "completion", ""}, values: true},
		{args: []string{"__complete", "completion", "bash", ""}, values: true},
		{args: []string{"__complete", "session", ""}, values: true},
		{args: []string{"__complete", "window", ""}, values: true},
		{args: []string{"__complete", "block", ""}, values: true},
		{args: []string{"__complete", "client", ""}, values: true},
		{args: []string{"__complete", "api", ""}, values: true},
		{args: []string{"__complete", "ls", "-"}, values: true},
		{args: []string{"__complete", "ls", "--"}, values: true},
		{args: []string{"__completeNoDesc", "session", ""}},
		{args: []string{"__complete", "kill", ""}},
		{args: []string{"__complete", "capture", "-s", ""}},
		{args: []string{"__complete", "capture", "-b", ""}},
		{args: []string{"__complete", "-C", "t"}, setup: label},
		{args: []string{"__complete", "-C", "T"}},
		{args: []string{"__complete", "--client=t"}},
		{args: []string{"__complete", "--client", "t"}},
		{args: []string{"__complete", "-Ct"}},
		{args: []string{"__complete", "ls", "-C", "t"}},
		{args: []string{"__complete", "-C", " t "}},
		{args: []string{"__complete", "-C", "zz"}},
		{args: []string{"__complete", "-C", "a\tb"}},
		{args: []string{"__complete", "--timeout=1ns", "-C", ""}},
		{args: []string{"__complete", "-C", "t", "ls", ""}},
		{args: []string{"session"}, exitOnly: true},
		{args: []string{"session", "bogus"}},
		{args: []string{"window", "bogus"}},
		{args: []string{"block", "bogus"}},
		{args: []string{"client", "bogus"}},
		{args: []string{"api", "bogus"}},
		{args: []string{"server", "bogus"}},
		{args: []string{"config", "bogus"}},
	}
}

// flagOrderCases complete the flags of each command GoRex has, as the
// table lists them, and so compare their names and order, but for those
// the table marks as a later phase's.
func flagOrderCases() []cliCase {
	b, err := os.ReadFile(cliTable)
	if err != nil {
		panic(err)
	}
	var cases []cliCase
	var current *cliCase
	for _, l := range strings.Split(string(b), "\n") {
		_, _, marked := strings.Cut(l, "  # ")
		switch {
		case strings.HasPrefix(l, "rex"):
			current = nil
			if !marked {
				path := strings.Fields(commandPath.FindString(l))[1:]
				cases = append(cases, cliCase{args: append(append([]string{"__complete"}, path...), "-"), values: true})
				current = &cases[len(cases)-1]
			}
		case strings.HasPrefix(l, "\t-") && marked && current != nil:
			// -s, --long VALUE: the names before the value.
			for _, f := range strings.Fields(l) {
				if !strings.HasPrefix(f, "-") {
					break
				}
				current.ignore = append(current.ignore, strings.TrimSuffix(f, ","))
			}
		}
	}
	return cases
}

// commandPath is the start of a usage line that names the command.
var commandPath = regexp.MustCompile(`^rex( [a-z][a-z-]*)*`)

// noServerCompletionCases are run where no server listens.
var noServerCompletionCases = []cliCase{
	{args: []string{"__complete", "-C", ""}},
	{args: []string{"completion", "bash"}},
}

// nuWords are command lines Nushell asks its external completer to
// complete, the last word the one being typed.
var nuWords = []string{
	`['rex' 'session' '']`,
	`['rex' 'completion' '']`,
	`['rex' 'ls' '--j']`,
	`['rex' '-C' 't']`,
	`['rex' '-C' 'zz']`,
	`['git' '']`,
}

// nuCompletions runs the Nushell completion script the CLI bin prints, in
// nu, with bin the rex on its PATH and the server on sock in REX_SERVER,
// as guardedCLI runs a CLI, and returns, for each of nuWords, what it
// completes them to, as JSON.
func nuCompletions(t *testing.T, nu, bin, sock string) []string {
	t.Helper()
	script, stderr, err := guardedCLI(t, bin, sock, nil, "", "completion", "nu")
	if err != nil {
		t.Fatalf("rex completion nu: %v\n%s", err, stderr)
	}
	path := testDir(t)
	if err := os.Symlink(bin, filepath.Join(path, "rex")); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, words := range nuWords {
		_, env := guardedEnv(t, sock, nil, "completion", "nu")
		cmd := exec.Command(nu, "-n", "-c", script+"\ndo $rex_completer "+words+" | to json --raw")
		cmd.Env = append(env, "PATH="+path+string(os.PathListSeparator)+os.Getenv("PATH"))
		got, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nu completing %s: %v\n%s", words, err, got)
		}
		out = append(out, string(got))
	}
	return out
}

// TestNuCompletion runs Rex's Nushell completion script with Rex's CLI and
// GoRex's with GoRex's against a throwaway Rex, and compares what each
// completes: the values of commands and flags, whose descriptions are each
// CLI's own words, and clients, with where they are, in full.
func TestNuCompletion(t *testing.T) {
	nu, err := exec.LookPath("nu")
	if err != nil {
		t.Skip("no nu on PATH")
	}
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	// given
	// ... a throwaway Rex with a client labelled tester
	sock := filepath.Join(startRex(t), "server.sock")
	c, err := dialSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	must(t, c, "client.set_label", map[string]any{"label": "tester"}, nil)

	// when
	// ... each CLI's script completes the same words
	rex := nuCompletions(t, nu, rexBin, sock)
	gorex := nuCompletions(t, nu, gorexCLIBin(t), sock)

	// then
	// ... each completes them to the same values, and the same clients
	want := []string{nuValues(t, rex[0]), nuValues(t, rex[1]), nuValues(t, rex[2]), rex[3], rex[4], rex[5]}
	got := []string{nuValues(t, gorex[0]), nuValues(t, gorex[1]), nuValues(t, gorex[2]), gorex[3], gorex[4], gorex[5]}
	if !slices.Equal(got, want) || !strings.Contains(rex[3], `"value":"tester"`) {
		t.Errorf("GoRex's script completes\n%q\nRex's\n%q", gorex, rex)
	}
}

// nuValues is the values of the completions in the JSON nu printed.
func nuValues(t *testing.T, completions string) string {
	t.Helper()
	var list []struct{ Value string }
	if err := json.Unmarshal([]byte(completions), &list); err != nil {
		t.Fatalf("%q: %v", completions, err)
	}
	var values []string
	for _, c := range list {
		values = append(values, c.Value)
	}
	return strings.Join(values, " ")
}
