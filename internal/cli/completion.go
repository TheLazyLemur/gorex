package cli

import (
	"io"

	"github.com/spf13/cobra"
)

// completionCmd prints a shell's completion script. Each runs rex
// __complete, Cobra's, as the shell completes a word: commands and flags,
// and, as in Rex, -C's clients through the server's target.complete.
func completionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "completion",
		Short: "Print a script that completes rex's commands in a shell",
	}
	for _, sh := range []struct {
		name, short string
		write       func(root *cobra.Command, w io.Writer) error
	}{
		{"bash", "Print Bash's completion script; load it with source <(rex completion bash)", func(root *cobra.Command, w io.Writer) error { return root.GenBashCompletionV2(w, true) }},
		{"zsh", "Print zsh's completion script", (*cobra.Command).GenZshCompletion},
		{"fish", "Print fish's completion script", func(root *cobra.Command, w io.Writer) error { return root.GenFishCompletion(w, true) }},
		{"powershell", "Print PowerShell's completion script", (*cobra.Command).GenPowerShellCompletionWithDesc},
		{"nu", "Print Nushell's completion script, for config.nu", func(_ *cobra.Command, w io.Writer) error {
			_, err := io.WriteString(w, nuCompletion)
			return err
		}},
	} {
		cmd.AddCommand(&cobra.Command{
			Use:   sh.name,
			Short: sh.short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return sh.write(cmd.Root(), cmd.OutOrStdout())
			},
		})
	}
	return cmd
}

// nuCompletion is Nushell's completion script: Cobra has none, so it is
// GoRex's own, reading rex __complete's lines as Cobra's scripts do.
const nuCompletion = `# Completes rex's commands in Nushell: add this to config.nu.
let rex_completer = {|place|
    # Nushell 0.116 and later pass a record holding the words in its command
    # field, and warn unless the parameter is called place; earlier ones pass
    # the list of words itself.
    let words = if ($place | describe | str starts-with "list") { $place } else { $place.command }
    if ($words | is-empty) or (($words | first) != "rex") {
        null
    } else {
        # The last word is the one being completed, empty after a space, as
        # rex __complete wants it.
        let lines = (^rex __complete ...($words | skip 1) | complete | get stdout | lines)
        # The last line is a colon and Cobra's directive, whose bit 1 means
        # that nothing could be completed.
        let directive = ($lines | last | str substring 1.. | into int)
        if ($directive bit-and 1) != 0 {
            []
        } else {
            $lines | drop 1 | each {|line|
                let fields = ($line | split row "\t")
                {value: ($fields | first), description: ($fields | get -o 1 | default "")}
            }
        }
    }
}

$env.config.completions.external = {
    enable: true
    completer: $rex_completer
}
`

// completeClient completes -C's clients, as target.complete matches them,
// each with where it is; nothing when the server cannot be reached.
func (g *globals) completeClient(_ *cobra.Command, _ []string, prefix string) ([]cobra.Completion, cobra.ShellCompDirective) {
	none := cobra.ShellCompDirectiveNoFileComp
	s, err := g.running()
	if err != nil {
		return nil, none
	}
	defer s.Close()
	var out struct {
		Completions []struct {
			Value  string `json:"value"`
			Target struct {
				Where string `json:"where"`
			} `json:"target"`
		} `json:"completions"`
	}
	if err := s.call("target.complete", map[string]any{"kinds": []string{"client"}, "prefix": prefix}, &out); err != nil {
		return nil, none
	}
	var comps []cobra.Completion
	for _, c := range out.Completions {
		comps = append(comps, cobra.CompletionWithDesc(c.Value, c.Target.Where))
	}
	return comps, none
}
