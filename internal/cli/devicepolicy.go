package cli

import (
	"github.com/spf13/cobra"

	"gorex/internal/devicepolicy"
	"gorex/internal/rex"
)

// serverDevicePolicyCmd is rex server device-policy, as Rex
// 1.0.2-preview.2's: the policy read here, not the running server's,
// failing when a policy exists but cannot be trusted.
func serverDevicePolicyCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "device-policy",
		Short: "Show the device policy on this machine",
		Long: `Show the device policy on this machine.

An administrator can turn off remote access, Tailscale, TCP listeners and
pairing with a policy file only an administrator can write. On macOS a
configuration profile can set the policy too, and on Windows the registry
value RexDevicePolicy in the key HKLM\SOFTWARE\Policies\Superlogical\Rex.
This reads the policy directly, not the running server's.

It exits with status 1 when a policy exists but cannot be trusted, for
example because others can write the file. Every feature is then locked.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := devicepolicy.Read(rex.Version)
			if asJSON {
				if err := printJSON(cmd.OutOrStdout(), p); err != nil {
					return err
				}
			} else {
				p.WriteText(cmd.OutOrStdout())
			}
			if u := p.Untrusted(); u != nil {
				return fail(exitFailed, "the device policy at %s cannot be trusted, so every feature it covers is locked", u.Location)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output the policy as JSON")
	return cmd
}
