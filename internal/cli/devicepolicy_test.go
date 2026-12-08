package cli

import (
	"testing"

	"gorex/internal/devicepolicy"
	"gorex/internal/rex"
)

// noTCP is a policy that turns TCP listeners off, as a file at Rex's
// Linux path would hold it.
var noTCP = devicepolicy.Parse([]byte(`{"version": 1, "allow_anonymous": false}`), "/etc/rex/device-policy.jsonc", rex.Version)

func TestDevicePolicyRefusesTCPListen(t *testing.T) {
	// Each as Rex 1.0.2-preview.2's server run refuses it.
	primary := func(r runFlags) error { _, _, err := r.primary(); return err }
	extra := func(r runFlags) error { _, err := r.extraListens(); return err }
	for _, c := range []struct {
		name  string
		r     runFlags
		check func(runFlags) error
		want  string
	}{
		{"--listen", runFlags{listen: "127.0.0.1:7777", allowAnonymous: true, policy: noTCP}, primary,
			"refusing to serve: --listen 127.0.0.1:7777 is a TCP endpoint, and the device policy turns off TCP listeners (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint"},
		{"--listen without --allow-anonymous", runFlags{listen: "127.0.0.1:7777", policy: noTCP}, primary,
			"refusing to serve: --listen 127.0.0.1:7777 is a TCP endpoint, and the device policy turns off TCP listeners (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint"},
		{"--extra-listen without --allow-anonymous", runFlags{extra: []string{"127.0.0.1:7790"}, policy: noTCP}, extra,
			`invalid --extra-listen "127.0.0.1:7790": rex server run: --extra-listen 127.0.0.1:7790 is a TCP endpoint whose callers GoRex cannot identify. The device policy turns off TCP listeners (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). For identified remote access: --tailscale (built-in Tailscale)`},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... server run's flags, under a policy that turns TCP off

			// when
			// ... its endpoints are checked
			err := c.check(c.r)

			// then
			// ... they are refused in Rex's words
			if err == nil || err.Error() != c.want {
				t.Errorf("got %v\nwant %s", err, c.want)
			}
		})
	}
}

func TestDevicePolicyLetsServerLeaveOutTCP(t *testing.T) {
	// given
	// ... --extra-listen on TCP with --allow-anonymous, under a policy
	// that turns TCP off
	r := runFlags{extra: []string{"127.0.0.1:7790"}, allowAnonymous: true, policy: noTCP}

	// when
	// ... its endpoints are checked
	extra, err := r.extraListens()

	// then
	// ... the endpoint passes, for the server to leave out, as Rex's does
	if err != nil || len(extra) != 1 {
		t.Errorf("got %v, %v", extra, err)
	}
}
