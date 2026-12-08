//go:build darwin || freebsd || linux || windows

package rex

import (
	"errors"
	"slices"
	"testing"

	"gorex/internal/devicepolicy"
)

// policyOf is a device policy of text, as a file at Rex's Linux path
// would hold it.
func policyOf(text string) func() *devicepolicy.Policy {
	return func() *devicepolicy.Policy {
		return devicepolicy.Parse([]byte(text), "/etc/rex/device-policy.jsonc", Version)
	}
}

func TestDevicePolicyLeavesOutListeners(t *testing.T) {
	// As Rex 1.0.2-preview.2's server, which leaves out the endpoints the
	// policy turns off and serves the rest.
	for _, c := range []struct {
		policy string
		want   []string
	}{
		{`{"version": 1}`, []string{localTransport, "tcp"}},
		{`{"version": 1, "allow_tailscale": false}`, []string{localTransport, "tcp"}},
		{`{"version": 1, "allow_anonymous": false}`, []string{localTransport}},
		{`{"version": 1, "allow_remote_access": false}`, []string{localTransport}},
		{`{"version": 2}`, []string{localTransport}},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a server asked for a TCP endpoint too, under the policy
			o := DefaultOptions(testDir(t))
			l, err := ParseListen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			o.Extra, o.DevicePolicy = []Listen{l}, policyOf(c.policy)
			cl, _ := serveWith(t, o)
			defer cl.Shutdown()

			// when
			// ... its status is asked for
			var st statusOut
			err = cl.Call("server.status", map[string]any{}, &st)

			// then
			// ... it serves the endpoints the policy allows
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range st.Listeners {
				got = append(got, l.Transport)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("listeners %v, want %v", got, c.want)
			}
		})
	}
}

func TestDevicePolicyTurnsOffTailscale(t *testing.T) {
	const at = "/etc/rex/device-policy.jsonc"
	for _, c := range []struct{ policy, reason string }{
		{`{"version": 1, "allow_tailscale": false}`, "allow_tailscale is false in the device policy at " + at},
		{`{"version": 1, "allow_remote_access": false}`, "allow_remote_access is false in the device policy at " + at},
		{`{"version": 2}`, "the device policy at " + at + " cannot be trusted: version is 2, but this version of Rex reads only version 1 (the policy may be written for a different version of Rex)"},
	} {
		t.Run(c.policy, func(t *testing.T) {
			// given
			// ... a server started with --tailscale, under a policy that
			// turns Tailscale off
			o := DefaultOptions(testDir(t))
			o.Tailscale, o.DevicePolicy = TailscaleOptions{On: true, Hostname: "rex"}, policyOf(c.policy)
			cl, _ := serveWith(t, o)
			defer cl.Shutdown()

			// when
			// ... Tailscale is asked to turn on, and to sign in
			enable := cl.Call("server.tailscale.enable", map[string]any{}, nil)
			login := cl.Call("server.tailscale.login", map[string]any{}, nil)
			var st statusOut
			if err := cl.Call("server.status", map[string]any{}, &st); err != nil {
				t.Fatal(err)
			}

			// then
			// ... it stays off, and each call is refused as Rex's
			want := &APIError{Code: CodeBlockedByDevicePolicy, Msg: "Tailscale is turned off by this machine's device policy: " + c.reason, Status: 403}
			for _, err := range []error{enable, login} {
				var api *APIError
				if !errors.As(err, &api) || *api != *want {
					t.Errorf("got %#v, want %#v", err, want)
				}
			}
			if st.Tailscale.State != "disabled" {
				t.Errorf("tailscale %q, want disabled", st.Tailscale.State)
			}
		})
	}
}

func TestDevicePolicyRefusesTCPPrimary(t *testing.T) {
	// given
	// ... a server asked to listen on TCP alone, under a policy that turns
	// TCP listeners off
	o := DefaultOptions(testDir(t))
	l, err := ParseListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.Socket, o.Primary, o.DevicePolicy = "", l, policyOf(`{"version": 1, "allow_anonymous": false}`)

	// when
	// ... it starts
	err = ServeWith(o)

	// then
	// ... it refuses to, as Rex's
	want := "refusing to serve: --listen 127.0.0.1:0 is a TCP endpoint, and the device policy turns off TCP listeners (allow_anonymous is false in the device policy at /etc/rex/device-policy.jsonc). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint"
	if err == nil || err.Error() != want {
		t.Errorf("got %v, want %s", err, want)
	}
}
