package rex

import (
	"fmt"
	"log"
	"strings"

	"gorex/internal/devicepolicy"
)

// listenFeature is the feature of the device policy an endpoint needs,
// and whether it needs one: a TCP endpoint lets in anonymous callers,
// a tailnet one Tailscale's.
func listenFeature(l Listen) (devicepolicy.Feature, bool) {
	switch {
	case l.Network == "tcp":
		return devicepolicy.Anonymous, true
	case strings.HasPrefix(l.Network, "tailnet"):
		return devicepolicy.Tailscale, true
	}
	return 0, false
}

// allowedListens is o's extra endpoints the device policy allows, the
// others left out as Rex 1.0.2-preview.2 leaves them, saying so, and
// built-in Tailscale turned off in o if the policy turns it off, with
// what it turned off, as server.status lists it. A TCP primary endpoint
// the policy turns off fails the server.
func allowedListens(o *ServeOptions) ([]Listen, []devicepolicy.Item, error) {
	p := o.DevicePolicy()
	if o.Socket == "" {
		if err := p.Check(devicepolicy.Anonymous); err != nil {
			return nil, nil, fmt.Errorf("refusing to serve: --listen %s is a TCP endpoint, and the device policy turns off TCP listeners (%v). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint", o.Primary.Endpoint, err)
		}
	}
	var off []devicepolicy.Item
	// turnedOff logs that the device policy turned off item, which source
	// asked for, and keeps it.
	turnedOff := func(item, source string, f devicepolicy.Feature, err error) {
		log.Printf("rex: the device policy turned off something this server was asked for: %s (from %s, setting %s): %v", item, source, devicepolicy.Key(f), err)
		off = append(off, devicepolicy.NewItem(item, source, err))
	}
	// In Rex's order: --tailscale, --allow-anonymous, then each endpoint.
	if o.Tailscale.On {
		if err := p.Check(devicepolicy.Tailscale); err != nil {
			turnedOff("--tailscale", "--tailscale", devicepolicy.Tailscale, err)
			o.Tailscale.On = false
		}
	}
	if o.AllowAnonymous {
		if err := p.Check(devicepolicy.Anonymous); err != nil {
			turnedOff("--allow-anonymous", "--allow-anonymous", devicepolicy.Anonymous, err)
		}
	}
	var out []Listen
	for _, l := range o.Extra {
		if f, ok := listenFeature(l); ok {
			if err := p.Check(f); err != nil {
				turnedOff(l.Endpoint, "--extra-listen", f, err)
				continue
			}
		}
		out = append(out, l)
	}
	return out, off, nil
}

// policyStatus is the device policy as server.status reports it to c:
// what the server turned off as it started, and the endpoints it still
// serves that the policy now turns off, as a Rex older than API revision
// 57 lists them, as it turns them off only when it restarts.
func (s *Server) policyStatus(c *ctrl) *devicepolicy.Status {
	p := s.opts.DevicePolicy()
	var restart []devicepolicy.Item
	for _, l := range s.listeners {
		f, ok := map[string]devicepolicy.Feature{"tcp": devicepolicy.Anonymous, "tailscale": devicepolicy.Tailscale}[l.Transport]
		if !ok {
			continue
		}
		if err := p.Check(f); err != nil {
			source := "--extra-listen"
			if l.Primary {
				source = "--listen"
			}
			restart = append(restart, devicepolicy.NewItem(l.Endpoint, source, err))
		}
	}
	return p.Status(c.principal.local(), s.policyOff, restart)
}

// tailscaleBlocked is why built-in Tailscale may not turn on, as Rex's
// answers server.tailscale.enable and login: nil when it may.
func (s *Server) tailscaleBlocked() error {
	if err := s.opts.DevicePolicy().Check(devicepolicy.Tailscale); err != nil {
		return apiErr(CodeBlockedByDevicePolicy, "Tailscale is turned off by this machine's device policy: %v", err)
	}
	return nil
}
