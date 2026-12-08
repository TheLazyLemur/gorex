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
// built-in Tailscale turned off in o if the policy turns it off. A TCP
// primary endpoint the policy turns off fails the server.
func allowedListens(o *ServeOptions) ([]Listen, error) {
	p := o.DevicePolicy()
	if o.Socket == "" {
		if err := p.Check(devicepolicy.Anonymous); err != nil {
			return nil, fmt.Errorf("refusing to serve: --listen %s is a TCP endpoint, and the device policy turns off TCP listeners (%v). Listen on a Unix socket or named pipe instead, or leave out --listen to use the default local endpoint", o.Primary.Endpoint, err)
		}
	}
	if o.Tailscale.On {
		if err := p.Check(devicepolicy.Tailscale); err != nil {
			turnedOff("--tailscale", "--tailscale", devicepolicy.Tailscale, err)
			o.Tailscale.On = false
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
	return out, nil
}

// turnedOff logs that the device policy turned off item, which source
// asked for.
func turnedOff(item, source string, f devicepolicy.Feature, err error) {
	log.Printf("rex: the device policy turned off something this server was asked for: %s (from %s, setting %s): %v", item, source, devicepolicy.Key(f), err)
}

// tailscaleBlocked is why built-in Tailscale may not turn on, as Rex's
// answers server.tailscale.enable and login: nil when it may.
func (s *Server) tailscaleBlocked() error {
	if err := s.opts.DevicePolicy().Check(devicepolicy.Tailscale); err != nil {
		return apiErr(CodeBlockedByDevicePolicy, "Tailscale is turned off by this machine's device policy: %v", err)
	}
	return nil
}
