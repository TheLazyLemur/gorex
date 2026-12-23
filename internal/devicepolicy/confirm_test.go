package devicepolicy

import (
	"slices"
	"testing"
)

// offKeys names the keys among allow_anonymous and allow_tailscale that
// p turns off.
func offKeys(p *Policy) []string {
	var off []string
	for _, f := range []Feature{Anonymous, Tailscale} {
		if p.Check(f) != nil {
			off = append(off, Key(f))
		}
	}
	return off
}

func TestConfirmedActsOnWhatBothReadsTurnOff(t *testing.T) {
	for _, c := range []struct {
		name  string
		texts []string
		want  []string
		reads int
	}{
		{"both reads agree on one", []string{`{"version": 1, "allow_anonymous": false, "allow_tailscale": false}`, `{"version": 1, "allow_tailscale": false}`}, []string{"allow_tailscale"}, 2},
		{"the second read allows it again", []string{`{"version": 1, "allow_anonymous": false}`, `{"version": 1}`}, nil, 2},
		{"nothing turned off", []string{`{"version": 1}`}, nil, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a policy whose reads give each text in turn
			reads := 0
			read := func() *Policy {
				reads++
				return Parse([]byte(c.texts[reads-1]), "/etc/rex/device-policy.jsonc", "1.0.0")
			}

			// when
			// ... a check asks what it turns off
			_, got := Confirmed(read, 0, offKeys)

			// then
			// ... it gives what both reads turn off, reading again only
			// when the first turned something off
			if !slices.Equal(got, c.want) || reads != c.reads {
				t.Errorf("got %v after %d reads, want %v after %d", got, reads, c.want, c.reads)
			}
		})
	}
}
