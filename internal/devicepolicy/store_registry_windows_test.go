package devicepolicy

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// policyKey makes a key below root for the test, which set fills, and
// gives its store.
func policyKey(t *testing.T, root registry.Key, name string, set func(registry.Key) error) registryStore {
	t.Helper()
	path := fmt.Sprintf(`SOFTWARE\GoRexDevicePolicyTest-%d`, os.Getpid())
	k, _, err := registry.CreateKey(root, path, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { registry.DeleteKey(root, path) })
	defer k.Close()
	if err := set(k); err != nil {
		t.Fatal(err)
	}
	return registryStore{root: root, name: name, path: path}
}

func TestRegistryPolicy(t *testing.T) {
	// As an administrator makes them, below HKLM, whose keys only
	// administrators may write: the test runs as one.
	for _, c := range []struct {
		name  string
		set   func(registry.Key) error
		state State
		rule  Rule
	}{
		{"a string", func(k registry.Key) error {
			return k.SetStringValue(registryValue, `{"version": 1, "allow_tailscale": false}`)
		}, Valid, Rule{Cause: "key", Key: "allow_tailscale"}},
		{"lines", func(k registry.Key) error {
			return k.SetStringsValue(registryValue, []string{`{"version": 1,`, `"allow_tailscale": false}`})
		}, Valid, Rule{Cause: "key", Key: "allow_tailscale"}},
		{"a number", func(k registry.Key) error { return k.SetDWordValue(registryValue, 1) }, Untrusted, Rule{Cause: "untrusted"}},
		{"no value", func(registry.Key) error { return nil }, Absent, Rule{Allowed: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... the policy in an administrator's key
			s := policyKey(t, registry.LOCAL_MACHINE, "HKLM", c.set)

			// when
			// ... it is read
			p := read([]store{s}, "1.0.2")
			r := p.Rule(Tailscale)

			// then
			// ... it holds what was set, and locks what it says
			if p.Stores[0].State != c.state || r.Allowed != c.rule.Allowed || r.Cause != c.rule.Cause || r.Key != c.rule.Key {
				t.Errorf("got %s, %+v (%v), want %s, %+v", p.Stores[0].State, r, p.Stores[0].Err, c.state, c.rule)
			}
		})
	}
}

func TestRegistryPolicyOthersMayWrite(t *testing.T) {
	// given
	// ... a policy in a key of the current user's, which that account may
	// write
	s := policyKey(t, registry.CURRENT_USER, "HKCU", func(k registry.Key) error {
		return k.SetStringValue(registryValue, `{"version": 1}`)
	})

	// when
	// ... it is read
	p := read([]store{s}, "1.0.2")

	// then
	// ... it cannot be trusted, and locks everything
	if p.Stores[0].State != Untrusted || p.Rule(Tailscale).Cause != "untrusted" {
		t.Errorf("got %s (%v)", p.Stores[0].State, p.Stores[0].Err)
	}
	t.Log(p.Stores[0].Err)
}

func TestRegistryPolicyAbsent(t *testing.T) {
	// given
	// ... no key
	s := registryStore{root: registry.LOCAL_MACHINE, name: "HKLM", path: `SOFTWARE\GoRexDevicePolicyTest-none`}

	// when
	// ... it is read
	p := read([]store{s}, "1.0.2")

	// then
	// ... there is no policy
	if p.Stores[0].State != Absent || p.Managed() {
		t.Errorf("got %s (%v)", p.Stores[0].State, p.Stores[0].Err)
	}
}
