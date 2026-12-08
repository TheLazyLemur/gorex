package devicepolicy

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	// adminKey is the security Group Policy gives its keys: owned by
	// Administrators, which with SYSTEM may write it, and Users read.
	adminKey = "O:BAD:P(A;;KA;;;BA)(A;;KA;;;SY)(A;;KR;;;BU)"
	// usersWrite is adminKey's but that Users may set values too.
	usersWrite = "O:BAD:P(A;;KA;;;BA)(A;;KA;;;SY)(A;;KRKW;;;BU)"
)

// policyKey makes a key below root for the test, with the security of
// sddl, or the one it gets when sddl is empty, which set fills, and
// gives its store.
func policyKey(t *testing.T, root registry.Key, name, sddl string, set func(registry.Key) error) registryStore {
	t.Helper()
	path := fmt.Sprintf(`SOFTWARE\GoRexDevicePolicyTest-%d-%s`, os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"))
	k, _, err := registry.CreateKey(root, path, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { registry.DeleteKey(root, path) })
	defer k.Close()
	if err := set(k); err != nil {
		t.Fatal(err)
	}
	if sddl != "" {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, _ := sd.Owner()
		dacl, _, _ := sd.DACL()
		if err := windows.SetSecurityInfo(windows.Handle(k), windows.SE_REGISTRY_KEY, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	return registryStore{root: root, name: name, path: path}
}

func TestRegistryPolicy(t *testing.T) {
	// As an administrator makes them, below HKLM: the test runs as one.
	text := func(s string) func(registry.Key) error {
		return func(k registry.Key) error { return k.SetStringValue(registryValue, s) }
	}
	for _, c := range []struct {
		name, sddl string
		set        func(registry.Key) error
		state      State
		rule       Rule
	}{
		{"a string", adminKey, text(`{"version": 1, "allow_tailscale": false}`), Valid, Rule{Cause: "key", Key: "allow_tailscale"}},
		{"lines", adminKey, func(k registry.Key) error {
			return k.SetStringsValue(registryValue, []string{`{"version": 1,`, `"allow_tailscale": false}`})
		}, Valid, Rule{Cause: "key", Key: "allow_tailscale"}},
		{"a number", adminKey, func(k registry.Key) error { return k.SetDWordValue(registryValue, 1) }, Untrusted, Rule{Cause: "untrusted"}},
		{"no value", adminKey, func(registry.Key) error { return nil }, Absent, Rule{Allowed: true}},
		{"users may write it", usersWrite, text(`{"version": 1}`), Untrusted, Rule{Cause: "untrusted"}},
		{"its creator owns it", "", text(`{"version": 1}`), Untrusted, Rule{Cause: "untrusted"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... the policy in a key with the case's security
			s := policyKey(t, registry.LOCAL_MACHINE, "HKLM", c.sddl, c.set)

			// when
			// ... it is read
			p := read([]store{s}, "1.0.2")
			r := p.Rule(Tailscale)

			// then
			// ... it holds what was set, and locks what it says
			if p.Stores[0].State != c.state || r.Allowed != c.rule.Allowed || r.Cause != c.rule.Cause || r.Key != c.rule.Key {
				t.Errorf("got %s, %+v (%v), want %s, %+v", p.Stores[0].State, r, p.Stores[0].Err, c.state, c.rule)
			}
			t.Log(p.Stores[0].Err)
		})
	}
}

func TestRegistryPolicyOthersMayWrite(t *testing.T) {
	// given
	// ... a policy in a key of the current user's, which that account
	// owns
	s := policyKey(t, registry.CURRENT_USER, "HKCU", "", func(k registry.Key) error {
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
