package devicepolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	// adminFile is the security an administrator's policy file has:
	// owned by Administrators, which with SYSTEM may write it, and Users
	// read.
	adminFile = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)"
	// usersWriteFile is adminFile's but that Users may write it too.
	usersWriteFile = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFW;;;BU)"
)

// secure gives path the security of sddl.
func secure(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// policyFile writes text to a policy file with the security of sddl,
// in a directory only administrators may write, and gives its store.
func policyFile(t *testing.T, text, sddl string) fileStore {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "device-policy.jsonc")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	secure(t, path, sddl)
	secure(t, dir, adminFile)
	return fileStore{path: path}
}

func TestPolicyFile(t *testing.T) {
	// The creator, not Administrators, owns it: set as such, since an
	// elevated account's files may be owned by Administrators.
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	creator := fmt.Sprintf("O:%sD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)", user.User.Sid)
	for _, c := range []struct {
		name, sddl, want string
		state            State
		rule             Rule
	}{
		{"an administrator's", adminFile, "", Valid, Rule{Cause: "key", Key: "allow_tailscale"}},
		{"users may write it", usersWriteFile, "lets BUILTIN\\Users write it, but only Administrators, SYSTEM and TrustedInstaller may (to fix, run: icacls", Untrusted, Rule{Cause: "untrusted"}},
		{"its creator owns it", creator, "but must be owned by Administrators, SYSTEM or TrustedInstaller (to fix, run: icacls", Untrusted, Rule{Cause: "untrusted"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// given
			// ... a policy file with the case's security
			s := policyFile(t, `{"version": 1, "allow_tailscale": false}`, c.sddl)

			// when
			// ... it is read
			p := read([]store{s}, "1.0.2")
			r := p.Rule(Tailscale)

			// then
			// ... it holds what was written, or is refused as Rex refuses it
			if p.Stores[0].State != c.state || r.Allowed != c.rule.Allowed || r.Cause != c.rule.Cause || r.Key != c.rule.Key {
				t.Errorf("got %s, %+v (%v), want %s, %+v", p.Stores[0].State, r, p.Stores[0].Err, c.state, c.rule)
			}
			if got := fmt.Sprint(p.Stores[0].Err); !strings.Contains(got, c.want) {
				t.Errorf("got %q, want it to hold %q", got, c.want)
			}
			t.Log(p.Stores[0].Err)
		})
	}
}

func TestPolicyFileAbsent(t *testing.T) {
	// given
	// ... no file, in no directory
	s := fileStore{path: filepath.Join(t.TempDir(), "none", "device-policy.jsonc")}

	// when
	// ... it is read
	p := read([]store{s}, "1.0.2")

	// then
	// ... there is no policy
	if p.Stores[0].State != Absent || p.Managed() {
		t.Errorf("got %s (%v)", p.Stores[0].State, p.Stores[0].Err)
	}
}

func TestPolicyFileDirectory(t *testing.T) {
	// given
	// ... a directory where the file would be
	path := filepath.Join(t.TempDir(), "device-policy.jsonc")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}

	// when
	// ... it is read
	p := read([]store{fileStore{path: path}}, "1.0.2")

	// then
	// ... it is refused, and locks everything
	if p.Stores[0].State != Untrusted || fmt.Sprint(p.Stores[0].Err) != path+" is not a regular file" {
		t.Errorf("got %s (%v)", p.Stores[0].State, p.Stores[0].Err)
	}
}
