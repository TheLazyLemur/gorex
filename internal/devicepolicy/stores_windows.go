package devicepolicy

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// platformStores are Windows's, in the order Rex 1.0.2-preview.2 lists
// them: a file in Program Files, then the registry value Group Policy
// or Intune sets.
func platformStores() []store {
	f := fileStore{}
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err != nil {
		f.err = fmt.Errorf("finding the Program Files folder: %w", err)
	} else {
		f.path = filepath.Join(dir, "Rex", "device-policy.jsonc")
	}
	return []store{f, registryStore{root: registry.LOCAL_MACHINE, name: "HKLM", path: `SOFTWARE\Policies\Superlogical\Rex`}}
}
