package devicepolicy

import "golang.org/x/sys/windows/registry"

// platformStores are Windows's: the registry value Group Policy or
// Intune sets. Rex 1.0.2-preview.2 reads a policy file on Windows too,
// whose path its binary does not show; GoRex reads none there.
func platformStores() []store {
	return []store{registryStore{root: registry.LOCAL_MACHINE, name: "HKLM", path: `SOFTWARE\Policies\Superlogical\Rex`}}
}
