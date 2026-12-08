package devicepolicy

func platformStores() []store {
	return []store{fileStore{path: "/etc/rex/device-policy.jsonc"}}
}
