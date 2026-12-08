package devicepolicy

func platformStores() []store {
	return []store{fileStore{path: "/usr/local/etc/rex/device-policy.jsonc"}}
}
