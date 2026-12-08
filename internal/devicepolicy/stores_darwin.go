package devicepolicy

func platformStores() []store {
	return []store{fileStore{path: "/Library/Application Support/rex/device-policy.jsonc"}, profileStore{}}
}
