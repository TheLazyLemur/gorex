//go:build darwin || linux

package rex

// serverScenarios are the differential test's scenarios of the server's
// own methods.
var serverScenarios = []scenario{
	{"whoami and config_reload", []call{
		{actor, "server.whoami", `{}`},
		{stranger, "server.whoami", `{}`},
		{actor, "server.config_reload", `{}`},
		{stranger, "server.config_reload", `{"extra":true}`},
	}},
}
