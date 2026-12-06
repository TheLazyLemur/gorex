//go:build darwin || freebsd || linux || windows

package rex

// hostsScenario is phase 6's host list: hosts.put, hosts.list and
// hosts.remove, the checks they make, hosts_changed, and the hosts the
// configuration file declares with rex.host.
var hostsScenario = scenario{"hosts", []call{
	{actor, "hosts.list", `{}`},
	{actor, "hosts.put", `{"host":{"label":"studio","endpoints":["127.0.0.1:7297"]}}`},
	{actor, "hosts.put", `{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"Attic","endpoints":["127.0.0.1:1","10.0.0.1"],"x":1,"icon":"star","added_from":"laptop","host_id":"abc","source":"init.lua:1","updated_at":"2020-01-01T00:00:00Z"}}`},
	{actor, "hosts.put", `{"host":{"x":1,"id":"host:0199abcd-1234-7abc-8def-0123456789ab","label":"Attic","endpoints":["127.0.0.1:1","10.0.0.1"],"icon":"star","added_from":"laptop","host_id":"abc"}}`},
	{actor, "hosts.put", `{"host":{"label":"STUDIO","endpoints":["127.0.0.1:2"]}}`},
	{actor, "hosts.put", `{"host":{"label":"u","endpoints":["unix:///tmp/no.sock"]}}`},
	{actor, "hosts.put", `{"host":{"label":"v","endpoints":["bad endpoint"]}}`},
	{actor, "hosts.put", `{"host":{"label":"v","endpoints":["ws://127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"label":"v","endpoints":[]}}`},
	{actor, "hosts.put", `{"host":{"label":"v"}}`},
	{actor, "hosts.put", `{"host":{"label":" v","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"label":"","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"label":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"label":"éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"id":"bad","label":"w","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{"host":{"id":"host:abc","label":"w","endpoints":["127.0.0.1:3"]}}`},
	{actor, "hosts.put", `{}`},
	{actor, "hosts.list", `{}`},
	{actor, "hosts.remove", `{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}`},
	{actor, "hosts.remove", `{"id":"host:0199abcd-1234-7abc-8def-0123456789ab"}`},
	{actor, "hosts.remove", `{}`},
	{actor, "hosts.remove", `{"id":"bad"}`},
	{actor, "config.use", `{"init.lua":{"text":"rex.host{label=\"attic\", endpoints={\"127.0.0.1:4\"}}\nrex.host{label=\"b\", endpoints={\"127.0.0.1:5\"}, icon=\"star\", id=\"host:0199abcd-1234-7abc-8def-0123456789ab\", x=1}\nrex.host{label=\"Attic\", endpoints={\"127.0.0.1:6\"}}\nrex.host{label=\"c\"}\nrex.host{label=\"d\", endpoints={\"ws://x\"}}\nrex.host{endpoints={\"127.0.0.1:7\"}}\nrex.host(\"f\", \"127.0.0.1:8\")\nrex.host{label=\"g\", endpoints=\"127.0.0.1:9\"}\nrex.host{label=\"h\", endpoints={\"127.0.0.1:10\"}, host_id=\"hh\", added_from=\"me\"}\nrex.host{label=\"Studio\", endpoints={\"127.0.0.1:11\"}}\nrex.host{label=\"ok\", endpoints={\"127.0.0.1:12\"}, id=\"host:0199abcd-1234-7abc-8def-0123456789ac\"}\nrex.host{label=\"n\", endpoints={1}}\nrex.host{label=\"e\", endpoints={}}\nrex.host{label=5, endpoints={\"127.0.0.1:13\"}}\nrex.host{label=\"  z\", endpoints={\"127.0.0.1:14\"}}\nrex.host{label=\"y\", endpoints={\"127.0.0.1:15\"}, id=\"bad\"}\n"}}`},
	{actor, "server.config_reload", `{}`},
	{actor, "hosts.list", `{}`},
	{actor, "hosts.put", `{"host":{"label":"ATTIC","endpoints":["127.0.0.1:16"]}}`},
	{actor, "hosts.put", `{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ac","label":"ok","endpoints":["127.0.0.1:17"]}}`},
	{actor, "hosts.list", `{}`},
	{actor, "hosts.remove", `{"id":"host:0199abcd-1234-7abc-8def-0123456789ac"}`},
	{actor, "hosts.list", `{}`},
	{actor, "server.config_reload", `{}`},
	{actor, "hosts.put", `{"host":{"id":"host:0199abcd-1234-7abc-8def-0123456789ac","label":"ok","endpoints":["127.0.0.1:18"]}}`},
	{actor, "config.use", `{"init.lua":{"text":""}}`},
	{actor, "server.config_reload", `{}`},
	{actor, "hosts.list", `{}`},
}}

func init() { scenarios = append(scenarios, hostsScenario) }
