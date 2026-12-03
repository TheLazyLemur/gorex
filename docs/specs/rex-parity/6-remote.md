# Rex parity, phase 6: Remote

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Remote: listeners, hosts, Tailscale, `rex server install` over SSH, Linux and FreeBSD servers.

## User Stories

### Remote (phase 6)

78. As a user, I want a GoRex server to run on Linux and FreeBSD, so that I can use a remote machine as a host.
79. As a user, I want the server to listen only on Unix sockets by default, and to add network listeners (`--listen`, `--extra-listen` with `unix://`, `tailnet://`, `tailnet-serve://`, plain HTTP only with `--allow-anonymous`), so that remote access is explicit and safe.
80. As a user, I want to reach a remote server over a forwarded SSH socket, so that I can use it without opening a port.
81. As a user, I want hosts (`rex hosts list|add|edit|remove|check`, `rex.host{…}`, `rex home`, and the `hosts.list`, `hosts.put` and `hosts.remove` methods) and Switch Host, Add Remote Host and Remove Host in the app, so that I can move between servers.
82. As a user, I want `rex -S <host>` to act on another server, so that the CLI works across machines.
83. As a user, I want Tailscale built into the server (`rex server tailscale on|off|login|logout|rename|pair`, and the `server.tailscale.*` methods), so that devices on my tailnet can connect.
84. As a user, I want `rex server install ssh://…` and `rex server uninstall`, so that I can set up a remote server from my Mac.
85. As a user, I want a client whose connection drops to show it and reconnect (`client_connection_changed`), so that a flaky network doesn't lose my place.
