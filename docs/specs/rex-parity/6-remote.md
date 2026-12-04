# Rex parity, phase 6: Remote

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Remote: listeners, hosts, Tailscale, `rex server install` over SSH, `ssh://` hosts and their logins in the app, links and files between machines, port forwarding from links, Linux and FreeBSD servers.

## User Stories

### Remote (phase 6)

78. As a user, I want a GoRex server to run on Linux and FreeBSD, so that I can use a remote machine as a host.
79. As a user, I want the server to listen only on Unix sockets by default, and to add network listeners (`--listen`, `--extra-listen` with `unix://`, `tailnet://`, `tailnet-serve://`, plain HTTP only with `--allow-anonymous`), so that remote access is explicit and safe. Done so far (6.1): `--extra-listen` with `unix://` sockets, and TCP addresses (`host:port`, `http://host:port`) only with `--allow-anonymous`, refused otherwise as Rex refuses them (`server start` reports the server it would start stopping, as Rex's); `server.status` lists each listener after the socket, with its addresses, transport and admission; a TCP client is `anonymous` over `tcp` with its address, and may not call local-only methods. Checked against a throwaway Rex (TestCLIDifferential's started cases) and by TestExtraListeners, on loopback only. Left: `--listen` takes a `unix://` socket alone (Rex's takes a TCP address too), and `tailnet://`/`tailnet-serve://` wait for Tailscale (83).
80. As a user, I want to reach a remote server over a forwarded SSH socket, so that I can use it without opening a port.
81. As a user, I want hosts (`rex hosts list|add|edit|remove|check`, `rex.host{…}`, `rex home`, and the `hosts.list`, `hosts.put` and `hosts.remove` methods) and Switch Host, Add Remote Host and Remove Host in the app, so that I can move between servers. Done so far (6.1): `hosts.list`, `hosts.put`, `hosts.remove` and `hosts_changed` as Rex's: the hosts put kept as sent in `overlay/hosts/everywhere.json` of the state directory, Rex's checks, conflicts, hash and order; `rex.host{…}` declarations with Rex's diagnostics and IDs (a UUID of version 5 of the label, ignoring case, in Rex's namespace), hidden by `hosts.remove` and replaced by a put of their ID; a reload that changes the list sends `hosts_changed` after `keymap_changed`. TestDifferential's hosts scenario checks every step against a throwaway Rex. The CLI half too: `rex hosts list|add|edit|remove|check` and the hidden `rex home` (`set`, `unset`) follow a home as Rex's do (REX_HOME, else `home.json` in GoRex's directory, else this machine's own server), merge this machine's hosts with its label winning, keep a copy of an away home's list and hold changes for it, sent the next time it is reached, and remember the endpoint each host answered at; TestCLIDifferentialHosts compares every command against Rex's CLI with loopback and socket endpoints alone, TestHostsHeldForHome the sending of held changes. App: lane A (Switch Host, Add Remote Host, Remove Host).
82. As a user, I want `rex -S <host>` to act on another server, so that the CLI works across machines. Done so far (6.1): `-S` and `REX_SERVER` take a host's label (ignoring case, from the hosts `rex hosts` lists), a TCP address (`host:port`, tried over HTTPS then HTTP; `http://`, `https://`), or a bare name (tried at HTTPS's port and Rex's 7297) as Rex's CLI does, with Rex's errors; checked between two local test servers, a socket and a loopback address, by TestCLIDifferentialHosts. Left: `ssh://` (unit 6.2).
83. As a user, I want Tailscale built into the server (`rex server tailscale on|off|login|logout|rename|pair`, and the `server.tailscale.*` methods), so that devices on my tailnet can connect.
84. As a user, I want `rex server install ssh://…` and `rex server uninstall`, so that I can set up a remote server from my Mac.
85. As a user, I want a client whose connection drops to show it and reconnect (`client_connection_changed`), so that a flaky network doesn't lose my place.

### From Rex's changelog (phase 6)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

110. As a user, I want `ssh://[user@]host` hosts that start a server there when none runs, ask me the login's questions (passphrase, password, PIN, host key, second factor) in the app, share one login between commands and report a refused key or a jump host's error once, so that I can reach any machine I can ssh to as Rex does.
111. As a user on a remote host, I want new terminals to get `BROWSER=rex-open`, unless `REX_BROWSER=off`, and `client.url.open` to work from a remote host, so that programs there open links in my local browser.
112. As a user, I want `⌘`-click on a remote file's path to download it without overwriting my edits, asking first for risky types, `⌘Y` and `⇧⌘`-click to preview it, and files I drop or paste into a remote terminal uploaded with progress, up to 2 GB, their paths typed in, so that files move as they do in Rex (`download_begin`, `upload_begin`, story 11).
113. As a user of a Linux server, I want terminals to get `/etc/environment`, each run in a cgroup of its own, start in my home folder when the one asked for cannot be entered, and the server's state on a shared NFS home kept per machine, so that a GoRex server on Linux behaves as Rex's.
114. As a user, I want `⌘`-click on a `localhost` link printed on a remote host to forward its port and open it here, and `rex forward open`, so that a remote development server opens in one click.
