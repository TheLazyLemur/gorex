# Rex parity, phase 2: The `rex` CLI

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The `rex` CLI.

**First task:** phase 0's CLI table: Rex's commands and flags, transcribed
from the CLI Commands page, and a parity test that fails on a command or
flag GoRex lacks or spells differently. See [phase 0](0-checklist.md).

## Status

Done but for what Left lists below, each with the phase that brings it.
Unit 2.1 is done: the CLI table
([cli-commands.txt](cli-commands.txt): 114 commands, 327 flags and 9
aliases, each GoRex lacks marked with the unit or phase that brings it), the
`rex` binary (`cmd/rex`, on Cobra and pflag at the versions Rex's own binary
is built with, so that parsing and usage errors read the same), the global
options, target resolution through `target.resolve`, the exit statuses,
`--json`, and `rex ls`, `version`, `whoami`, `kill` and `server run`. Three
tests check it: `TestCLITableRex` checks the table against the help of the
Rex installed on the machine, `TestCommandTable` checks GoRex's commands and
flags against the table, and `TestCLIDifferential` runs the same command
lines through Rex's CLI and GoRex's against a throwaway Rex, a GoRex server
and no server, comparing exit status, stdout and the shape of stderr with
IDs and ages normalised.

Unit 2.2 is done: `rex new`, `run`, `split`, `send`, `send-key`,
`capture`, `focus`, `zoom`, `move`, `swap` and `resize`, with all their
flags; `resize`, as in Rex, says it is not implemented and exits with 1.
`TestCLIDifferential` runs each against a fresh session and compares what
each CLI left behind too: the sessions' windows, layouts, focus and zoom,
and the text each terminal shows.

Unit 2.3 is done: `rex session`, `window`, `block` and `client`, with all
their subcommands and flags. `window move --to` and its `--focus`, which
move a window to another session with `session.transfer_window`, came with
phase 4 (story 59). `block stream`, as in Rex, says it
is not implemented and exits with 1; `block new` came with the custom blocks
(#307). `TestCLIDifferential` runs each, with
their bad command lines, against the same fresh session as unit 2.2's, and
against sessions with an owned block, a detached block, a zoom and a client
offering actions.

Unit 2.4 is done: `rex events`, `wait`, `api list|describe|call`, `actions`,
`server run|start|status|logs|stop`, `config reload` and `keymap`.
`server run` takes Rex's flags but those of phase 6 (Tailscale, other
listeners, `--no-fs`). Rex 1.1.0-preview.2 dropped `--block-dir` and
`--block-plugin-reload`, so the table no longer lists them. A server started with
`--listen` or `--state-dir` keeps its sessions as Rex keeps them, below the
state directory in `servers/<SHA-256 of its endpoint>/snapshot`, and
`server start` logs to `servers/<SHA-256 of its endpoint>.log` there;
GoRex's own server, on its own socket, keeps them in GoRex's directory as
before. `rex config check` moved to phase 3 (story 53), which has it. An interrupted
command says so and exits with 130. `TestCLIDifferential` runs its cases in
runs at once, each CLI against a server of its own, and can interrupt a
command once it has seen what was done while it ran; each CLI starts and
stops a server of its own kind with `server start` and `stop`.

Unit 2.5 is done: `rex completion` for bash, zsh, fish, PowerShell and
nu (story 31), `rex terminfo status|setup|remove|show` (story 32), and the
app carrying `rex`, first on its terminals' `PATH` with `REX_BIN_DIR` set
(stories 24 and 25). `TestCLIDifferential` compares the completion scripts
byte for byte, what `rex __complete` completes, and every command's flags,
names and order; `TestNuCompletion` runs both CLIs' Nushell scripts in
`nu`. The terminfo cases run each CLI in a home of its own, through an
`ssh` that reads that home's configuration alone, through every state
`setup` and `remove` lead to, with recorded hosts and with ssh
configuration of the account's own, and compare what each prints and the
files each leaves, as ssh and terminfo read them.
`TestTerminfoAcrossApps` checks that one setup serves both apps, and
`TestTerminalType` that a server started where the entry is safe gives
`TERM=xterm-rex`. `tools/terminfo-system-diff.sh` runs `setup --system`
and `remove --system` of Rex's Linux CLI and of GoRex's in a Linux
container each, as root and as an account without root, and compares what
each prints and leaves in `/usr/share/terminfo` and `/etc/ssh`, then what
`status` says to an account once there is an ssh to ask; it skips where
there is no docker. `tools/terminfo-system-diff-freebsd.sh` does the same
on a FreeBSD machine it is given a command to reach, where `--system` also
adds and removes an Include line at the top of `/etc/ssh/ssh_config`. A command of commands now refuses one it does not have,
with status 2, as Rex's do; before, GoRex printed its help.

Left, with the phase that brings it:

- `rex do` (phase 3, story 26).
- `rex skill` (phase 5).
- `rex open`, `cp`, `forward`, `hosts`, `server install`, `uninstall` and
  `tailscale`, `server run|start`'s listener and Tailscale flags, and `-S`
  naming a host (phase 6).
- `rex login-server` is out of scope.

Known differences from Rex:

- `-S` and `REX_SERVER` take a `unix://` or `npipe://` address only; host
  labels and other transports come with phase 6's hosts.
- `-v` is counted but shows nothing more, as Rex shows nothing more for the
  commands GoRex has so far.
- `rex version` leaves out `commit` and `built` for a build without version
  control information, as `go run`'s.
- `--autostart` starts GoRex's server only when the server asked for is
  GoRex's own socket.
- Rex's `rex server stop` cannot stop a GoRex server: it finds a server by
  the runtime file Rex's server writes in Rex's own folder, where GoRex
  writes nothing. GoRex's `rex server stop` stops either.
- `server run --exit-empty` stops the server ten minutes after the last
  session and client are gone, as GoRex's app's server does; Rex's waits
  longer than the second and a half a probe watched, by how much unchecked.
- How `keymap` shows a mode's blocked keys is unchecked: no configuration
  file sets any until unit 3.3. How it and `config reload` show a
  diagnostic is checked since unit 3.2.
- `events` shows `client_connection_changed`, `event_dropped` and
  `creator_changed` as Rex's CLI shows `client_performed`, by the name of
  its type, unchecked, as no case makes them.
- Ages past an hour count hours, then days, unchecked against Rex's CLI,
  as no test waits an hour.
- `send`, `send-key` and `capture` do not ask the server first, as Rex's CLI
  does with `session.describe_block`, whether the block is a terminal: a
  block of another creator gets the server's own error, whose status may
  differ from Rex's. GoRex has only terminals until phase 4.
- `run --wait` and `split --wait` exit with status 4 when the connection to
  the server is lost before the program exits; what Rex does then is
  unchecked.
- `rex __complete` with nothing typed lists fewer commands than Rex's, as
  GoRex has fewer; flags of the root, as Rex's, are completed sorted.
- xterm-rex is Rex's entry, byte for byte once compiled, under Rex's
  names, so that one setup serves both apps: its capabilities are those
  of Ghostty at GoRex's libghostty revision, the same as Rex's, and Rex's
  `Pst`, which claims OSC 7501 before GoRex takes it (phase 5). The guard
  and the Include line are Rex's files too; GoRex's guard says the same
  to ssh in GoRex's words, so Rex calls it `stale` and its `setup` writes
  its own, which GoRex takes as current. The system guard of `setup
  --system` is the same: Rex's rules in GoRex's words.
- A server decides its terminals' `TERM` as it starts, as Rex's does, and
  runs `ssh -G` for it only once the entry is found.
- Unchecked against Rex, as nothing here reaches them: `TERMINFO` and `TERMINFO_DIRS` (not followed), a guard of
  home-manager's, an ssh older than OpenSSH 7.8,
  an Include line present but not first (moved to the top), `REX_TERM`
  naming an entry no directory has, and terminfo on Windows.

## User Stories

### CLI (phase 2)

24. As a user, I want `rex` on the `PATH` of every terminal GoRex opens, with `REX_BIN_DIR` set, so that I can use the CLI anywhere inside GoRex. Done: `go tool mygo build` builds `cmd/rex` into the app's resources (`Contents/Resources/bin/rex`, from `resources/<GOOS>-<GOARCH>/bin`), signed with the app; the app's server puts that folder first on each terminal's `PATH` and names it in `REX_BIN_DIR`, and a server `rex server run` or `start` runs puts the folder of that `rex` there, as Rex's server does its own. Outside GoRex's terminals nothing changes. Checked with a built app's own server and CLI, and by `TestRexVariables`. An app built for another platform than the one building it carries a `rex` only once that platform's is built, as the README says.
25. As a user, I want `REX_BLOCK`, `REX_SERVER` and `REX_BIN_DIR` set in every terminal, as Rex sets them, so that commands default to the terminal I type them in. `REX_BLOCK` and `REX_SERVER` are done in phase 1. Done: `REX_BIN_DIR` too, where the server knows its CLI (story 24); none for an app built without its `rex`.
26. As a user, I want the common commands (`rex new`, `ls`, `run`, `split`, `do`, `send`, `send-key`, `capture`, `kill`), so that everyday automation works. Done so far: all but `do`, which runs Lua and comes with phase 3.
27. As a user, I want the layout commands (`rex focus`, `zoom`, `move`, `swap`, `resize`), so that I can rearrange panes from a script. Done: all of them, `resize` failing as Rex's does, since Rex has not made it yet.
28. As a user, I want the resource commands (`rex session …`, `rex window …`, `rex block …`, `rex client …`) with Rex's subcommands and flags, so that every object can be managed from the CLI. Done: all of them, `window move --to` and `--focus` with phase 4's `session.transfer_window`, `--before`, `--after` and `--index` then placing the window in the other session, as in Rex; `block stream` fails as Rex's does, since Rex has not made it yet; `block new` came with the custom blocks (#307).
29. As a user, I want `rex events`, `rex wait`, `rex api list|describe|call` and `rex actions`, so that I can automate and explore the API. Done: all of them; `api list` and `describe` read the server's `GET /api/help`, which now carries Rex's `http` paths, `/llms.html` among them.
30. As a user, I want `rex server run|start|status|logs|stop`, `rex config check|reload`, `rex keymap`, `rex whoami` and `rex version`, so that I can administer the server. Done: all of them, `rex config check` with phase 3 (story 53).
31. As a user, I want `rex completion` for bash, zsh, fish, PowerShell and nu, so that the CLI completes targets and commands. Done: Bash's, zsh's, fish's and PowerShell's scripts are Cobra's, as Rex's are, and the same byte for byte; Nushell's, which Cobra has not, is GoRex's own and completes what Rex's does, as `TestNuCompletion` checks by running both in `nu`. Each asks `rex __complete`, which completes commands, flags and, as in Rex, `-C`'s clients through `target.complete`, each with where it is; Rex completes no other target, nor any positional argument. Commands are listed in Rex's order and a command's flags in the order Rex defines them, which `TestCLIDifferential` checks for every command GoRex has, and, as in Rex, a command of commands refuses one it does not have, with status 2.
32. As a user, I want `rex terminfo status|setup|remove|show` and `rex terminfo host …`, so that remote shells know the terminal's capabilities. Done: `status`, `setup` and `remove`, with all their flags, and `show`, as Rex's: xterm-rex installed in `~/.terminfo` as Rex installs it, the ssh guard in Rex's configuration directory, the Include line at the top of `~/.ssh/config`, checked with `ssh -G`, and a server started where both are in place gives its terminals `TERM=xterm-rex`, or `REX_TERM`'s, as Rex's does; one setup serves both apps. `setup --system` and `remove --system` as Rex's on Linux: the entry in `/usr/share/terminfo` and the guard in `/etc/ssh/ssh_config.d/50-rex.conf`, as root, compared with Rex's Linux CLI in a container. `rex terminfo host install|ls|forget` as Rex's: the entry's source piped to the other machine's `tic` over ssh, ssh's options after `--`, the host recorded as typed and as `ssh -G` resolves it, the guard written again to let it through, and checked with `ssh -G`.
33. As a user, I want targets matched as Rex does (full ID, then case-insensitive label, then position from one, then an ID suffix of at least four characters), so that `-s`, `-w`, `-b` and `-C` mean the same thing. Done so far: every target goes through `target.resolve`, the terminal's `REX_BLOCK` and `REX_SESSION` as its context, each left out when it is not an ID of its kind, as Rex leaves it; `rex kill` resolves its sessions so. `-s`, `-w` and `-b` scope what a command looks in, as written, as Rex sends them; `-C` and `REX_CLIENT` name the client `rex client inspect` shows.
34. As a user, I want an ambiguous target to stop the command, list the matches and exit with status 3, so that a script never acts on the wrong thing. Done so far: all of it, every target resolved before anything changes; the matches list each label, short ID and `where`, and a target not found exits with 3 too, as in Rex.
35. As a user, I want `--json` on listing commands with full IDs, so that output is stable to parse. Done so far: `rex ls`, `version`, `whoami`, `new`, `run` and `split`, and the `--json` of `session`, `window`, `block` and `client`, indented as Rex indents them; `window ls --json` and `block ls --json` need one session, as Rex's do.
36. As a user, I want Rex's exit statuses (0, 1, 2, 3, 4, 130, and the program's own status for `rex wait` and `rex run --wait`), so that shell scripts can branch on them. Done: 0; 1 for a failed command; 2 for a bad command line, with its usage; 3 for a target not found or ambiguous, or a call whose error has status 404, as in Rex; 4 when the server cannot be reached or does not answer within `--timeout`. An interrupted command says so and exits with status 130, as Rex's does. `rex wait`, `rex run --wait` and `split --wait` exit with the program's own status, or 1 with the signal that ended it.
37. As a user, I want the global options (`--autostart`, `-C`, `--color`, `-S`, `--timeout`, `-v`), so that every command takes them. Done so far: all of them, with the limits Status lists; `--color` colours the error label as Rex does.
38. As a user, I want `rex api call` results indented on a terminal and on one line when piped, so that they feed `jq`. Done: `rex api call`'s, and `rex block call`'s, `api list --json`'s and `api describe --json`'s, which print so too; the tests check them piped alone.

## Implementation Decisions

- **The CLI is a client.** `rex` is a thin client of the Server API. It adds
  target resolution (through `target.resolve`), table and `--json` output and
  exit codes, and no logic the API lacks.
