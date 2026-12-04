# Rex parity, phase 2: The `rex` CLI

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The `rex` CLI.

**First task:** phase 0's CLI table: Rex's commands and flags, transcribed
from the CLI Commands page, and a parity test that fails on a command or
flag GoRex lacks or spells differently. See [phase 0](0-checklist.md).

## Status

In progress. Unit 2.1 is done: the CLI table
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
their subcommands and flags but `window move --to` and its `--focus`, which
move a window to another session with `session.transfer_window` and come
with phase 4 (story 59). `block new` and `block stream`, as in Rex, say they
are not implemented and exit with 1. `TestCLIDifferential` runs each, with
their bad command lines, against the same fresh session as unit 2.2's, and
against sessions with an owned block, a detached block, a zoom and a client
offering actions.

Left, and known differences from Rex:

- `-S` and `REX_SERVER` take a `unix://` or `npipe://` address only; host
  labels and other transports come with phase 6's hosts.
- `-v` is counted but shows nothing more, as Rex shows nothing more for the
  commands GoRex has so far.
- `rex version` leaves out `commit` and `built` for a build without version
  control information, as `go run`'s.
- `--autostart` starts GoRex's server only when the server asked for is
  GoRex's own socket, with `rex server run`, which takes none of its flags
  until unit 2.4.
- Ages past an hour count hours, then days, unchecked against Rex's CLI,
  as no test waits an hour.
- `send`, `send-key` and `capture` do not ask the server first, as Rex's CLI
  does with `session.describe_block`, whether the block is a terminal: a
  block of another creator gets the server's own error, whose status may
  differ from Rex's. GoRex has only terminals until phase 4.
- `run --wait` and `split --wait` exit with status 4 when the connection to
  the server is lost before the program exits; what Rex does then is
  unchecked.

## User Stories

### CLI (phase 2)

24. As a user, I want `rex` on the `PATH` of every terminal GoRex opens, with `REX_BIN_DIR` set, so that I can use the CLI anywhere inside GoRex.
25. As a user, I want `REX_BLOCK`, `REX_SERVER` and `REX_BIN_DIR` set in every terminal, as Rex sets them, so that commands default to the terminal I type them in. `REX_BLOCK` and `REX_SERVER` are done in phase 1.
26. As a user, I want the common commands (`rex new`, `ls`, `run`, `split`, `do`, `send`, `send-key`, `capture`, `kill`), so that everyday automation works. Done so far: all but `do`, which runs Lua and comes with phase 3.
27. As a user, I want the layout commands (`rex focus`, `zoom`, `move`, `swap`, `resize`), so that I can rearrange panes from a script. Done: all of them, `resize` failing as Rex's does, since Rex has not made it yet.
28. As a user, I want the resource commands (`rex session …`, `rex window …`, `rex block …`, `rex client …`) with Rex's subcommands and flags, so that every object can be managed from the CLI. Done: all of them, but `window move --to` and `--focus`, which need `session.transfer_window` (phase 4); `block new` and `block stream` fail as Rex's do, since Rex has not made them yet.
29. As a user, I want `rex events`, `rex wait`, `rex api list|describe|call` and `rex actions`, so that I can automate and explore the API. Done so far: `rex api list|describe|call` and `rex actions`; `api list` and `describe` read the server's `GET /api/help`, which now carries Rex's `http` paths, `/llms.html` among them.
30. As a user, I want `rex server run|start|status|logs|stop`, `rex config check|reload`, `rex keymap`, `rex whoami` and `rex version`, so that I can administer the server. Done so far: `rex server status`, `config reload`, `keymap`, `whoami` and `version`. `rex config check` comes with phase 3 (story 53): it loads `init.lua` itself, and even with no file reports Rex's built-in Program Resume rules, which GoRex has not.
31. As a user, I want `rex completion` for bash, zsh, fish, PowerShell and nu, so that the CLI completes targets and commands.
32. As a user, I want `rex terminfo status|setup|remove|show` and `rex terminfo host …`, so that remote shells know the terminal's capabilities.
33. As a user, I want targets matched as Rex does (full ID, then case-insensitive label, then position from one, then an ID suffix of at least four characters), so that `-s`, `-w`, `-b` and `-C` mean the same thing. Done so far: every target goes through `target.resolve`, the terminal's `REX_BLOCK` and `REX_SESSION` as its context, each left out when it is not an ID of its kind, as Rex leaves it; `rex kill` resolves its sessions so. `-s`, `-w` and `-b` scope what a command looks in, as written, as Rex sends them; `-C` and `REX_CLIENT` name the client `rex client inspect` shows.
34. As a user, I want an ambiguous target to stop the command, list the matches and exit with status 3, so that a script never acts on the wrong thing. Done so far: all of it, every target resolved before anything changes; the matches list each label, short ID and `where`, and a target not found exits with 3 too, as in Rex.
35. As a user, I want `--json` on listing commands with full IDs, so that output is stable to parse. Done so far: `rex ls`, `version`, `whoami`, `new`, `run` and `split`, and the `--json` of `session`, `window`, `block` and `client`, indented as Rex indents them; `window ls --json` and `block ls --json` need one session, as Rex's do.
36. As a user, I want Rex's exit statuses (0, 1, 2, 3, 4, 130, and the program's own status for `rex wait` and `rex run --wait`), so that shell scripts can branch on them. Done so far: 0; 1 for a failed command; 2 for a bad command line, with its usage; 3 for a target not found or ambiguous, or a call whose error has status 404, as in Rex; 4 when the server cannot be reached or does not answer within `--timeout`. An interrupted command ends by SIGINT, which shells report as 130. `rex run --wait` and `split --wait` exit with the program's own status, or 1 with the signal that ended it; `rex wait` comes with unit 2.4.
37. As a user, I want the global options (`--autostart`, `-C`, `--color`, `-S`, `--timeout`, `-v`), so that every command takes them. Done so far: all of them, with the limits Status lists; `--color` colours the error label as Rex does.
38. As a user, I want `rex api call` results indented on a terminal and on one line when piped, so that they feed `jq`. Done: `rex api call`'s, and `rex block call`'s, `api list --json`'s and `api describe --json`'s, which print so too; the tests check them piped alone.

## Implementation Decisions

- **The CLI is a client.** `rex` is a thin client of the Server API. It adds
  target resolution (through `target.resolve`), table and `--json` output and
  exit codes, and no logic the API lacks.
