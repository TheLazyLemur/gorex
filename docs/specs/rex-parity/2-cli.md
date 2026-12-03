# Rex parity, phase 2: The `rex` CLI

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The `rex` CLI.

**First task:** phase 0's CLI table: Rex's commands and flags, transcribed
from the CLI Commands page, and a parity test that fails on a command or
flag GoRex lacks or spells differently. See [phase 0](0-checklist.md).

## User Stories

### CLI (phase 2)

24. As a user, I want `rex` on the `PATH` of every terminal GoRex opens, with `REX_BIN_DIR` set, so that I can use the CLI anywhere inside GoRex.
25. As a user, I want `REX_BLOCK`, `REX_SERVER` and `REX_BIN_DIR` set in every terminal, as Rex sets them, so that commands default to the terminal I type them in. `REX_BLOCK` and `REX_SERVER` are done in phase 1.
26. As a user, I want the common commands (`rex new`, `ls`, `run`, `split`, `do`, `send`, `send-key`, `capture`, `kill`), so that everyday automation works.
27. As a user, I want the layout commands (`rex focus`, `zoom`, `move`, `swap`, `resize`), so that I can rearrange panes from a script.
28. As a user, I want the resource commands (`rex session …`, `rex window …`, `rex block …`, `rex client …`) with Rex's subcommands and flags, so that every object can be managed from the CLI.
29. As a user, I want `rex events`, `rex wait`, `rex api list|describe|call` and `rex actions`, so that I can automate and explore the API.
30. As a user, I want `rex server run|start|status|logs|stop`, `rex config check|reload`, `rex keymap`, `rex whoami` and `rex version`, so that I can administer the server.
31. As a user, I want `rex completion` for bash, zsh, fish, PowerShell and nu, so that the CLI completes targets and commands.
32. As a user, I want `rex terminfo status|setup|remove|show` and `rex terminfo host …`, so that remote shells know the terminal's capabilities.
33. As a user, I want targets matched as Rex does (full ID, then case-insensitive label, then position from one, then an ID suffix of at least four characters), so that `-s`, `-w`, `-b` and `-C` mean the same thing.
34. As a user, I want an ambiguous target to stop the command, list the matches and exit with status 3, so that a script never acts on the wrong thing.
35. As a user, I want `--json` on listing commands with full IDs, so that output is stable to parse.
36. As a user, I want Rex's exit statuses (0, 1, 2, 3, 4, 130, and the program's own status for `rex wait` and `rex run --wait`), so that shell scripts can branch on them.
37. As a user, I want the global options (`--autostart`, `-C`, `--color`, `-S`, `--timeout`, `-v`), so that every command takes them.
38. As a user, I want `rex api call` results indented on a terminal and on one line when piped, so that they feed `jq`.

## Implementation Decisions

- **The CLI is a client.** `rex` is a thin client of the Server API. It adds
  target resolution (through `target.resolve`), table and `--json` output and
  exit codes, and no logic the API lacks.
