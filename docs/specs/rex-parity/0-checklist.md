# Rex parity, phase 0: Parity checklist

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** A parity checklist derived from the reference pages, and a parity test that enforces the action table.

**Status:** not a phase of its own any more. The `help.all` check below is
phase 1's `TestParity`, which compares every method and event schema with
an installed Rex. The CLI command table, the first task of
[phase 2](2-cli.md), is [cli-commands.txt](cli-commands.txt), checked
against an installed Rex's help and against GoRex's CLI. The action table,
the first task of [phase 3](3-actions-lua.md), is
[mac-actions.txt](mac-actions.txt), checked against an installed Rex app and
against GoRex's action registry. Each table is the test its
phase finishes against.

## Testing Decisions

- **Parity test.** A table of Rex's Mac actions (name, group and default
  macOS shortcut), transcribed from the reference page, is checked against
  the action registry. A missing action, or one whose name or default
  shortcut differs, fails the test, except for actions the [parent spec](README.md#out-of-scope) places out of
  scope, which are listed in the table as excluded. The same applies to
  `rex api list` against the Server API Methods page, and to the CLI's
  commands against the CLI Commands page.
- **Where the parity tables come from.** Rex's docs and what a Rex server
  serves carry no licence, so nothing of theirs is committed. The tables are
  transcribed and cite their source. Rex's Mac app has more actions than its
  docs page lists (185 action names in the app, copy mode among them), so the
  action table is checked against an installed app's list as well.
- **`help.all` against Rex.** Where Rex is installed, a check compares the
  method names and schemas from Rex's `help.all` with GoRex's, without storing
  Rex's copy. It is how a newer Rex's differences are found.
