# Rex parity, phase 3: Actions, keys and Lua

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Rex's action names and default shortcuts; `init.lua` with bindings, sequences, modes and custom actions; `rex do` scripts and Lua events.

**First task:** phase 0's action table: Rex's Mac actions (name, group and
default shortcut), transcribed from the Mac Actions page and checked against
an installed Rex app's own list, and a parity test against GoRex's action
registry. See [phase 0](0-checklist.md).

## Status

Done but for what later phases bring: `rex.set` and `rex.match` (phase
5), `rex.host`, `rex.server` and `rex.servers` (phase 6), the actions the
action table marks for phases 4 to 7, and runs on Linux and Windows,
which waited for a Docker that was not running. Unit 3.5 brought font
size per block, Change Shortcut… (story 54), `pane.split` and
`pane.focus` with a direction, and a check of every row of the "Where
Each Function Works" table (story 52), each below.

Unit 3.1 is done: the action table
([mac-actions.txt](mac-actions.txt): Rex's 232 Mac actions, each GoRex
lacks marked with the unit or phase that brings it, the out-of-scope ones
and the one Rex's installed app has not yet marked so), the app's action
registry (`actions.go`), Rex's default keys on macOS, and the palette under
Rex's groups. `TestActionTableRex` checks the table's names against an
installed Rex app's binary, `TestActionTable` checks the registry's names,
titles, groups, order and default keys against the table, and
`TestRexKeys`, `TestPaletteGroups` and `TestPerform` check that the keys,
the palette and `client.perform` run the registry's actions.

GoRex's commands Rex has no action for are gone: Clear Screen and
Scrollback, Clear Scrollback and Quit and End All Sessions, as the parent
spec decides, and Restart Shell in Pane, Move Divider and the three
Appearance commands, which were GoRex's own names. View ▸ Appearance keeps
choosing the appearance until phase 7 brings Rex's settings.

Unit 3.2 is done: the Lua runtime (`internal/rexlua`, gopher-lua 1.1.2,
the version Rex's binary names; Rex's own fork of it differed in nothing
the tests reach), `init.lua` where Rex looks for it, which the server
loads as it starts and again at each `server.config_reload` (`rex config
reload`, and the app's Reload Config, `client.config.reload`), and `rex
config check`, which loads a file in the CLI itself, as Rex's does, with
no server needed. What each load finds wrong comes back as Rex reports
it: an error that stops the file at the line of the file it was raised
in, one raised in a module with its whole message, a syntax error at its
line or at the end; a call that fails or warns at the line that made it.
The server reports the last load's hash and diagnostics in
`client.keymap`, `server.status` and `keymap_changed`, whether or not the
file ran to its end. Lua runs as Rex's does: the standard library, modules
from the file's directory alone, `io.popen`, `os.execute` and `os.exit`
raising errors. The rex table follows Rex's "Where Each Function Works"
table (`where` in `internal/rexlua/where.go`, all four contexts): while the
file loads, `rex.call`, `rex.session.*` and `rex.block.call` fail with a
warning, `rex.invoke` warns and fails, `rex.on` warns once for all its
handlers, `rex.client.queue` raises an error, and the script-only names
are nil. `TestCLIDifferential` runs `rex config check`, `config reload` and
`keymap` through Rex's CLI and GoRex's on files of each kind, against a
throwaway Rex, a GoRex server and no server; the differential test's
"configuration file" scenario and `TestConfigAtStart` compare what Rex's
server and GoRex's report for the same files; `TestReloadConfig` runs the
app's action.

Known differences from Rex:

- The diagnostics Rex writes itself, as for `rex.call` while the file
  loads or a module not found, and `rex config check`'s notes under its
  counts, are in GoRex's own words; Lua's own messages are Rex's, byte for
  byte.
- The hash covers the modules a file requires in GoRex's own way: Rex's
  is the SHA-256 of the file when it requires none, as GoRex's is, but
  how it adds a module's text is unknown, so the two differ once one is
  required.
- `rex config check` shows Rex's built-in Program Resume rules alone, and
  no settings: `rex.set` comes with phase 5.
- `rex.servers`/`rex.server` (phase 6) are not in the rex table;
  `rex.ui` came with phase 4 (story 105).
- Rex's changelog showed that Rex's fork of gopher-lua fixes some 45 of
  stock gopher-lua's departures from Lua 5.1, which the tests above
  predate, and that `os.exit` ends a `rex do` script: phase 4's unit 4.8
  brought both (stories 94 and 95).

Unit 3.3 is done. Its server half: keys spelt and read as Rex reads them
(`internal/keys`: Rex's modifiers and their other names, its key names,
its W3C codes in brackets, sequences joined with `>`, a mode before a
slash, and Rex's message for each mistake), shared by the configuration
file, the server's keymap and `client.key`, and its codes by the CLI's
`send-key`;
`rex.bind` for actions, actions with arguments and Lua functions,
`rex.unbind` in each of its forms, `rex.mode`, `rex.bindings` and
`rex.modes`, and `rex config check`'s counts of bindings, removals and
modes; the configuration file's layer of `client.keymap`, between a
client's defaults and its overrides, with Rex's checks (a binding the
same layer already has, an unknown action, a block action or method's
arguments, a mode declared with nothing bound, a binding that enters no
mode, a key that both runs a binding and starts a sequence); a load
that stops with an error leaving the keymap of the last load that read
a file to its end, or with none, its own bindings, as Rex's does; and
`client.key` running the functions bound to a key, the latest first,
until one returns true, for 5 seconds at most; and, as Rex, a
configuration file that runs for more than 5 seconds is stopped where it
is, as one that raises an error. `TestCLIDifferential`'s config run and
the differential test's "key bindings" scenario compare each with a
throwaway Rex.

Its app half: the app sends its default keys to `client.keymap` as the
layer beneath the configuration file, declares its actions with Rex's
argument types (`client.tab.goto`'s `index`, `pane.resize`'s `direction`
and `amount`, `client.mode.enter`'s `name` and `once`), and runs what
the server resolves, again at each `keymap_changed`: the first binding
of a key whose action it can perform, a sequence waiting for its next
key, Escape ending it; `client.mode.enter`, `client.mode.exit` and
`client.mode.exit_all`, the latest mode entered tried first, an
exclusive one taking every key, a blocked key doing nothing, Escape
leaving the mode, and `once`; a key bound to a Lua function sent to
`client.key` with its sequence's keys before it. The menus, the
palette and the tooltips show the keys the keymap gives. While a
sequence waits or a mode is entered, the app keeps the keyboard from
the terminal, which mygo would give each key's text even when a
shortcut takes the key, and sends a key a mode that is not exclusive
leaves to the focused block through `client.key`. `TestConfigKeys`
presses keys a configuration file binds.

Known differences from Rex in unit 3.3: the warnings and errors about
keys that Rex words in sentences of its own (a duplicate, a sequence
that never starts, a mode with nothing bound, rex.mode's options,
rex.unbind's tables, the arguments of a binding) are in GoRex's own
words; the short ones (`unknown key "foo"`, `expected a string, got
table`) are Rex's. A function bound to a key calls only what the "Where
Each Function Works" table lets it once the file has loaded, and
`rex.session.*` and the other calls come with unit 3.4. In the app, a
key named by its place, as `cmd+[KeyA]`, is the key a US layout has
there, and a key a mode sends to the block types what a US layout
types (story 96 brings Rex's handling of other layouts); keys mygo does
not have (F13 to F25, the numeric keypad, Pause, Caps Lock) cannot be
bound in the app. What Rex's app does with a key that does not go on
from a waiting sequence is not documented: GoRex's ends the sequence
and drops the key.

Unit 3.4 is done. `rex do` runs an action or a script as
Rex's does: a name ending in `.lua`, with a slash, or `-` is a script,
read from the file or standard input, or `-e` code; anything else an
action. A script runs in the CLI, as this client, in the session and
block of `-s`, `-b` or the terminal, with `KEY=VALUE` arguments typed
as JSON, or `--args`, in `rex.args`; what it returns is printed as JSON,
indented with `--json`; an error ends it with status 1, `rex.stop` with
its code even inside `pcall`. Its handlers and timers then run, one at a
time, after Rex's `listening:` or `running:` line, until it has none,
stops, its session ends or `--for` runs out, `--fail-fast` ending it at
the first that fails. The script API works in a script as Rex's does:
`rex.call`, `rex.session.*` and `rex.block.call` fill in the session and
block and fail with Rex's `stream response "control-N" failed: ...
(status=... code=...)`; `rex.layout.*`, `rex.json.encode|decode` with
Rex's arrays, objects and nulls, `rex.log`, `rex.exec` and
`rex.exec.start` with each option and result field, `rex.sleep`,
`rex.wait`, `rex.on`, `rex.after`, `rex.every` (1,024 at most),
`rex.args`, `rex.session_id`, `rex.block_id`; `rex.action` and
`rex.invoke` of a script's own actions, else the server's;
`rex.client.queue` performing at once on the app. The configuration
file's actions (`rex.action`, with Rex's checks, shorthand argument
types made a JSON Schema, and categories) are listed by `client.keymap`,
`rex actions` and `rex config check`, run by `client.action` as the
asking client, with Rex's `ctx`, result, queued `client_actions`, error
codes and 30-second limit, `rex.invoke` of the file's own actions and
`rex.exec`; `rex do NAME` runs one, its `KEY=VALUE` arguments typed and
checked by its schema, and then the client actions it queued; `rex do
FILE --action NAME` runs a file's action without the server loading it;
`rex do` of a block's action, or of a client's, which the app connected
last performs. The app runs the server's actions from keys and lists
the file's in the palette under their categories, then performs the
client actions they queue. `TestCLIDifferential`'s "do" run (and its
no-server cases) compares each command line with Rex's CLI against a
throwaway Rex and a GoRex server; the differential test's
"configuration actions" scenario compares `client.action` step by step,
and what a function bound to a key may call once the file has loaded;
`TestCustomActions` runs an action from a key and the palette.
`session.describe_block` now lists a method's actions, as Rex's does,
which Rex's CLI reads to refuse arguments to a block's action.

Known differences from Rex in unit 3.4: the messages Rex writes in
sentences of its own (a call's server message within Rex's frame, a
program that cannot start, a mistake in `rex.action`, `rex.exec`'s
options, a timer's or `rex.stop`'s arguments) are GoRex's own words;
`rex.match` (phase 5), `rex.server` and `rex.servers` (phase 6) and
`rex.ui` (Rex's Custom UI, phase 4) are not in the rex table. An action holds the
file's Lua while it runs, so keys bound to functions wait on one waiting
for a program (since phase 4, an action waiting for a `rex.ui` answer
lets the file's Lua go). A reload ends a running action, its program
too, which fails with `conflict` as Rex's does
(`TestDifferentialReloadEndsAction`). Output
given to an `rex.exec.start` function arrives while `h:wait` waits.
`rex do` has a client's action performed, as Rex's CLI does, by the client
`-C` or `REX_CLIENT` names, which must be found before anything runs,
else by the only app connected; with none or several it fails with
`no client is targeted. Use -C.`. A block event's `ev`, as a probe of Rex found, is
`block_event`'s fields (`creator_name` too, `type` `block_event`, `source`
`session`) with its own payload's beside them; its handlers run those of
its own names in the order they were set, then those of `block_event`.

`client.set_script` loads a client's scripts into the server, as Rex's
does: in one Lua state per client, without `print`, `require`, `io`,
`os` and what else reaches files, programs or Lua itself, nor
`rex.exec`, the timers or `rex.args`; their calls run as the client.
What they bind is a layer of the client's keymap above the
configuration file's, with their diagnostics; `client.key` gives a key
to their functions before the file's; their `rex.on` handlers run for
the events of the sessions the client attached to; the actions they
define run nowhere, and `rex.invoke` reaches neither theirs nor the
file's. Scripts that fail to load, raise an error or run for 5 seconds
fail the call with `bad_request` and leave those before. The
differential test's "client scripts" scenario compares each step with a
throwaway Rex.

Their handlers fall behind by 64 events at most, counting only events
they handle, as Rex's: the first event that finds them further behind is
missed and told in `client_script_events_dropped`, to the client and to
connections hearing every event, once until an event finds room again,
so scripts that catch up by one and fall behind again are told again
(`TestDifferentialScriptsFallBehind`).

Known differences in client scripts: `rex.host` and `rex.set` do nothing
without Rex's warnings, until phases 5 and 6 bring them.

Left: `rex.set` and `rex.match` with phase 5; `rex.host` with phase 6.

Unit 3.5 is done. A configuration file migrated from zellij, whose keys
enter modes that split and focus panes, found the app lacking
`pane.split` and `pane.focus` with Rex's `direction` argument: a key
bound to them went on to the terminal, and an action that queued them
did nothing. Both are in the registry now (`auto`, or no direction,
splits along the pane's longer side, a guess until phase 4 probes Rex's
best fit), and the app logs a client action it is asked to perform and
lacks. `TestDirectedPaneActions` presses those keys with a terminal
focused.

Font size is per block, as the decision below says: the server holds a
block's size, which `block.set_font_size` sets (from 6 to 72 points, 0
for the clients' Terminal Font Size setting), `session.view` shows as the
block's `font_size`, a block split from it starts at, and a restart
keeps; `client.font.increase`, `client.font.decrease` and
`client.font.reset` keep Rex's names and keys and size the focused
block, a point at a time, or return it to the setting, and every app
attached shows each pane at its block's size. `TestFontSize` and
`TestFontSizePerBlock` check both halves; `TestParity` lists the method
and the view's `font_size` as GoRex's own.

## User Stories

### Actions, keys and Lua (phase 3)

39. As a Rex user, I want every app action named as Rex names it (`client.tab.new`, `pane.split.right`, `session.switch`, …), so that `rex.bind` and `rex do` take the same names. Done so far: the 33 actions GoRex has carry Rex's names, titles and groups in one registry, which the menus, the palette, the keys, `client.perform` and `rex actions` read; the table marks the rest with the unit or phase that brings them.
40. As a Rex user, I want every action's default shortcut to be Rex's, so that my muscle memory works. Done so far: every action GoRex has takes all of Rex's default macOS keys, and no others; elsewhere GoRex's translation, as decided below.
41. As a Rex user, I want `⌘K` to open Change Session, `⇧⌘W` to close the window, `⌥⌘W` to close the tab, `⌘]`/`⌘[` to focus the next/previous pane, `⌃Tab`/`⌃⇧Tab` to change tab, `⇧⌘=` to increase the font size and `⌘R` to refresh sessions, so that GoRex no longer contradicts Rex. Done so far: all but `⌘K`, which no longer clears the screen, and `⌘R`; both do nothing until phase 4 brings Change Session and Refresh Sessions (story 55).
42. As a user, I want the command palette to list every action under Rex's groups (Window, App, Session, Host, Tab, Pane, Keys, Find, View), so that I can find any action. Done so far: the palette lists every action GoRex has under its group, in Rex's order, but Go to Tab and Resize Pane, which need arguments the palette cannot ask for until phase 4's prompts; panes moved from it to Go to Anything (`⌘P`), which finds only panes until phase 4 (story 66).
43. As a user, I want `init.lua` in Rex's location, loaded at start and reloaded with `client.config.reload` or `rex config reload`, so that I configure GoRex as I configure Rex. Done: `REX_CONFIG`, else `$XDG_CONFIG_HOME/rex/init.lua`, else `~/.config/rex/init.lua` (`%AppData%\rex\init.lua` on Windows), or `server run --config`; loaded as the server starts and at each reload, by `rex config reload` or the app's Reload Config. What a file sets up takes effect with the units that bring the functions it calls.
44. As a user, I want `rex.bind` and `rex.unbind` for actions, actions with arguments and Lua functions, so that I can change shortcuts. Done: both, in each of Rex's forms, with `rex.bindings`, spelt and checked as Rex does, in the server's keymap between a client's defaults and overrides, functions run by `client.key`, and the app runs what the keymap resolves.
45. As a user, I want key sequences (two or more keys in a row), so that I can use leader-style bindings. Done: bound and resolved as Rex does, with its warning for a key that both runs a binding and starts a sequence; the app waits for the next key, Escape ending the wait, and sends a sequence bound to a function to `client.key` with its prefix.
46. As a user, I want key modes (`rex.mode`, `client.mode.enter`, `client.mode.exit`, `client.mode.exit_all`), so that ordinary keys can do something else for a while, such as resizing panes with arrows. Done: `rex.mode`, `rex.modes`, a mode's bindings, blocked keys and whole-mode removal in the keymap, with Rex's warnings; the app's three actions, exclusive modes, blocked keys, `once` and Escape.
47. As a user, I want custom actions (`rex.action{…}`) that work like built-in ones, so that they can be bound, run from the palette and called with `rex do`. Done: defined, checked and listed as Rex's, run by `client.action`, `rex do`, `rex.invoke`, the app's keys and its palette.
48. As a user, I want `rex do` to run an action, a script file or `-e` code, with `KEY=VALUE` arguments in `rex.args`, so that I can script GoRex. Done: each of Rex's forms and flags, output and exit status.
49. As a script author, I want `rex.call`, `rex.session.<method>`, `rex.block.call`, `rex.layout`, `rex.invoke` and `rex.client.queue`, so that scripts can do anything the API can. Done in scripts, the configuration file's actions and functions, and a client's scripts.
50. As a script author, I want `rex.on`, `rex.wait`, `rex.sleep`, `rex.stop`, `rex.after` and `rex.every`, so that scripts can react to events and keep running. Done: in scripts, with `--all`, `--for` and `--fail-fast`.
51. As a script author, I want `rex.exec`, `rex.exec.start`, `rex.json.encode|decode` and `rex.log`, so that scripts can run programs and handle JSON. Done.
52. As a script author, I want each Lua function to work, warn, fail or be missing in exactly the contexts Rex's "Where Each Function Works" table says, so that shared config files behave the same. Done: every row but `rex.set`, `rex.match` (phase 5) and `rex.host` (phase 6) is checked against a throwaway Rex in seven places: the configuration file as it loads, in an action and in a function bound to a key; a script at its top level and in a timer; a client's scripts as they load and in a key they bind. `testdata/config/whereprobe.lua` calls each function with good arguments and reports its type, how the call ended and what it returned; the differential test's "where each function works" scenario and `TestCLIDifferential`'s `wherescript.lua` compare them, with the warnings. The check found two differences, now Rex's: a client's scripts, as they load, warn of a call that fails, and a script's `rex.bind` and `rex.unbind` work on keys of the script's own, which reach no keymap, `rex.unbind` returning how many it took off.
53. As a user, I want `rex config check` to report errors in `init.lua` without applying it, so that a bad config doesn't break my keys. Done: the account's file or a file named, its counts, Rex's built-in Program Resume rules and its diagnostics, as text and `--json`, exiting with 1 on an error; the counts of bindings, removals and modes as Rex counts them, those of actions and settings at 0 until the units that bring them.
54. As a user, I want Change Shortcut… (`client.shortcuts.edit`), so that I can rebind a key from the app. Done: it opens the palette to choose an action, and the next key pressed becomes its one shortcut outside the modes (Escape gives up, Backspace leaves it none), kept in the app's settings and sent to `client.keymap` as the `settings` override, above the configuration file, as Rex's keyboard shortcuts page layers it. Rex documents no more of its flow, so the palette and the prompt are GoRex's own; keys the Edit menu takes (⌘C, ⌘V, ⌘X, ⌘A, ⌘Z, ⇧⌘Z) cannot be recorded. `TestChangeShortcut` records one and presses it.

### From Rex's changelog (phase 3, brought by unit 4.8)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

94. As a script author, I want GoRex's Lua to compute, print and fail as Rex 1.0.1's does, so that a script gives the same answer on both: numeric strings in arithmetic, `for` and library arguments; `tonumber`'s forms and bases; hex float literals; `math.huge` as infinity, and infinity, NaN and -0 printed as Rex prints them; integers past 64 bits printed as floats; "malformed number" errors; the string, table and `unpack` functions; coroutines; `pcall` and closures; generic `for`; a stack overflow that `pcall` catches; `math.randomseed` the same in every script; `io` and file functions with optional arguments; and iterators that can be stored. `rex.json.encode`, `rex.set` and API calls refuse `math.huge`, and timers take it as no limit. Done against Rex 1.0.0, the Rex installed here (1.0.1's own fixes could not be run): GoRex builds on its own copy of gopher-lua 1.1.2 in `third_party/gopher-lua`, as Rex builds on its fork, changed where a probe showed Rex's Lua answer otherwise: numeric strings in arithmetic, `for`, `string.format`'s float conversions and every library argument; Lua 5.1's numerals in literals, `tonumber` and arithmetic (hexadecimal with a fraction and binary exponent, a sign, C's spaces, an infinity past a float64, never `inf` or `nan` spelt out), "malformed number near" for a numeral run into letters, and `tonumber`'s bases 2 to 36 ("base out of range"); `math.huge` as infinity; `inf`, `-inf`, `nan` and `-0` printed so on every CPU, a whole number in int64's range in digits and any other as Go writes a float; `%d` refusing NaN and taking an infinity as int64's end; `math.modf` of an infinity; `string.char`'s range, `sub` and `find` past either end, `rep` refusing a result past 2^31 bytes, `%f` frontiers, `gmatch` reading `^` as itself and giving an iterator that can be stored, `gsub`'s count and replacement types; `table.concat` over any range and of any size, `table.maxn` over every key, `unpack` refusing what the stack cannot take; `a, b = b, a` and a table field among the targets; generic `for` with `next` and no control value; built-in functions as coroutine bodies, a failed `coroutine.wrap` left dead, and a yield inside `pcall`, a metamethod or a library's callback failing with "attempt to yield across metamethod/C-call boundary"; `assert` with a number; `io.lines` naming a missing file, `seek` and `setvbuf` with nil arguments, "cannot close standard file", `read` of more than a file holds; `math.random` and `math.randomseed` on a generator of each script's own, seeded as Rex seeds it, so a seed gives Rex's numbers. A stack overflow `pcall` catches, closures after `pcall`, and dead-code loops already matched. `rex.json.encode` and API calls refuse `math.huge` and NaN, `rex.json.decode` gives an infinity for a number past a float64, and `rex.after`, `rex.every`, `rex.sleep` and `rex.exec`'s timeout take `math.huge` as no limit and refuse NaN. A `rex do` script's places are named by its absolute path, as Rex names them. The probes are `internal/rex/testdata/scripts/lua`, which `TestCLIDifferential` runs through Rex's `rex do` and GoRex's. Known differences: Rex's own messages for the rex table's functions stay in GoRex's words; `rex.invoke` of a script's action given `math.huge` refuses it, where Rex passes it on (GoRex's actions take their arguments as JSON); `rex.set` comes with phase 5.
95. As a script author, I want `os.exit` to end a `rex do` script as `rex.stop` does and to fail in `init.lua`, and reading stdin (`io.read`, `io.lines`, `dofile` and `loadfile` with no file) to fail only in `init.lua`, so that a script ends and reads as it does in Rex. Done, as a throwaway Rex shows: in a script `os.exit` ends it as `rex.stop` does, with its code, 0 for true or none, 1 for false, the low 8 bits of a whole number, even inside `pcall` or a timer, and refuses any other code; in the configuration file, its actions and functions, `os.exit` fails, and so do `io.read` while stdin is the input, `io.stdin:read` and `:lines`, and `io.lines`, `dofile` and `loadfile` given no file, while a script reads stdin. Cases in `TestCLIDifferential`'s `rex do` and `rex config check` runs; the messages are in GoRex's words.
96. As a user of a keyboard layout other than US English, I want GoRex's shortcuts to match keys as Rex's do on my layout (Russian, Greek, Dvorak with QWERTY under `⌘`, Czech, French, German with Option), the keypad's digits and a separate plus key included, so that `⌘`-shortcuts, digits and brackets work wherever my layout puts them. Not done in unit 4.8: the app gets each key from mygo already turned into a key of its own, which mygo's macOS backend (`internal/darwin/surface.go`, `eventKey`) reads from the layout's character alone, so a Cyrillic or Greek letter, a digit a layout types with Shift, a separate plus key and the ISO key beside the left Shift come to the app as no key at all, and GoRex cannot tell them apart. Rex's handling needs mygo to read a key held with `⌘` or Control by the layout's `⌘` characters (Dvorak with QWERTY under `⌘`), and otherwise by the key's place on a US layout (its key code), the keypad's digits as digits and a plus key as `+`. Left out for now, by the user's decision (4 December): a known difference until mygo reads keys so, upstream or in a fork; checking it needs other input sources selected on the Mac.

## Implementation Decisions

- **Lua is Lua 5.1** with the full standard library, matching Rex. One Lua
  runtime serves both the configuration file and `rex do` scripts, with the
  per-context rules from Rex's "Where Each Function Works" table.
- **Actions are a registry.** The app's commands become a registry keyed by
  Rex's action names, with Rex's titles, groups and default shortcuts. Menus,
  the palette, the keymap, `client.action`, `client.perform`, `rex do` and
  `rex actions` all read from it.
- **Shortcuts on other platforms.** On macOS the defaults are exactly Rex's.
  Elsewhere GoRex keeps its current translation, where `⌘` becomes `Ctrl+Shift`
  so Control and a letter still reach the terminal. Rex documents no Windows
  or Linux client to follow.
- **Current shortcuts that change to match Rex:**

  | GoRex today | Rex |
  | --- | --- |
  | `⌘K` clears the screen | `⌘K` is Change Session (`session.switch`) |
  | `⇧⌘W` closes the tab | `⇧⌘W` closes the window; Close Tab is `⌥⌘W` |
  | `⌘]` / `⌘[` do nothing | `⌘]` / `⌘[` focus the next/previous pane; `⌃Tab` / `⌃⇧Tab` change tab, as `⇧⌘]` / `⇧⌘[` still do |
  | `⇧⌘R` renames the tab | Rename Tab has no default; `⌘R` is Refresh Sessions |
  | `⌃⌘`+arrows move a divider | Resize Pane has no default (Rex resizes through a key mode); `⌥⇧⌘`+arrows move the pane (phase 4) |
  | `⌃⌘=` equalises panes | Balance Splits has no default |
  | `⌘P` opens the palette at panes | `⌘P` is Go to Anything |

- **Font size is per block, unlike Rex.** Rex's `client.font.increase`,
  `client.font.decrease` and `client.font.reset` change the size for the whole
  client. In GoRex they keep their names and shortcuts but act on the focused
  block only, as Ghostty's do on a split. The size is a property of the block
  on the server, so it survives a restart, every attached client sees it, and
  scripts can set it through `block.set_font_size`, GoRex's only extra method. A block
  split from another takes that block's size; a new window's first block
  starts at the Terminal Font Size setting, and reset returns the focused block
  to it. The parity test lists the three actions as deliberately different.
