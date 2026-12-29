# Rex parity

## Problem Statement

GoRex is meant to be a faithful Go version of Rex, Superlogical's terminal
multiplexer. Today it copies Rex's look and its single-session basics: tabs,
splits, pane headers, sessions that outlive the app, activity dots,
notifications, a command palette. It has roughly 20 of the ~120 actions Rex for
Mac documents, and none of what makes Rex a platform: a server that owns the
model, the `rex` CLI, Lua configuration and scripting, the program status
protocol for agents, multiple sessions and windows, floating panes, the
sidebar, find, theming, and remote servers.

Several of the shortcuts GoRex does have conflict with Rex's: `⌘K` clears the
screen instead of changing session, and `⇧⌘W` closes a tab instead of the
window. Someone who knows Rex is wrong-footed, and a Rex `init.lua`, script or
agent skill can't run against GoRex.

The cause is architectural. In GoRex the app owns the layout and the server
stores it as an opaque blob next to a flat list of PTY sessions. In Rex the
server owns sessions → windows → blocks, and the Mac app, the CLI, Lua scripts,
agents and remote clients are all clients of one documented API. Until GoRex
has the same structure, every missing feature has to be built separately.

## Solution

GoRex adopts Rex's model, vocabulary and public surfaces, so that anything
documented for Rex does the same thing in GoRex:

- The server owns sessions, windows (tabs), blocks (panes), layers (floating
  panes) and clients, exposes Rex's Server API methods with the same names,
  arguments, results and error codes, and emits Rex's events.
- A `rex` CLI with Rex's commands, flags, target rules, `--json` output and
  exit codes.
- Lua 5.1 configuration (`init.lua`) and scripts (`rex do`) with Rex's `rex.*`
  API.
- The app's actions use Rex's action names and default shortcuts, and its
  settings use Rex's settings.
- Terminals implement the Program Status Protocol (OSC 7501), and the agent
  skill and hooks work the same way.
- Servers can be reached remotely the way Rex documents.

**What "faithful" means here.** The Rex documentation at
https://www.superlogical.com/rex/docs is the specification. Its reference
pages (Server API Methods, CLI Commands, Mac Actions, Mac Settings, Lua API,
Events, Program Status Protocol) are the checklist. Where this spec and those
pages disagree, the pages win, except where this spec deliberately leaves
something out of scope. This spec targets the documentation as of 11 November
2026 (Rex Beta 0.1.0, Program Status Protocol revision 0.4). For the wire
protocol and the full method list, which the public pages don't give, it
targets what an installed Rex server reports about itself: Rex
0.1.0-preview.27, API revision 31, observed 3 December 2026 through its
`help.all` method and the API guide it serves at `/llms.txt`. Rex is in beta
and changes quickly, so updating to a later docs revision is its own
deliberate piece of work.

The work is done in phases, each with its own spec. Each phase depends on the
one before it.

| Phase | Delivers | Status |
| --- | --- | --- |
| [0](0-checklist.md) | A parity checklist derived from the reference pages, and a parity test that enforces the action table | Folded into other phases: the method check is phase 1's `TestParity` against a live Rex; the CLI command table is phase 2's first task, the action table phase 3's |
| [1](1-server.md) | The server owns the model: sessions, windows, blocks, clients; Rex's wire protocol, methods and events; the app becomes a client | Done but for the gaps its [Status](1-server.md#status) lists: every phase-1 method and event, checked against a throwaway Rex and with Rex's own CLI; Windows runs, its tests passing against Rex's Windows build (#28) |
| [2](2-cli.md) | The `rex` CLI | Done but for what its [Status](2-cli.md#status) leaves to later phases (`do` and `config check` to 3, `skill` to 5, hosts and the other remote commands to 6): every other command and flag, checked side by side with Rex's own CLI; the app carries `rex` on its terminals' `PATH` |
| [3](3-actions-lua.md) | Rex's action names and default shortcuts; `init.lua` with bindings, sequences, modes and custom actions; `rex do` scripts and Lua events | Done but for what its [Status](3-actions-lua.md#status) leaves to later phases (`rex.set` and `rex.match` to 5, `rex.host` and the remote functions to 6, the actions the table marks for 4 to 7): every other action, key, Lua function and `rex do` form, checked side by side with a throwaway Rex; font size per block, GoRex's one deliberate difference; Linux runs with the failures #27 lists; Windows runs, its tests passing against Rex's Windows build (#28) |
| [4](4-mac-client.md) | The rest of the Mac client: multiple sessions and windows, sidebar and Activity, floating panes, remaining pane and tab actions, find, prompts, Go to Anything, Quick Look; links and paths, dragging, files into terminals, workspace restore, close confirmation, macOS integration, hover cards, Kitty graphics, `rex.ui`, paste and typing conveniences; the gaps Rex's changelog found in phases 1 and 3 | Done but for what its [Status](4-mac-client.md#status) lists (non-US layouts by physical position left out by the user's decision): every phase-4 action, story and key of the user's `init.lua`, checked in a built scratch app; Linux runs with five failures it had before (#27); Windows runs, its tests passing against Rex's Windows build (#28) |
| [5](5-agents.md) | Agents: OSC 7501, `rex skill`, the Coding Agents and Program Activity settings, Program Resume, Rex's rules for agent notifications | Not started |
| [6](6-remote.md) | Remote: listeners, hosts, Tailscale, `rex server install` over SSH, `ssh://` hosts and their logins in the app, links and files between machines, port forwarding from links, Linux and FreeBSD servers | Not started |
| [7](7-look-settings.md) | Look and settings: themes, imports and the theme editor, typography, cursor, padding, toolbar layouts and tab placement, the Shortcuts page, settings search, onboarding | Not started |

## Rex releases after the baseline

Rex keeps shipping, and parity follows it: no release is a cut-off. Each
new release's features join the plan as items of the phase that owns them,
built when that phase's work reaches them. The differential tests run the
Rex installed here (app 1.0.0 build 2275, server 1.0.1, when the plan
began), and follow it as it is updated.

- Rex for Mac 1.0.1-preview.1 (build 2304, server 1.0.2-preview.1, 5 Dec
  2026): Open at login's "needs approval" row and Login Items button
  (phase 7; done, unit 7.5); Closing last tab also on a program's exit, and a kept
  session's New Tab button (phase 7; done, unit 7.5); Undo Close's time limit, Off to 5
  minutes, and Change Undo Close Time (phase 7; done, unit 7.5); outbound embedded
  Tailscale and the Pair from Another Device sheet (phase 6, with 83);
  `client.key_hints.show` bound inside a sequence opens the full panel and
  the sequence waits on (phase 4; done, `TestShowKeyHints`: GoRex's one
  hints panel, the keys that can come next, shows at once, setting on or
  off). From the Windows notes, client
  behaviour that also applies on macOS: Disconnect and Connect Host,
  remembered (phase 6 app); cursor Underline, Force style and blink speed
  (phase 7, MyGo; done, unit 7.5); AltGr dead keys (4.6j); init.lua shortcuts editable
  and listed once on the Shortcuts page (phase 7, checked in unit 7.5).

## Implementation Decisions

These hold for every phase. Decisions that only one phase uses are in that
phase's spec.

- **Rex's docs are the specification.** Names, arguments, results, error
  codes, event shapes, CLI commands and flags, exit codes, action names,
  default shortcuts, settings and Lua functions follow the reference pages
  exactly. GoRex does not invent its own names for anything Rex documents.
- **Side by side with Rex.** On any machine, macOS, Linux or Windows, a
  Rex server and a GoRex server run at the same time without touching each
  other: GoRex's directory, socket or pipe, state, logs, installed binary
  and any service it registers (launchd job, systemd unit) are its own and
  never Rex's, and GoRex's app and CLI start and reach only GoRex's server
  unless told another (`-S`). Shared on purpose: `~/.config/rex/init.lua`
  and the agent skill `rex skill setup` installs.
- **Compatible on the wire.** GoRex speaks Rex's protocol byte for byte: the
  control and data connections ([stories 18 and 19](1-server.md)), method names, JSON
  arguments and results, schemas, error codes and event JSON. A Rex script,
  `init.lua` or agent skill then runs against GoRex unchanged, and so do Rex's
  own CLI and app. GoRex's current line-delimited JSON protocol is replaced,
  not kept beside it, and the app moves to the new protocol in the same change.
- **Rex's API revisions.** GoRex's server speaks revisions 0 to 31 as Rex's
  does (changed 5 Dec, lane B, so that Rex.app 1.0.0, which speaks 24, can
  connect): a hello gets the client's newest revision, at most 31, and a
  connection at an older one gets each message in that revision's shapes.
  One table, `internal/rex/revisions.go`, lists what each revision added
  (methods, block methods, events), hid from older clients and renamed;
  `TestDifferentialRevisions` compares it with a throwaway Rex. GoRex's own
  CLI and app speak 31 only.
- **Names and locations.** GoRex keeps its own state directory and socket
  (`GOREX_DIR`, by default `GoRex` in the user config directory), so GoRex and
  Rex can be installed side by side. Its terminals get the variables a Rex
  terminal gets (`REX_SERVER` and `REX_BLOCK`; `REX_BIN_DIR` once GoRex has
  its own CLI), with `REX_SERVER` naming GoRex's socket as a `unix://` URL,
  so Rex's own `rex` talks to GoRex inside GoRex and to Rex elsewhere, even
  when GoRex's server was started from a Rex terminal; an env option still
  sets `REX_SERVER`, as in Rex. The server's other `REX_*` variables are
  passed on, `REX_CLIENT` among them, as Rex's are, but for `REX_SESSION` and
  what starts a server (`REX_SERVER_*`'s start handoff, `REX_TEST_*` timers,
  `REX_CGROUP_DELEGATED`), which Rex's terminals never get either; a server
  listening on TCP alone passes on the `REX_SERVER` it was started with, as
  Rex's does. `TERM_PROGRAM` is `rex`, as in Rex, so that a script that
  looks for Rex finds it, and `TERM_PROGRAM_VERSION` GoRex's version.
  The configuration file is Rex's:
  `$XDG_CONFIG_HOME/rex/init.lua`, else `~/.config/rex/init.lua`, so one file
  configures both.
- **No actions of GoRex's own.** Rex has no Clear Screen and Scrollback action
  and no Quit and End All Sessions. GoRex drops both: clearing is the block
  method `com.superlogical.terminal.clear`, which a key can be bound to, and
  ending every session is `server.stop` (`rex server stop`, or Restart
  Server… in the app).
- **Rex's skill file, byte for byte.** GoRex's help, guide and notes are in
  its own words, never Rex's. The one exception is the `SKILL.md`
  `rex skill setup` installs: it is Rex's, byte for byte, because it is an
  interface both apps read. Each app's `rex skill status` calls a skill
  whose text is not its own outdated, and Rex's SessionStart hook then tells
  the agent to run setup, so a skill in GoRex's words had agents asking for
  setup in every session. The hook entry setup installs needs no such
  exception: both apps judge it by its type, command and timeout alone.
- **Following Rex.** Moving to a newer Rex is deliberate: install it, compare
  its `help.all` with GoRex's, ticket the differences, then raise GoRex's
  revision and add the new revision's entry to `revisions.go`. Rex released new API notes
  twice in November 2026, so expect a revision every week or two; the
  maintainer decides when to move.
- **Platforms.** The server runs on macOS, Linux, FreeBSD and Windows. The app
  is built for macOS first, with every Rex Mac feature, and must also build
  and run on Linux and Windows. A feature that rests on macOS alone, such as
  Quick Look, exists only on macOS; elsewhere it is left out, not imitated,
  and the rest of the app works without it.
- **GoRex's own copy of MyGo.** The app is built on MyGo, and GoRex keeps
  a copy of it in `third_party/mygo`, which `go.mod` replaces it with, as
  it does gopher-lua with `third_party/gopher-lua`. MyGo's terminal keeps
  its scrollback, selection, search, link clicks, paste and colour palette
  to itself, and Find, copy mode, ⌘-click, pasting files and themes need
  them, so GoRex changes the copy where a feature needs it, in the same
  commit as the app's side. Upstream's new versions are merged into the
  copy by hand, when GoRex wants them; GoRex's changes may be offered
  upstream as pull requests later. `third_party/mygo/README.md` names the
  version it came from, and `git log -- third_party/mygo` GoRex's changes.

## Testing Decisions

- Tests check behaviour seen from outside: API results and events, CLI output
  and exit codes, and what the app shows and does. Not internal structures.
- **Seam 1: the server's API through a client.** It covers phases 1, 2, 5 and
  6. Each test starts a server with its own state directory and drives it
  through the client package, as the existing server test does. CLI tests run
  `rex` commands against that server and assert on output and exit status.
  OSC 7501 tests write sequences into a terminal block and assert on
  `program_status_changed`/`program_status_removed` and the records the server
  reports.
- **Seam 2: the app's view through the UI tester.** It covers phases 3, 4 and
  7. Tests send keys and run actions in a headless app on its own server, as
  the existing app tests do, and assert on what is shown and on the server's
  view. Lua configuration is tested here: load an `init.lua`, press a key,
  assert on the result.
- Prior art: the existing server test and the existing app tests (panes and
  tabs, restore, labels, close buttons, palette scrolling) set up both seams.

## Open Questions

None.

## Out of Scope

- Rex for iOS and its actions and settings.
- The web client and the Web Client Origins setting.
- Automatic updates and update channels (`client.update.*`).
- The shared server and login server modes on Linux (the `rex` system
  account, PAM), and packaging with system package managers and Nix modules.
  They follow once remote access works.
- macOS privacy helpers (`server.apple.*`, Grant System Permissions…), unless
  GoRex hits the same permission prompts.
- The Rex community MCP server and Discord integration.
- Pair Device with QR Code and the `server.pairing.*` methods, which only
  exist to pair Rex for iOS.

## Further Notes

- **Vocabulary changes.** GoRex's "session" (one PTY) becomes a terminal
  block. Rex's "session" is a group of windows. GoRex's "tab" is Rex's
  "window", and the app's OS window is a client window.
- Sources, all fetched 11 November 2026: the Rex docs index
  (https://www.superlogical.com/rex/docs.md) and its reference pages for
  Server API Methods, CLI Commands, Mac Actions, Mac Settings, Lua API,
  Events, and the Program Status Protocol (revision 0.4, 2026-10-10). Every
  page is available as markdown by adding `.md` to its address.
- Observed 3 December 2026 from an installed Rex 0.1.0-preview.27 (commit
  e48af6d, API revision 31): its `help.all` (82 methods and the block
  methods), the API guide it serves at `/llms.txt`, a control connection's
  handshake and read-only calls, and the binary's Go build information. Rex
  is a Go program built on `libghostty`, with `gopher-lua` for Lua and
  `github.com/coder/websocket` for its connections.
