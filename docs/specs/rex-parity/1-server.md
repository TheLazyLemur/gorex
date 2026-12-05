# Rex parity, phase 1: The server

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The server owns the model: sessions, windows, blocks, clients; Rex's wire protocol, methods and events; the app becomes a client.

## Status

As of 3 December 2026, phase 1 is done but for the gaps below. Every story
of this page is delivered as its "Done so far" says: every phase-1 method and
event with Rex's names, schemas, errors and wire protocol, terminals on
libghostty-vt with Rex's snapshots, the creators table, and the app as a
client of kind `app`. Three kinds of test check it against Rex itself (Testing
Decisions): the differential test against a throwaway Rex, the parity tests
against the `help.all` of the Rex on the machine, and the cross-compatibility
tests, Rex's own CLI against GoRex and GoRex's app on a throwaway Rex.

The installed Rex moved from 0.1.0-preview.27, which this page targets, to
1.0.1 during the phase, still at API revision 31; every test passes against
1.0.1. Moving the target is the deliberate step [Following Rex](README.md)
describes.

Left, and known differences from Rex:

- On macOS Rex runs a login program under `/usr/bin/login`, which hides its
  exit status: Rex's `child_exited` and `process` give it exit code 0, where
  GoRex, which starts it itself, gives its own. Both keep its block open
  after any quick exit, as story 9 says.
- Rex's other creators (`com.superlogical.fs`, `.tunnel`, `.onboarding`) and
  the terminal methods of later phases are absent, so `rex block types`,
  `rex actions` and `rex block inspect` list fewer; `server.status` has no
  `tailscale` (phase 6) and gives `exit_empty` true, as GoRex's server ends
  once idle where `rex server run` does not by default.
- Rex's `--max-sessions`, `--max-blocks`, `--max-windows` and `--max-panes`
  flags have no GoRex equivalent; the limits are Rex's defaults.
- Rex's `rex server stop` cannot stop a GoRex server: it finds a server
  through the runtime files Rex's server writes in Rex's own folder, and
  GoRex, a separate app, writes nothing there by design. GoRex's own CLI
  (phase 2) will stop it; until then `server.stop`, GoRex's `-stop` or a
  SIGTERM does.
- Windows: the server and app build and vet for Windows, the named pipe
  included, and have not been run there. Linux: the server builds and vets
  for Linux; its tests were last run on macOS, and it has not been checked
  against a Rex on Linux.
- Rex's Mac app against GoRex has not been tried: it shares its settings and
  saved hosts with the Rex the user runs (Testing Decisions has the manual
  steps).
- Rex's changelog showed two more, which phase 4's unit 4.8 brought:
  `idempotency_key`, which GoRex took and ignored (story 93), and
  terminal data, which GoRex streamed uncompressed, where Rex compresses
  it for a client that asks (Rex Server 0.1.0-preview.9; story 19's data
  connection). A throwaway Rex 1.0.0 takes `permessage-deflate` without
  context takeover on `/api/data`, as on `/api/control`, though its guide
  says data connections are never compressed; GoRex's server now does the
  same (`TestDataCompressed`). GoRex's own client still asks for none:
  it reaches its server over the local socket, and remote hosts are
  phase 6's.
- What a terminal gets was matched with a throwaway Rex in phase 4's unit
  4.1b: `TERM_PROGRAM` is `rex`, as in Rex, not `GoRex`; a terminal that
  names no shell starts the account's login shell as the account
  database holds it when the terminal starts (`dscl` on macOS,
  `/etc/passwd` on Linux, as Rex reads it), `SHELL` names it in every
  terminal whatever shell it runs, and a `chsh` counts without restarting
  the server; and a close hangs up the program's process group and the
  terminal's foreground group, kills what is left of them a second
  later, and answers `block.close`, `session.close_window` and
  `session.destroy` only once they are gone, as Rex does. A background
  job in a group of its own outlives the close in both
  (`TestRexVariables`, `TestLoginShell`, `TestCloseEndsHangupIgnorers`).

Every `shortcut:` in the code, each a limit taken on purpose with when to
lift it:

- `internal/rex/block.go:272`: a login program is marked by its `argv[0]`
  alone; on macOS Rex runs it under `/usr/bin/login`, which hides its exit
  status.
- `internal/rex/block.go:290`: on Windows a command starts itself, not
  through the shell.
- `internal/rex/block.go:429`: a stream opened while sequences are held
  starts from a snapshot without them and never gets them.
- `internal/rex/termwrite.go:44`: `clear` at a shell prompt marked with
  OSC 133 clears as away from one, where Ghostty redraws the prompt.
- `internal/rex/terminal.go:160`: on Windows a process has no ancestors.
- `internal/rex/proc_windows.go:227`: a Windows peer is shown as
  `DOMAIN\account`, Rex's display being undocumented.
- `internal/rex/proto.go:259`: the Windows pipe is named after GoRex's
  directory, Rex's convention being undocumented.
- `internal/rex/focus.go:212`: every focus change counts as the caller's
  until remote clients bring other principals (phase 6).
- `internal/rex/action.go:152`: no configuration file defines actions until
  phase 3.
- `internal/rex/action.go:218`: no Lua function is bound to a key until
  phase 3.
- `internal/rex/keymap.go:108`: no configuration or script layers, bindings'
  arguments unchecked, until phase 3.
- `internal/rex/keymap.go:289`: key names keep the order and spelling they
  were written with until phase 3.
- `internal/rex/clients.go:211`: `client.set_script` loads only empty
  scripts until phase 3.
- `internal/rex/servermethods.go:203`: `server.config_reload` reads no file
  until phase 3.
- `internal/rex/client.go:331`: the app reads a program's arguments locally,
  as Rex never sends them; a remote server (phase 6) needs another way.
- `internal/rex/client.go:710`: the app reads the machine's model, chip and
  memory locally; a remote host (phase 6) needs them from its server.
- `.claude/pipeline/tracker.sh:14` and `:15`: the work tracker's limits, not
  GoRex's (an issue's first 50 labels and 100 blockers; blockers in other
  repositories by number alone).

## User Stories

### Model and vocabulary (phase 1)

1. As a Rex user, I want GoRex to use Rex's terms (session, window, block, client, layer), so that Rex's docs describe GoRex. **Done.**
2. As a user, I want a session to be a group of related work that keeps running whether or not any app is looking at it, so that I can close the app and come back. **Done.**
3. As a user, I want a window to be a tab within a session holding a layout of blocks, so that tabs behave as in Rex. **Done.**
4. As a user, I want every session, window, block and client to have an ID that never changes and is never reused (`session:<uuid>`, `window:<uuid>`, `block:<uuid>`, `client:<uuid>`), so that scripts can hold on to them. **Done.**
5. As a user, I want to give sessions, windows, blocks and clients labels I can change, so that I can refer to them by name. **Done.**
6. As a user, I want the layout to live on the server, so that two apps attached to the same session see the same windows and splits. **Done.**
7. As a user, I want the server to tell every attached client when the layout changes (`session_view_changed` with a `revision`), so that all clients stay in step. **Done.**
8. As a user upgrading GoRex, I accept a one-time reset: the first server of the new model deletes the old saved layout (`layout.json`) once and starts with a fresh session, so that the new server never has to read the old format. **Done.**

### Server API (phase 1)

9. As a script author, I want the server to implement Rex's `session.*` methods (`create`, `list`, `view`, `new_window`, `new_split`, `new_block`, `close_window`, `focus_block`, `focus_direction`, `focus_next_pane`, `focus_previous_pane`, `focus_window`, `focus_next_window`, `focus_previous_window`, `move_block`, `move_window`, `move`, `swap_blocks`, `zoom_block`, `resize_pane`, `set_label`, `set_window_label`, `set_block_label`, `destroy`, `attach`, `attach_all`, `bootstrap`, `detach`, `detach_block`, `list_blocks`, `list_clients`, `describe_block`, `help`, `own_block`, `disown_block`), plus `focus_history.reverse` and `block_creator.list`, so that calls written for Rex work against GoRex. `own_block` and `disown_block` decide which client's size and colours a terminal uses. Done so far: all of them, a terminal taking the size its owner asks for. `idempotency_key` makes a repeated call make nothing (story 93). `undoable` on `block.close`, `close_window` and `destroy` keeps what closed, its blocks running, for a minute, for `client.undo_close` (phase 4, story 57), as a throwaway Rex shows. `session.destroy` sends `session_destroyed` to the clients that were attached and those attached to every session, and `session.move` sends `session_moved` (story 22). `block_creator.list` and `session.describe_block` list the terminal's events (story 21). The shell flavor takes Rex's options, its `options_schema` checked against a throwaway Rex's: `shell` (`none` starts `command` itself), `command`, `args`, `login`, `interactive`, `cwd`, `path_prepend`, `env` as an object, `size`, `theme`, `initial_input` and `exit`, with Rex's closing rules, which a throwaway Rex shows: a block closes as its program exits, unless `on_completion` is false, or the program failed (a code other than 0, or a signal) within `quick_exit_threshold_ms` of starting, 250 by default; on macOS, where Rex runs a login program under `/usr/bin/login`, any quick exit of a login program counts as failing. A block left open keeps its screen, size and settings until it closes: `process` gives its `last_exit` alone, `format`, `size`, `modes`, `input_mode`, `resize`, `reset` and the rest still answer, `write` takes and drops what it is given, its streams stay open after `child_exited`, a stream opened later gets it after the snapshot, and no `process_changed` tells of the exit. The differential test checks each rule, and what a block left open answers, against a throwaway Rex. The server keeps Rex's default limits: 64 sessions and 1024 blocks on the server, 64 windows in a session and 64 blocks in a window, a call past one failing with `conflict` in Rex's words. As in Rex, a call past the sessions or the server's blocks is refused before any block starts; a `new_window` or `new_split` past a session's windows or a window's blocks starts its blocks, then closes them, sending `block_created`, `block_owner_changed` and `block_closed`; a `move_block` into a full window is refused. The differential test checks each against a throwaway Rex with the limits lowered. Rex's `--max-*` flags have no GoRex equivalent.
10. As a script author, I want `block.close`, `block.event` and `block.method` with Rex's rules (exactly one of `block_id` or `window_id`, `keep_last`, events limited to `key`, `paste`, `mouse`, `wheel`, `focus`), so that block control behaves the same. Done so far: all of them. `block.method` also takes a block method's full name, as `com.superlogical.terminal.write`. `block.event` encodes each event with libghostty's encoders as the terminal's modes ask, and the differential test checks what a program reads for each kind against a throwaway Rex, modes on and off, and the refusals. As in Rex, `block.close`, `block.event` and `data.connect` look for the session before they read the rest, so a request with no `session_id` fails with `session_not_found`, where the `session.*` methods fail with `bad_request`.
11. As a script author, I want terminal blocks to offer Rex's block methods under `com.superlogical.terminal.` (`format`, `pwd`, `title`, `size`, `modes`, `process`, `input_mode`, `write`, `reset`, `clear`, `resize`, `set_theme`, `blob_read`, `clipboard_read`), so that I can read and drive a terminal. The terminal creator's other methods arrive with the features that need them: `list_dir`, `ports`, `download_begin` and `upload_begin` in phase 4, `program_status` and `program_resume_records` in phase 5. So do Rex's other creators: `com.superlogical.fs` in phase 4, `com.superlogical.tunnel` in phase 6, `com.superlogical.onboarding` in phase 7. Done so far: all of them, listed in `help.all`'s `block_types`; the differential test checks each result against a throwaway Rex's for the same program output in a block of the same size, and what `clear`, `reset`, `set_theme` and `resize` send a block's streams; a `resize` of the cells alone resizes the terminal too. On macOS Rex starts a login program under `/usr/bin/login`, which then names the process that set the title or the directory, and GoRex starts it itself.
12. As a script author, I want `client.*` methods (`list`, `inspect`, `action`, `perform`, `key`, `keymap`, `reply`, `set_label`, `set_script`), so that I can drive a connected app. Done so far: `list`, with what each client's hello says of it and the principal its socket's or, on Windows, its named pipe's credentials give, and `set_label`; `inspect`; `perform` and `reply`, as Rex has them: a client answers one request at a time, the rest waiting in its line (16 at most, more refused with `client_unavailable`), `timeout_ms` (10 s by default, 30 s at most) counting from a request's turn; a client that leaves or drops fails its requests with `client_unavailable`, the one it was asked before the others, and one waiting to reconnect refuses new ones; the client's error code reaches the caller as it is, with status 500 when Rex has no such code; `client.reply` and `client.perform` never wait in their connection's line, so a client can answer its own request. `keymap` declares the actions a client performs, which `inspect` lists and `perform` checks, with Rex's wording of a refused request, and a change sends `client_changed`; it stacks the client's `defaults` and `overrides` as Rex does, with removals, sequences, modes and their blocked keys, warns of a removal that removes nothing and, once actions are declared, of an override bound to an unknown action, and lists the server's actions: the terminal's methods, and `clear` and `reset` as block actions. GoRex has no configuration file or Lua until phase 3, so the keymap has no layers of its own; until then a key is spelled in lowercase, its modifiers kept in the order written, and a binding's arguments are not checked. `action` performs a block's action (`clear`, `reset`) or method as Rex does, on `block_id` or the session's focused block, with Rex's refusals, and gives `ordered_after`; a name without a dot is a configuration file action, which GoRex has none of until phase 3, so it fails with `not_found`, and `client_actions` is empty. `key` reads a sequence's `prefix` and sends the key to `block_id` or the focused block; until phase 3 no Lua function is bound to a key, so `handled` is false. `set_script` and `undo_close` take Rex's arguments and refuse what Rex refuses; GoRex runs no Lua until phase 3, so `set_script` loads only an empty list or empty scripts and refuses others with `bad_request`, as Rex refuses a script that fails to load, and `undo_close` reopens the caller's newest undoable close (phase 4, story 57): a block back in the split it left, beside the node that took that split's place wherever it is now, a window back at its place with its focus and zoom, a destroyed session back at its place in the list with no client attached, each with its IDs, the blocks the caller's; leaving a session lets the caller's closes there go, with `block_closed`; the differential test checks each against a throwaway Rex. GoRex's app connects as Rex's Mac app does, a client of kind `app`, and declares with `client.keymap`, under Rex's names, titles and groups, the actions it has as one of its commands: `client.tab.new`, `.close`, `.rename`, `.next` and `.previous`, `pane.split.right` and `.down`, `pane.focus.left`, `.right`, `.up` and `.down`, `pane.zoom`, `pane.close`, `pane.balance`, and `client.font.increase`, `.decrease` and `.reset`. It performs those when asked; the server refuses any other with `not_supported` before the app is asked, and the app refuses one that reaches it anyway the same way. Phase 3 names the rest of its commands. Until phases 4, 6 and 7 bring Rex's other creators, `client.action` on one of their names fails with `not_found` where Rex fails with `conflict`. The differential test checks each against a throwaway Rex, a second connection playing the app; tests through the client check a timeout, a full line and a client leaving mid-request.
13. As a script author, I want `server.version`, `server.status`, `server.stop`, `server.whoami` and `server.config_reload`, so that I can manage the server. Done so far: `server.version`, `server.status`, `server.stop`, `server.whoami`, which gives the caller's principal and the account the server runs as, and `server.config_reload`, which counts the load in `config.generation` and sends `keymap_changed` to every connected client; GoRex has no configuration file until phase 3, so a reload finds none, as Rex does with no file: an empty hash and no diagnostics. The differential test checks both against a throwaway Rex started with no configuration file. As in Rex, neither they nor the `welcome` give `api_min_revision`, though GoRex still refuses a client that cannot speak revision 31.
14. As a user, I want `rex server stop` to stop the server and end every program in it, `--if-idle` to stop it only when it has no sessions and no other client (exit 1 and say what's using it otherwise), and `--discard` to delete the saved sessions too, with `server.stop` accepted only over the local socket or named pipe, so that I can stop the server safely and nobody can stop it remotely. As in Rex, `server.stop` takes only `if_idle`; `--discard` is the CLI's, done once the server has stopped. Done so far: `server.stop` as Rex has it: `help.all` marks it and `server.config_reload` `local`, as Rex marks them, and a client not on the local socket or pipe would get Rex's `internal` with status 403, though GoRex listens nowhere else; with `if_idle`, a server with a session or another client connection answers `conflict` in Rex's words (`the server has 1 session and 1 other client connection`); the server answers, waits up to a second for the caller to close its connection, then ends every program and removes its socket, dropping every client's connection with no close frame, as Rex does, and closing data connections with 1001. GoRex's `-stop` flag calls it. Rex's own `rex server stop` does not call it: it reads the pid in the runtime file Rex's server keeps, in `~/Library/Application Support/rex/servers/` under the SHA-256 of the endpoint, sends it SIGTERM and waits for the process to end. GoRex is a separate app and never writes in Rex's folder, so `rex server stop` cannot find a GoRex server; GoRex's own CLI (phase 2) will stop it. A SIGTERM stops GoRex's server as `server.stop` does, its sessions saved. On Windows the server listens, as Rex does, on a named pipe rather than a Unix socket: `\\.\pipe\gorex-` and a hash of its directory, as Rex's own pipe name is not documented; only the server's user may open it, no other machine may reach it, and its endpoint reads `npipe:////./pipe/…`. A client of it is a `windows_peer` over `named_pipe`, with its process ID and its account's SID. This builds and vets for Windows but has not been run there.
15. As a script author, I want `target.resolve` and `target.complete`, with each query answered `resolved`, `not_found` or `ambiguous`, so that target matching is the same everywhere. Done so far: both, with Rex's rules as a throwaway Rex shows them: a query is tried as a full ID (only that, when it starts like one), then a label ignoring case (a window's own or its default), a window's position in plain digits, then the end of an ID of 4 to 32 hex digits without its dashes; a block's full ID names its session when `kinds` has `session` and not `block`; windows and blocks are searched in the session of `context.block_id`, else `context.session_id`, else every session, `where` then naming the session; an empty query gives the most specific kind's default; a scope that fails gives every result its status and a reason naming the scope; Rex's reasons word for word; and `target.complete`'s labels, positions and short IDs in Rex's order. As in Rex, `target.complete` takes a request with no `prefix`, though its schema requires one. The differential test checks both against a throwaway Rex query by query.
16. As a script author, I want `help.all` and per-method schemas (input schema, output schema, request and response examples, validation notes), so that the API documents itself as Rex's does. Done so far: `help.all` describes every method the server has, sorted by name as Rex sorts them, its schemas made from the arguments' and results' Go types; a test checks each method's name and schemas against the `help.all` of a Rex running on the same machine. `block_types` lists the terminal's block methods, which the test checks too.
17. As a script author, I want errors as Rex sends them, `{"code", "message", "status"}` in the response's `error`, with Rex's codes and statuses (`bad_request` 400, `not_found` 404, `method_not_found` 404, `session_not_found` 404, `conflict` 409, `not_supported` 400, `refused` 403, `client_unavailable` 409, `too_large` 413, `revision_too_low` 400, `timeout` 504, `internal` 500), so that my error handling ports unchanged. Done so far: every code with its status, from one table, in the response's `error`.
18. As a client author, I want the control connection to be Rex's, so that Rex's own CLI and app, and any client written for Rex, can talk to a GoRex server:
    - a WebSocket at `GET /api/control` with subprotocol `rex.control.v1`, one JSON object per text message, and a 1 MiB message limit;
    - the client's `hello` (API revision, client kind, name and version, reconnect token) within five seconds, answered by `welcome` (client ID, reconnect token, limits, revision);
    - requests `{"type": "request", "id", "method", "payload"}`, responses `{"type": "response", "id", "seq", "payload" | "error"}` and events `{"type": "event", "seq", "payload"}`;
    - `seq` counting each connection's events from 1 without gaps, a response's `seq` being the last event queued when its request started;
    - Rex's close codes (1002 protocol error, 1008 no common revision or event backlog over 8 MiB, 1009 message too large) and reconnection with the reconnect token;
    - argument fields the server doesn't know ignored, not rejected, so that a newer client can call an older server, as Rex does although its schemas say `additionalProperties: false`;
    - `GET /api/help` and `GET /llms.txt` serving the reference that `help.all` describes.

    Done so far: all of it; a connection's ordered methods run one at a time, the others as they come, as Rex's do (lane C, phase 4: a reload sent while the connection's action ran waited behind it). A client that stops answering pings is closed with 1001 `keepalive timeout` after three in a row, which a test checks with the schedule shortened. A request that names a session the connection has not attached to fails with `conflict`, or `session_not_found` when the session does not exist, but in `session.attach`, `session.detach`, `client.list` and `client.perform`, as in Rex.
19. As a client author, I want `data.connect` tickets and a data connection that streams a block's content as Rex's does: a WebSocket at `GET /api/data`, Rex's binary HELLO, RESUME, WELCOME and REJECT messages with its seven REJECT reasons, and a `rex.data.terminal.v1` stream that starts with libghostty's snapshot of the terminal and carries Rex's messages (resize, theme, child exited) as `ESC _ rex1;…` sequences, so that terminal output streams the way Rex's does. Done so far: all of it, `theme` after the first `resize` and with each `set_theme`, as the differential test checks against a throwaway Rex. The snapshot is byte for byte the one Rex's stream starts with for the same output in a block of the same size, which the differential test checks. Rex's messages go in where libghostty's parser is at ground, so none lands inside a program's escape sequence, but for `child_exited`, sent as the program exits whatever state it left. A stream more than 16 MiB behind its client closes with 1013 `data reconnect required`, and a connection to a source the block lacks gets its WELCOME, then 1008 `data provider unavailable`, as tests through the client check. A block made without a size names its maker as the owner in its stream's `resize`, as Rex's does, and one a session was created with names none (6.1, the differential's size owner scenario).

### Events (phase 1)

20. As a script author, I want session events (`window_created`, `window_closed`, `window_label_changed`, `active_window_changed`, `block_created`, `block_closed`, `session_label_changed`, `session_view_changed`, `client_connected`, `client_disconnected`, `client_connection_changed`, `creator_changed`, `block_owner_changed`, and `block_event`, which carries a block's own events), so that I can react to layout changes. Done so far: all of them. `creator_changed` is never sent: Rex sends it when the creators a session can use change, and GoRex's one creator never does.
21. As a script author, I want terminal events (`child_exited`, `pwd_changed`, `title_changed`, `bell`, `process_changed`, `desktop_notification`, `progress_report`, `clipboard_written`, `size_changed`, `selection_copied`, `url_clicked`) with Rex's fields, so that I can react to what programs do. `ports_changed` arrives in phase 4 with `ports`; `program_status_changed`, `program_status_removed` and `program_resume_changed` arrive in phase 5. Done so far: all of them, with Rex's fields, listed in `block_creator.list` and `session.describe_block` with Rex's schemas, which the parity test checks against the Rex on the same machine. As in Rex, title, directory, progress, bell and clipboard events go at most once each 100 ms, the newest of those in between going at its end, and a copy skipped so is not kept; a copy's text goes in the event while the payload stays under 48 KiB; `process_changed` comes as the program starts (with no foreground), as the foreground process or its directory changes, which the server looks at every 100 ms, and as a client opens a stream of the terminal, a foreground process that has exited, or is exiting (macOS: P_WEXIT, its path and arguments already gone), but not been reaped counting as none, as in Rex: `process` gives no foreground, and `process_changed` says so with a null `foreground` once the zombie has held the terminal for a poll, so that a shell taking the terminal back from a command that ended sends none; the block's own program holding the terminal is its foreground, in both, as in Rex; `child_exited` comes after the events still held, its `error` the reason Go's `exec` gives, a signal's exit code -1; `size_changed` comes with each `resize` the terminal takes, and when a new owner's size changes it. As in Rex, the left button of `block.event`'s mouse selects text where the program does not take the mouse, with shift where it does, and on a link a program printed with OSC 8 always: the server makes the selection with libghostty's gesture and sends `selection_copied` as the button comes up after a drag (the cell under the pointer included) or a double or triple click (within 500 ms, at the same cell), its text left out past 48 KiB and kept for `blob_read`; a click on a link that selects nothing sends `url_clicked`. Rex keeps sending the mouse to the selection once a first mouse event found the program not asking for it, though the program asks later; GoRex follows the program's modes at each event. The differential test checks each against a throwaway Rex.
22. As a script author, I want server events (`session_created`, `session_destroyed`, `session_moved`, `client_joined`, `client_left`, `client_changed`, `keymap_changed`, `event_dropped`), so that I can watch the whole server. The events that ask a client to do something (`client_call_requested`, `client_perform_requested`, `client_prompt_requested`, `client_prompt_ended`, `client_performed`, `client_script_events_dropped`) come with the `client.*` methods of story 12: so far `client_perform_requested`, to the asked client alone, and `client_performed`, to the connections whose `event_scope` is `all`, sent as a request ends, before a leaving client's `client_left`. The others come from what Lua does, in phase 3: `client_call_requested` from a configuration file action that calls another server, `client_prompt_requested` and `client_prompt_ended` from `rex.ui` (phase 4, story 105, done: to every app connection not already asking, each with its own `call_id`, the first answer or cancel ending it for the others), and `client_script_events_dropped` from a client's scripts falling behind; `client.reply` already answers any call a connection was asked; `hosts_changed` came with phase 6's hosts and `tailscale_status_changed` comes with its Tailscale (story 83). Done so far: all of them. As in Rex, `keymap_changed` comes after each `server.config_reload` (story 13) to every connected client, attached or not; `session_created`, `session_destroyed` and `session_moved` reach the connections of either `event_scope`, the client events only those of `all`; a session made with windows sends `session_created` alone, not its windows' events, and a move that leaves the order as it was sends nothing; `client_changed` comes as a client's label changes, or as it reconnects saying other things of itself. An event too large for a message goes as `event_dropped`, naming the block event it was, and a connection more than 8 MiB of events behind closes with 1008 `event backlog exceeded`, which tests through the client check. The differential test checks the others against a throwaway Rex.
23. As a script author, I want events wrapped exactly as Rex wraps them (`session_event` → `block_event` → payload) in JSON, so that consumers of `rex events --json` work unchanged. **Done.**

### From Rex's changelog (phase 1, brought by unit 4.8)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

93. As a script author, I want a `session.create`, `new_window`, `new_split` or `new_block` repeated with the same `idempotency_key` to make its object only once, so that retrying after a lost reply does not make two. Done, as a throwaway Rex shows: a call that repeats a key the same method took from the same principal, on any connection and with any arguments, makes nothing and gets the first call's answer, even once what it made has gone or while the first still runs; a call that failed leaves its key free; an empty key is none, and one over 128 bytes is refused with `bad_request`. Keys are kept ten minutes, where Rex says only "a short time" (a shortcut in `internal/rex/idempotency.go`); `session.new_layer` takes one as well once it exists. `TestDifferentialIdempotency`.

## Implementation Decisions

- **Schemas come from the argument types.** As in Rex, each method's input and
  output schema is generated from its Go argument and result structs, using
  the same library Rex uses (`github.com/google/jsonschema-go`) and struct
  tags, so `help.all` cannot drift from the code.
- **Terminals run on libghostty-vt.** Rex's server keeps each terminal in
  libghostty-vt, through the Go module `go.mitchellh.com/libghostty` (MIT),
  and a terminal stream's snapshot is that library's binary snapshot
  (`GHOSTSNP`, version 1, from `ghostty_snapshot_encode`). GoRex's server
  replaces its per-block MyGo terminal with the same module, pinned to the
  version Rex uses (`v0.0.0-20261123035439-5bbe1d0d0990` for preview.27),
  because the snapshot format is not promised to stay the same between
  versions. That gives byte-identical snapshots and Rex's own answers for
  `format`, `modes`, `title` and the other terminal methods. It brings cgo and
  a built `libghostty-vt-static`, which `tools/libghostty.sh` builds with
  Zig (0.17.1 for that Ghostty commit); on Windows, and for another
  platform, Zig is the C compiler too. A terminal has Rex's settings: cells
  of 8 by 16 pixels until a client gives a size, 64 MiB of scrollback, and
  grapheme clustering (mode 2027) on. A spike
  (December 2026) built it and passed a snapshot round trip on macOS, Linux
  and Windows x64, and decoded a snapshot taken from Rex's own server. On
  Windows it links statically against only system DLLs (the Universal C
  Runtime, so Windows 10 and later), and cgo needs
  `CGO_LDFLAGS_ALLOW='.*\.lib'` to accept the archive. The GoRex app keeps drawing with MyGo's
  terminal: it decodes a stream's snapshot with libghostty and hands MyGo the
  screen as escape sequences from libghostty's formatter.
- **The server owns the model.** The session server stops storing the app's
  layout as an opaque blob. It holds sessions → windows → layouts of blocks,
  plus focus, zoom and labels, and every change goes through
  an API method and emits events. The app keeps no layout state of its own: it
  renders `session.view` and applies `session_view_changed`.
- **Blocks have creators.** A block is created by a block creator; the
  terminal's creator is `com.superlogical.terminal`, and its methods and events
  live under that name, as in Rex. Today's PTY session becomes the terminal
  block's implementation. One table of creators (`internal/rex/creators.go`),
  the terminal its one entry in phase 1, gives `block_creator.list`,
  `help.all`'s `block_types`, the `<creator>.<method>` names and the flavors a
  layout or `session.new_block` may name; a flavor no creator provides fails
  with `not_found`, an empty one with `bad_request`, a full method name no
  creator has or a short one the block's creator lacks with
  `method_not_found`, as in Rex. A block keeps the creator and flavor it was
  made from, which `session.view`, `session.list_blocks`,
  `session.describe_block`, `block_event` and the saved state take from it. A
  creator is data (names, flavors, block methods, event schemas), not an
  interface: the server's block is still a terminal, and the one place a
  flavor turns into a block (`startBlock`) refuses any creator but the
  terminal, so streams, sizes, ownership sizes and the process watch stay the
  terminal's until a second creator arrives, which starts its blocks there.
  The app draws terminal blocks and shows any other as a pane naming its
  creator.

## Testing Decisions

- **Differential test against Rex.** Where `rex` is on PATH, `internal/rex/diff_test.go`
  runs each scenario against a throwaway Rex and a GoRex server through GoRex's
  client, and compares each step's result, error code and status, and the events
  a second connection attached to the session hears, IDs, times and host IDs
  normalised. It settles what Rex's guide leaves undocumented. It also
  prints the same in a block of the same size on each, and compares the
  snapshots their streams start with, which must be the same bytes.
- **Rex's CLI against GoRex.** Where Rex is installed, `TestRexCLI` runs Rex's
  own `rex` binary against a throwaway Rex and a GoRex server and compares what
  each command prints and how it ends, IDs, ID suffixes and ages normalised:
  `new`, `session new`, `ls`, `session inspect`, `send`, `capture`, `send-key`,
  `block call`, `split`, `block ls`, `window new`, `window ls`, `window rename`,
  `block rename`, `zoom`, `focus`, `session rename`, `client ls`, `api call`,
  `run --wait`, `run --keep-open`, a `split` whose command fails at once,
  `kill` and `api call server.stop`, and checks that
  `server.stop` drops another client with no close frame. `rex server stop`
  is not among them: it finds only servers that write Rex's runtime files,
  which GoRex does not. `server status`, `whoami`, `block types`,
  `block inspect`, `actions` and `keymap` must succeed, their output differing
  by design (GoRex's version, one creator, no Tailscale). `TestSIGTERM`
  checks that a SIGTERM stops a GoRex server in a process of its own as
  `server.stop` does. Every `rex` a test runs goes through one helper, which refuses, before
  running anything, a target that is not a socket in a directory the test
  made, or is the user's live Rex's socket through any symlink; it passes the
  target as `-S` and `REX_SERVER` with `--autostart=false`, drops every other
  `REX_` variable, and gives the CLI the test's own home. Each test's servers
  and throwaway Rex share that home, so none leaves runtime files in the
  user's.
- **GoRex's client and app against Rex.** The differential test already
  drives a throwaway Rex through GoRex's client: hello and welcome, requests,
  events, data connections and their snapshots. `TestAppOnRex` runs GoRex's
  app, as its other tests do, on a throwaway Rex: it attaches, draws the
  session's view, streams a terminal and types into it, follows the program
  in its foreground, declares its actions with `client.keymap` and performs
  one another client asks for, and follows the view as that client labels
  the window, splits a pane and its shell exits, closing its block. Its blocks run `/bin/sh`
  themselves: Rex starts the account's own shell, not `SHELL`'s, in a block
  that names none, and a test must not run the user's.
  `TestAppOnRexOtherOwner` shows a block another client owns at another
  size: the app's terminal takes the size of the stream's snapshot and of
  each `resize` message, where it comes in the output, whatever its view's
  size, so that what a program prints for the owner's width draws as the
  server's terminal holds it (5 Dec: on the user's Rex, with Rex.app
  owning the panes, lines broke early and drew over each other).
- **Rex's Mac app against GoRex, by hand.** Not automated: Rex.app keeps one
  set of settings and saved hosts per account, which the Rex a user runs
  shares. In a macOS account of its own, with Rex installed there:
  1. Run GoRex's server in the foreground: `eval "$(tools/libghostty.sh)"`,
     then `go run . -server`. It listens on
     `~/Library/Application Support/GoRex/server.sock`.
  2. In Rex.app, add a host whose address is that socket as a URL,
     `unix:///Users/<account>/Library/Application%20Support/GoRex/server.sock`,
     and connect to it.
  3. Check that Rex.app lists GoRex's sessions and draws a session's
     windows and blocks; that typing reaches a shell and its output shows;
     that splitting, zooming, closing a pane and renaming a window change
     GoRex's view, which GoRex's own app, attached too, follows; that
     `rex -S <that URL> client ls` lists Rex.app as a client of kind `app`
     and `rex -S <that URL> client inspect <its ID>` its actions; and that
     quitting Rex.app leaves GoRex's sessions running.
  4. Write down each call Rex.app makes that GoRex refuses: methods of later
     phases (`hosts.*`, `server.tailscale.*`, other creators') fail with
     `method_not_found`.
