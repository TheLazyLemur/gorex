# Rex parity, phase 1: The server

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The server owns the model: sessions, windows, blocks, clients; Rex's wire protocol, methods and events; the app becomes a client.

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

9. As a script author, I want the server to implement Rex's `session.*` methods (`create`, `list`, `view`, `new_window`, `new_split`, `new_block`, `close_window`, `focus_block`, `focus_direction`, `focus_next_pane`, `focus_previous_pane`, `focus_window`, `focus_next_window`, `focus_previous_window`, `move_block`, `move_window`, `move`, `swap_blocks`, `zoom_block`, `resize_pane`, `set_label`, `set_window_label`, `set_block_label`, `destroy`, `attach`, `attach_all`, `bootstrap`, `detach`, `detach_block`, `list_blocks`, `list_clients`, `describe_block`, `help`, `own_block`, `disown_block`), plus `focus_history.reverse` and `block_creator.list`, so that calls written for Rex work against GoRex. `own_block` and `disown_block` decide which client's size and colours a terminal uses. Done so far: all of them, a terminal taking the size its owner asks for. `idempotency_key` and `undoable` are taken and ignored. `session.destroy` sends `session_destroyed` to the clients that were attached and those attached to every session, and `session.move` sends `session_moved` (story 22). `block_creator.list` and `session.describe_block` list the terminal's events (story 21). The shell flavor takes Rex's options, its `options_schema` checked against a throwaway Rex's: `shell` (`none` starts `command` itself), `command`, `args`, `login`, `interactive`, `cwd`, `path_prepend`, `env` as an object, `size`, `theme`, `initial_input` and `exit`, whose closing rules GoRex does not follow yet: a block closes as its program exits. The server keeps Rex's default limits: 64 sessions and 1024 blocks on the server, 64 windows in a session and 64 blocks in a window, a call past one failing with `conflict` in Rex's words. As in Rex, a call past the sessions or the server's blocks is refused before any block starts; a `new_window` or `new_split` past a session's windows or a window's blocks starts its blocks, then closes them, sending `block_created`, `block_owner_changed` and `block_closed`; a `move_block` into a full window is refused. The differential test checks each against a throwaway Rex with the limits lowered. Rex's `--max-*` flags have no GoRex equivalent.
10. As a script author, I want `block.close`, `block.event` and `block.method` with Rex's rules (exactly one of `block_id` or `window_id`, `keep_last`, events limited to `key`, `paste`, `mouse`, `wheel`, `focus`), so that block control behaves the same. Done so far: all of them. `block.method` also takes a block method's full name, as `com.superlogical.terminal.write`. `block.event` encodes each event with libghostty's encoders as the terminal's modes ask, and the differential test checks what a program reads for each kind against a throwaway Rex, modes on and off, and the refusals.
11. As a script author, I want terminal blocks to offer Rex's block methods under `com.superlogical.terminal.` (`format`, `pwd`, `title`, `size`, `modes`, `process`, `input_mode`, `write`, `reset`, `clear`, `resize`, `set_theme`, `blob_read`, `clipboard_read`), so that I can read and drive a terminal. The terminal creator's other methods arrive with the features that need them: `list_dir`, `ports`, `download_begin` and `upload_begin` in phase 4, `program_status` and `program_resume_records` in phase 5. So do Rex's other creators: `com.superlogical.fs` in phase 4, `com.superlogical.tunnel` in phase 6, `com.superlogical.onboarding` in phase 7. Done so far: all of them, listed in `help.all`'s `block_types`; the differential test checks each result against a throwaway Rex's for the same program output in a block of the same size, and what `clear`, `reset`, `set_theme` and `resize` send a block's streams; a `resize` of the cells alone resizes the terminal too. On macOS Rex starts a login program under `/usr/bin/login`, which then names the process that set the title or the directory, and GoRex starts it itself.
12. As a script author, I want `client.*` methods (`list`, `inspect`, `action`, `perform`, `key`, `keymap`, `reply`, `set_label`, `set_script`), so that I can drive a connected app. Done so far: `list`, with what each client's hello says of it and the principal its socket's or, on Windows, its named pipe's credentials give, and `set_label`; `inspect`; `perform` and `reply`, as Rex has them: a client answers one request at a time, the rest waiting in its line (16 at most, more refused with `client_unavailable`), `timeout_ms` (10 s by default, 30 s at most) counting from a request's turn; a client that leaves or drops fails its requests with `client_unavailable`, the one it was asked before the others, and one waiting to reconnect refuses new ones; the client's error code reaches the caller as it is, with status 500 when Rex has no such code; `client.reply` and `client.perform` never wait in their connection's line, so a client can answer its own request. The differential test checks each against a throwaway Rex, a second connection playing the app; tests through the client check a timeout, a full line and a client leaving mid-request.
13. As a script author, I want `server.version`, `server.status`, `server.stop`, `server.whoami` and `server.config_reload`, so that I can manage the server. Done so far: `server.version`, `server.status`, `server.stop`, `server.whoami`, which gives the caller's principal and the account the server runs as, and `server.config_reload`, which counts the load in `config.generation` and sends `keymap_changed` to every connected client; GoRex has no configuration file until phase 3, so a reload finds none, as Rex does with no file: an empty hash and no diagnostics. The differential test checks both against a throwaway Rex started with no configuration file. As in Rex, neither they nor the `welcome` give `api_min_revision`, though GoRex still refuses a client that cannot speak revision 31.
14. As a user, I want `rex server stop` to stop the server and end every program in it, `--if-idle` to stop it only when it has no sessions and no other client (exit 1 and say what's using it otherwise), and `--discard` to delete the saved sessions too, with `server.stop` accepted only over the local socket or named pipe, so that I can stop the server safely and nobody can stop it remotely. As in Rex, `server.stop` takes only `if_idle`; `--discard` is the CLI's, done once the server has stopped. Done so far: `server.stop` as Rex has it: `help.all` marks it and `server.config_reload` `local`, as Rex marks them, and a client not on the local socket or pipe would get Rex's `internal` with status 403, though GoRex listens nowhere else; with `if_idle`, a server with a session or another client connection answers `conflict` in Rex's words (`the server has 1 session and 1 other client connection`); the server answers, waits up to a second for the caller to close its connection, then ends every program and removes its socket. The other clients get a 1001 close, where Rex drops their connections without one. GoRex's `-stop` flag calls it; Rex's own `rex server stop` against GoRex is checked with Rex's CLI (Testing Decisions). On Windows the server listens, as Rex does, on a named pipe rather than a Unix socket: `\\.\pipe\gorex-` and a hash of its directory, as Rex's own pipe name is not documented; only the server's user may open it, no other machine may reach it, and its endpoint reads `npipe:////./pipe/…`. A client of it is a `windows_peer` over `named_pipe`, with its process ID and its account's SID. This builds and vets for Windows but has not been run there.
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

    Done so far: all of it; requests run one at a time per connection, an order Rex allows. A request that names a session the connection has not attached to fails with `conflict`, or `session_not_found` when the session does not exist, but in `session.attach`, `session.detach`, `client.list` and `client.perform`, as in Rex.
19. As a client author, I want `data.connect` tickets and a data connection that streams a block's content as Rex's does: a WebSocket at `GET /api/data`, Rex's binary HELLO, RESUME, WELCOME and REJECT messages with its seven REJECT reasons, and a `rex.data.terminal.v1` stream that starts with libghostty's snapshot of the terminal and carries Rex's messages (resize, theme, child exited) as `ESC _ rex1;…` sequences, so that terminal output streams the way Rex's does. Done so far: all of it, `theme` after the first `resize` and with each `set_theme`, as the differential test checks against a throwaway Rex. The snapshot is byte for byte the one Rex's stream starts with for the same output in a block of the same size, which the differential test checks. Rex's messages go in where libghostty's parser is at ground, so none lands inside a program's escape sequence, but for `child_exited`, sent as the program exits whatever state it left.

### Events (phase 1)

20. As a script author, I want session events (`window_created`, `window_closed`, `window_label_changed`, `active_window_changed`, `block_created`, `block_closed`, `session_label_changed`, `session_view_changed`, `client_connected`, `client_disconnected`, `client_connection_changed`, `creator_changed`, `block_owner_changed`, and `block_event`, which carries a block's own events), so that I can react to layout changes. Done so far: all of them. `creator_changed` is never sent: Rex sends it when the creators a session can use change, and GoRex's one creator never does.
21. As a script author, I want terminal events (`child_exited`, `pwd_changed`, `title_changed`, `bell`, `process_changed`, `desktop_notification`, `progress_report`, `clipboard_written`, `size_changed`, `selection_copied`, `url_clicked`) with Rex's fields, so that I can react to what programs do. `ports_changed` arrives in phase 4 with `ports`; `program_status_changed`, `program_status_removed` and `program_resume_changed` arrive in phase 5. Done so far: all of them, with Rex's fields, listed in `block_creator.list` and `session.describe_block` with Rex's schemas, which the parity test checks against the Rex on the same machine. As in Rex, title, directory, progress, bell and clipboard events go at most once each 100 ms, the newest of those in between going at its end, and a copy skipped so is not kept; a copy's text goes in the event while the payload stays under 48 KiB; `process_changed` comes as the program starts (with no foreground), as the foreground process or its directory changes, which the server looks at every 100 ms, and as a client opens a stream of the terminal; `child_exited` comes after the events still held, its `error` the reason Go's `exec` gives, a signal's exit code -1; `size_changed` comes with each `resize` the terminal takes, and when a new owner's size changes it. As in Rex, the left button of `block.event`'s mouse selects text where the program does not take the mouse, with shift where it does, and on a link a program printed with OSC 8 always: the server makes the selection with libghostty's gesture and sends `selection_copied` as the button comes up after a drag (the cell under the pointer included) or a double or triple click (within 500 ms, at the same cell), its text left out past 48 KiB and kept for `blob_read`; a click on a link that selects nothing sends `url_clicked`. Rex keeps sending the mouse to the selection once a first mouse event found the program not asking for it, though the program asks later; GoRex follows the program's modes at each event. The differential test checks each against a throwaway Rex.
22. As a script author, I want server events (`session_created`, `session_destroyed`, `session_moved`, `client_joined`, `client_left`, `client_changed`, `keymap_changed`, `event_dropped`), so that I can watch the whole server. The events that ask a client to do something (`client_call_requested`, `client_perform_requested`, `client_prompt_requested`, `client_prompt_ended`, `client_performed`, `client_script_events_dropped`) come with the `client.*` methods of story 12: so far `client_perform_requested`, to the asked client alone, and `client_performed`, to the connections whose `event_scope` is `all`, sent as a request ends, before a leaving client's `client_left`; `hosts_changed` and `tailscale_status_changed` come in phase 6. Done so far: all of them. As in Rex, `keymap_changed` comes after each `server.config_reload` (story 13) to every connected client, attached or not; `session_created`, `session_destroyed` and `session_moved` reach the connections of either `event_scope`, the client events only those of `all`; a session made with windows sends `session_created` alone, not its windows' events, and a move that leaves the order as it was sends nothing; `client_changed` comes as a client's label changes, or as it reconnects saying other things of itself. An event too large for a message goes as `event_dropped`, naming the block event it was, and a connection more than 8 MiB of events behind closes with 1008 `event backlog exceeded`, which tests through the client check. The differential test checks the others against a throwaway Rex.
23. As a script author, I want events wrapped exactly as Rex wraps them (`session_event` → `block_event` → payload) in JSON, so that consumers of `rex events --json` work unchanged. **Done.**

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
- **Rex's CLI against GoRex.** Where Rex is installed, Rex's own `rex` binary
  runs against a GoRex server (`REX_SERVER` pointed at it): `rex api list`,
  `rex ls`, `rex new` and `rex capture` must work as they do against Rex. This
  checks the wire protocol with a client GoRex didn't write.
