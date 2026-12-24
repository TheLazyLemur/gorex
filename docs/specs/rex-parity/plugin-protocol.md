# Block plugin protocol

Rex runs each block plugin as a process of its own and talks to it over two
pipes and a Unix socket. Rex calls the protocol experimental and does not
document it; this page is what a recording shows. GoRex's side of it is
`internal/blockplugin`.

## How it was recorded

Against Rex 1.1.0-preview.2 (API revision 64) on macOS, with a throwaway
server (`rex server run --listen unix:///tmp/r311/s --state-dir …`, its own
`HOME`). A Lua module plugin (`rex.plugin{ name = "counter", module =
"counter_mod" }`) runs as a child `rex` process:

    rex __internal lua-plugin --root=DIR --file=DIR/counter_mod.lua --endpoint=unix:///tmp/r311/s

with `REX_PLUGIN_PIPES=3,4` and `REX_SERVER` set. A pass-through command
plugin (Python) was declared in its place: it ran that same command with
pipes of its own, rewrote `data_endpoint` in the hello to a socket of its
own, and logged every line both ways and every byte of every data
connection. The session made blocks (`rex block new`), called their methods
(`rex block call`), typed into the terminal UI (`rex block send-key`, the
`input` method), resized it (the `resize` method), opened it from a client
(`data.connect` with `rex.data.terminal.v1`), reloaded the config with a
changed entry (snapshot and restore), closed blocks and stopped the server,
with and without `--restore=false`. A second, scripted fake plugin answered
hello in the wrong ways to record Rex's start failures.

`internal/blockplugin/testdata/session.txt` and `messages.txt` hold the
recorded lines; the tests replay them.

## Process

- The program and its arguments are the entry's `command`, run in the
  plugin's `state_dir` with the server's environment plus the entry's `env`,
  `REX_PLUGIN_PIPES=3,4` and `REX_SERVER` (the server's endpoint). What is
  meant for the server alone, such as `REX_SERVER_LOG_PATH`, is left out, as
  it is for terminals, and so are `OSC7577_TOKEN`, `LISTEN_FDS` and
  `LISTEN_PID`; `REX_SESSION`, `REX_BLOCK` and `REX_BIN_DIR` pass.
- fd 3 is the plugin's input, fd 4 its output (Rex names them
  `rex-plugin-in` and `rex-plugin-out`). Each message is one JSON object on
  one line, ended by `\n`, `type` first. Rex escapes `<`, `>` and `&` in the
  hello's `settings` (as `\u003c` and so on), and so does GoRex; elsewhere
  it is not recorded, and GoRex does not.
- Each line the plugin writes on stdout or stderr is logged as
  `msg=<line> plugin=<name> stream=stderr`, without its escape sequences and
  cut at 8 KiB. What is more than 16 KiB a second is dropped, and the log
  says so. Rex leaves other control characters as they are; GoRex, on
  purpose, logs them as spaces, since a carriage return or a C1 character
  could drive the terminal that shows the log.
- The plugin's directories (`plugins/`, `<hash8>/`, `<server pid>/`) are
  mode 0700. GoRex also makes the data socket 0600.
- A line Rex cannot read is skipped and logged: `skipping a line from the
  plugin that could not be read … error="bad plugin protocol message: …"`.
  A reply to no waiting request is logged and dropped: `dropping a reply to
  a request that is not waiting … id=1`. So is a second welcome: `skipping a
  message the plugin should not have sent … type=welcome`, and a line of more
  than 8 MiB. Rex logs the first five of each kind, and how many it left out.
- Twenty of those within a minute, before or after the welcome, are the
  limit: `the plugin broke the protocol too often: 20 violations within
  1m0s`. The plugin is killed and is `plugin_flooding`. An empty line and a
  message of an unknown type do not count.

## Handshake

Rex writes `hello` first:

    {"type":"hello","api_revision":64,"rex_version":"1.1.0-preview.2","name":"counter","state_dir":"<state>/servers/<hash>/plugins/state/counter","scratch_dir":"<state>/servers/<hash>/plugins/run/<server pid>/scratch/counter","host_id":"<uuid>","sessions_saved":true,"settings":{"a":1},"data_endpoint":"<config dir>/plugins/<hash8>/<server pid>/<n>.sock"}

`sessions_saved` is left out when the server runs with `--restore=false`,
`settings` when the entry has none. `<n>` numbers the server's plugins from
0, in the order they are declared, and stays the same when a plugin
restarts. The plugin answers `welcome`:

    {"type":"welcome","api_revision":64,"version":"v0.0.0-…","creators":[{"name":"com.example.counter","title":"Counter","description":"Counts presses of j.","flavors":[{"name":"counter","title":"Counter","description":"Counts presses of j.","ui":["terminal"]}],"api":{"events":{…},"methods":{"bump":{"description":"Add one.","actions":[{"name":"bump","title":"Bump Counter","description":"Add one."}]},"get":{…}}}}]}

What Rex does with the answer:

| Answer | Rex |
|---|---|
| `welcome` | `plugin is up … version=… revision=… creators=N`. `api_revision` and `version` may be left out (revision 0); any revision from 0 to Rex's own is taken. |
| `welcome` with `api_revision` 99 | `plugin protocol version mismatch: the host speaks API revisions 0..64 and the plugin chose 99 (the plugin and Rex are probably different versions, so update Rex)`; `plugin_failed`, last error "the plugin asked for an API revision that this server does not support, so the plugin and Rex are probably different versions". |
| `welcome` with `"creators":[]` | Up, with no creators (a command plugin). |
| a creator without a description | Up; that creator is left out: `leaving out a block creator the plugin offers … error="creator description is required"`. So is one with no title or flavors, a flavor with no title or description (one of spaces is none), a name that is not allowed, or an `options_schema` that is no JSON schema. |
| a creator, or a flavor, twice | The first creator of a name counts, and the last flavor. |
| a member of the wrong type, such as `"api":"x"` | Rex cannot read the line, so the plugin has not answered. GoRex reads `api` with the creator, and leaves out only that creator. |
| `bye` | `the plugin refused to start: <reason>`. A Lua plugin with no valid block type sends `{"type":"bye","reason":"the plugin's block creators are not valid: the plugin offers no block creators"}` and exits 1. |
| nothing for 10 s | it is killed: `the plugin did not answer hello in time (10s) (signal: killed)`. |
| exits | `the plugin closed its pipe without saying goodbye (exit status 3)` (#311's probe), or `(signal: killed)` when Rex killed it after its pipe closed (all six exits of the scripted fake). |

The data endpoint must be absolute and fit a Unix socket: `the data stream
socket path %q is %d bytes, longer than the %d bytes this system allows for
a Unix socket; use a shorter directory` (103 on macOS).

## Requests and replies

A request has `id` (counting from 1 for each plugin start) and, when it has
a deadline, `timeout_ms`: what is left of it when sent (9998 is seen).
The reply is `{"type":"reply","id":N}`, with `result` when there is one, or
`error`:

    {"type":"reply","id":5,"result":{"n":1}}
    {"type":"reply","id":5,"error":{"code":"internal","message":"counter_mod.lua:13: boom"}}

Rex shows the error to the API caller as `counter_mod.lua:13: boom (status=500
code=internal)`.

| Request (Rex → plugin) | `timeout_ms` seen | Members after `id`, `timeout_ms` |
|---|---|---|
| `ping` | 10000, every 15 s | — |
| `block.create` | 30000 | `session_id`, `block_id`, `creator`, `flavor`, `options`?, `caller`? |
| `block.restore` | 30000 | `session_id`, `block_id`, `creator`, `flavor`, `options`?, `dir` |
| `block.snapshot` | 10000; 1999 at server stop | `block_id`, `dir` |
| `block.call` | none | `block_id`, `method`, `args`? (`{}` when the caller sent none), `caller`? |
| `block.close` | 3000 | `block_id` |
| `terminal.open` | 5000 | `block_id`, `stream_id`, `token`, `size` {`columns`, `rows`, `cell_width`, `cell_height`}, `env` (`["TERM=xterm-256color","COLORTERM=truecolor"]`) |

`caller` is `{"client_id":"client:…","principal":{"kind":"peer","transport":"unix","display":"uid 501","uid":501,"gid":20,"pid":92042}}`.
`creator` is the creator's name and `flavor` the flavor's short name
(`counter`, not `com.example.counter.counter`). `block.snapshot`'s `dir` is
`<scratch_dir>/snapshot-<n>`; `block.restore`'s is `<scratch_dir>/restore-<n>`
holding what the snapshot left.

## Events and actions

Rex sends each block the server events it hears, numbered per block from 1:

    {"type":"block.event","block_id":"block:…","seq":1,"event":{"type":"session_attached","payload":{"session_id":"session:…","block_id":"block:…"}}}

Seen: `session_attached`, `owner_changed`, `session_view_changed`,
`client_connected`, `client_connection_changed` (`client_id`,
`connection_state`), `client_disconnected`, and `block_event` (any block's
event, the plugin's own included, with `block_id`, `creator_name`, `name`,
`payload`). The plugin acks with the highest `seq` it has handled; one ack
may cover several events:

    {"type":"ack","block_id":"block:…","seq":6}

The plugin's own messages about a block are `block.action`, numbered per
block from 1, which Rex acks the same way:

    {"type":"block.action","block_id":"block:…","seq":1,"action":{"type":"event","payload":{"name":"changed","payload":{"n":2}}}}
    {"type":"ack","block_id":"block:…","seq":1}

Rex then sends the event back as a `block_event`, as to every block.

## Terminal UI

A plugin block with `"ui":["terminal"]` has a terminal that Rex runs: the
block's API gets the terminal's methods (`resize`, `input`, `write`,
`format`, `size`, …) next to the plugin's own; it lacks those about a
program on a pseudo-terminal (`input_mode`, `ports`, `list_dir`,
`upload_begin`, `download_begin`, `program_resume_records` and the
`child_exited`, `process_*`, `ports_*` and `program_*` events), `process`
says only `{"last_exit":null}` and `program_status` has no records. A block
whose plugin declares one of the terminal's names, those it lacks too, is
closed right after `block.create`, and the client gets `bad_request`:
`hosting the terminal UI of flavor "F": the block's API uses names reserved
for its terminal: methods clear, write and event bell`. `ui` and the
plugin's own API count as they were when the block was made, or when its
plugin first brought it back after the server started: a plugin that
restarts and drops `"terminal"` still gets `terminal.open`, and one that
adds it does not. A saved block that waits for its plugin has no methods.

The first size a client gives the block, the first input to it (`send-key`,
`input`, `write`, a paste; the UI then opens at 80×24 with 8×16 cells) or
the first client that opens the block's terminal stream makes Rex send
`terminal.open` with a fresh `stream_id` (counted per block, with gaps) and
a token. Focus, the mouse, the wheel, `format`, `clear` and `reset` do not.
After the reply, the plugin connects to `data_endpoint` and sends 0x01 then the
token's 16 bytes (the token in `terminal.open` is their base64url without
padding: `ddMB0ZgQPH6OSY7_tm5_4w` → `75d301d1…7fe3`). From then on:

- plugin → Rex: the UI's output, as is (escape sequences; the Lua UI starts
  with `ESC[?1049;2004;2031h ESC[?25;7l ESC[=1;1u`).
- Rex → plugin: frames of a kind byte, a big-endian uint32 length and the
  payload. Kind 1 is input (`01 00000001 6a` for `j`; a paste arrives
  bracketed, `ESC[200~hi ESC[201~ CR`); kind 2 is a resize, four big-endian
  uint32s: columns, rows, cell width, cell height
  (`02 00000010 00000064 0000001e 00000008 00000010` for 100×30, 8×16).
  From Rex's binary (#311): the plugin uses a resize only when its payload
  is exactly 16 bytes, and ignores kinds it does not know. Rex
  1.1.0-preview.3 adds kind 3, watched: byte 0 non-zero means a client
  watches the UI, and an empty payload is ignored. preview.2 has no
  watched frame.

Rex splits input at 64 KiB a frame. Every `resize` a client sends makes a
resize frame, also one of the same size; so do `clear` and `reset`, which
ask the UI to draw again.

Rex waits 5 s for the reply and the connection, then shows `the plugin did
not start the terminal UI in time` and sends `data.cancel`; a connection
with a wrong token is closed and changes nothing, and one that comes before
the reply counts. The UI runs until its connection closes. Then Rex waits
2 s for `data.closed`, whose `count` must be the bytes that arrived (`the
plugin broke the data stream protocol: data.closed counted 999 bytes, but 3
arrived`, or `the plugin's connection for the stream ended without a
reason`), and goes by its `terminal_result`:

- `done` closes the block, for the reason `exit`.
- `stopped` leaves the terminal, and says nothing.
- anything else shows `Error: MESSAGE` (`the terminal UI failed` without
  one), on one line cut at about 1,000 bytes, and `Press a key to start
  again.`

In each case Rex first brings the terminal back: off the alternate screen
(its images deleted), each mode off its default except 3, 6, 40 and 1048,
then `ESC[0m ESC(B SI ESC[0 q ESC[<99u ESC[=0;1u ESC[>4m`. A key pressed or
repeated, also a modifier alone, and a paste, also an empty one, start the UI
again and are not typed; the `write` and `input` methods and a new stream
start it too, and what they type is. A size, the mouse, the wheel, focus,
`clear` and `reset` do not.

While its plugin is down, the terminal's own methods answer, what `write` and
`input` type waits for the UI, `block.event` other than focus and
`data.connect` fail with `block_unavailable`, and so do the plugin's own
methods. The UI then opens again by itself, unless it had failed or never
opened. A fault of the block ends the UI until its restore. Undoing a close
finds the UI running. A server that starts again keeps neither the screen
nor the size: the UI opens when something needs it, as for a new block.

The terminal UI stays open while no client watches it. Closing it, Rex
closes the connection, then sends `data.cancel`; the plugin answers
`data.closed`:

    {"type":"data.cancel","block_id":"block:…","stream_id":4,"cause":"other"}
    {"type":"data.closed","block_id":"block:…","stream_id":4,"code":1,"count":250,"message":"context canceled","terminal_result":"failed"}

(`code` 7, `"message":"EOF"` when the connection closed first.) Rex closes
it before `block.close`, and at a restart after `shutdown`. At a server
stop Rex sends no `data.cancel`: it closes the connection after `shutdown`,
and the plugin still sends `data.closed` before `bye`. The `cause` of a
`data.*` message is `block_closed`, `client_closed` or `client_aborted`;
any other value means `other` (from the binary). After a plugin's
restart, Rex opens the terminal UI again at its last size.

## Shutdown

- Restarting a plugin (`config reload` after its entry changed):
  `block.snapshot` for each block, then `{"type":"shutdown","grace_ms":5000}`.
- Stopping the server: `{"type":"stopping"}`, `block.snapshot` for each
  block when sessions are saved, then `{"type":"shutdown","grace_ms":1000}`.

The plugin answers `{"type":"bye","reason":"shutdown"}` and exits 0. After
a `bye`, including one that refuses to start, Rex closes the plugin's
fd 3. On the next start Rex sends `block.restore` for each saved block
before anything else, whether or not the hello has `sessions_saved`.

## Supervising

GoRex's side is `internal/rex/plugins.go`. All of this was recorded with
scripted plugins declared in the configuration file (#312), from Rex
1.1.0-preview.2 and again from 1.1.0-preview.3, which did the same.
`TestPluginsMatchRex` compares GoRex with the installed Rex.

- An entry's own `REX_SERVER` wins over the server's; `REX_PLUGIN_PIPES` is
  always the server's.
- A crash, a hello that is not answered in 10 s, a program that cannot be
  started, a plugin that stops answering and one that breaks the protocol too
  often are tried again after 1, 2, 4, 8 and 16 s. The sixth failure within
  10 minutes is the last:
  `plugin_failed`, until a restart is asked for or the file is loaded again.
- A `bye` in answer to hello, or a revision Rex does not speak, is
  `plugin_failed` at once; a `bye` while running is `plugin_exited` at once,
  and kills a plugin that has not exited 5 s later. Neither is tried again.
- Rex sends `ping` every 15 s, and kills a plugin that has not answered in
  10 s (`plugin_unresponsive`).
- Loading the file again leaves an unchanged plugin that runs alone,
  restarts one whose command, environment or settings changed, and starts
  one that had stopped. An entry with a mistake keeps its plugin as it was;
  one with no readable name keeps every plugin; a file that fails changes
  none, except at the server's start, when the plugins declared before the
  error run.
- A program that changed on disk, or was only touched, is noticed within a
  minute, and the plugin started again: one that runs, and one that refused,
  left or was given up. So is a program that was missing, once it is there.
- A plugin enabled for the first time is `plugin_starting`.
- Loading a file that changes no plugin does not raise `plugins_generation`,
  which a server without plugins leaves out.
- A data socket's path that is too long for the system leaves the plugin out
  of Rex's list. GoRex lists it as `plugin_failed`, and the log says why.
- `rex server stop` returns once the server has gone, which a plugin that
  ignores shutdown delays by 1 s.
- `version` and `plugin_message` are the plugin's words on one line of at
  most 256 bytes, control characters replaced by spaces. Format characters,
  such as U+2028 and U+202E, stay.
- What a plugin started ends with it, unless it left the process group.

## Blocks

Measured on 1.1.0-preview.2 and preview.3, which behave alike, with
`internal/rex/testdata/blocks` (#477), and kept by `TestPluginBlocksMatchRex`, but for what says otherwise.

**Making one.** Rex lists a creator's flavors by name, in byte order. It does not check the options against `options_schema`:
the plugin gets any JSON. An error's `code` is one of `not_found`,
`conflict`, `invalid_input` (`bad_request` to the caller), `refused` and
`too_large`; any other is `internal`. The caller reads `creating "com.example.probe.page":
<message>`. A plugin that exits before it answers leaves no block.

**Calls.** Rex checks the arguments against `input_schema` before it asks
the plugin, and nothing it answers against `output_schema`. A schema whose
references lead back to themselves (`{"$ref":"#"}`) fails each call with
`bad_request` (`reference cycle`). A call has no
deadline, but fails at once when its block does (`block.fault`).

**Actions.** `event`, `checkpoint` (Rex asks for a snapshot, by hand: at once,
and once for a burst) and `close` (`block_closed` says `exit`, then the plugin
gets `block.close`); others are ignored. Every action is acked, one for a block
that is not the plugin's or that nobody knows too, but not one whose `seq` is
no higher than an earlier one's, which Rex still does. A block ID that does
not look like one breaks the protocol.

**Events.** Beside those above, `block_created` and `block_closed` of other
blocks, `focus` (`action` `in` or `out`), and what `block.event` sends: `key`,
`mouse`, `wheel` and `paste`, written out in full: a mouse's `buttons` (an object
of booleans) and `pixel`, null when not given, a wheel's `delta_z`, an unknown key
as `unidentified` and an unknown button as `unknown`. One whose `action` or
`delta_mode` is no known word is accepted and never comes. After a restore the block gets
`session_attached` again, its events numbered from 1. In another session it
gets `focus` `out`, then `session_attached`. A block with a terminal UI hears
`focus` only as `block.event` sends it, not from the view. `creator_changed`
(`{}`) comes once, as the plugin's entry is removed. While its plugin is asked
to stop, a block hears nothing else, but for a `session_view_changed` that some
get after `creator_changed`. A block restored while its close may still be undone
gets `session_attached` then, and nothing more of it at the undo.

**Snapshots.** Asked for within a second of a new block, at a `checkpoint`,
before a restart, and as the server stops (2 s in place of 10); not after calls
or by the clock. Every file must be a regular one that Rex can read. For a pipe
in the place of the directory Rex waits for ever, and the plugin's restart with
it; GoRex refuses it. A plugin
that fails one at a restart is killed, without `shutdown`. Rex keeps the last good
snapshot. A block that has none yet gets a `block.restore` without `dir`. Rex copied one of 1 GiB; GoRex takes up to 256 MiB and 10000
files for a block.

**Why a block can't take calls**, beside its plugin's reasons:

| Reason | When |
|---|---|
| `restoring` | The plugin was asked for it. After a server start its state is `starting`, and calls wait. |
| `block_failed` | `block.fault`. |
| `restore_failed`, `state_incompatible` | The restore failed, the second for the code `not_restorable`. Like `block_failed`, it stays until `server.plugin_restart` or a new server asks once more; a crash or a reload does not. |
| `plugin_missing` | The plugin runs, but no longer offers its creator. |
| `plugin_disabled` | Its entry has `enabled = false`, also when the entry is then removed, or was removed before. Its creators stay listed until it is removed. |
| `plugin_removed` | Its entry is gone. `server.status` lists the plugin while it has blocks. |
| `creator_missing` | The server started and no plugin of the name offered the creator yet: the plugin is gone, disabled, starting or crashing. The message says so when another plugin offers it, which does not get the block. |

A block that moved to another session hears its `owner_changed` (`create`) there.

Where GoRex differs: it tells `owner_changed` before the `session_view_changed`
of the same change; it tells a crash in one `block_availability_changed`, with
`retry_at`, where Rex sends one without and one with it; control characters in a
plugin's error message become spaces; a plugin that leaves 16 MiB of events unread
is killed as `plugin_unresponsive`; a full method name on another creator's
block fails with GoRex's own message; options nested so deep that the sessions
could not be saved are refused; bytes that are no UTF-8 become U+FFFD; a creator
with a schema that has both `$defs` and `definitions` is left out, where Rex
offers it without its methods; and the arguments of a method are not checked
against a schema whose references may lead back to themselves.

## Lua modules

`rex.plugin{ name = "p", module = "m" }` names a file as `require` finds it,
from the configuration's directory: `m.lua`, `m/init.lua`, or `a/m.lua` for
`a.m`. Rex starts its own program for it, `rex __internal lua-plugin`, and
GoRex the `rex` of its `BinDir` (the app is its server too, and has no such
command). It is a plugin like any other that offers the block types its file
declares with `rex.block_type`. Measured on Rex 1.1.0-preview.2 with that
program driven by hand and with throwaway servers. The cases of the program are
kept in `internal/rex/testdata/luablocks`, and run on both by
`TestLuaBlocksMatchRex`; the servers' are in `TestLuaBlocksServedLikeRex`.

**Files.** Each `.lua` file in the directory of a module that has one of its
own is parsed as the configuration is read. One that does not parse leaves the
entry out, and its plugin as it was. A reload restarts the plugin when one of
them changed, also when only its time did, and nothing else.
`rex config check` names the module's file.

**Callbacks.** `create`, `close`, `key`, `keys`, `on`, methods and timers of a
block run one at a time, in the order they came; `rex.sleep`, `rex.exec`,
`self:input` and API calls let other blocks run meanwhile. All blocks of a
plugin share a Lua state, so one that computes holds up the others of its
plugin, and no other plugin. A callback may compute for 1 s (`draw` for
0.25 s, the file for 8 s as it loads) and is then stopped, inside `pcall` too;
the third of one callback in a row to be stopped fails the block
(`block.fault`). A callback in a call that cannot be stopped, such as opening a
pipe nobody writes to, ends the process after about 11 s. `draw` runs once
after the callbacks that may have changed something, at most 120 times a
second, and cannot wait.

**State.** `self.state` is saved as JSON in `state.json` of a snapshot. What
JSON cannot hold (a function, a cycle, NaN) fails the snapshot, and the last
good one stays. A table with other keys than 1 to n is an object, and its
numbers come back as strings. `create` runs again for a block that is brought
back, with its state in place. A state that is not a JSON object starts empty,
with a warning.

**Reach.** From a callback of a block, `rex.session`, `rex.block` and
`rex.client` go to the block's own session alone, without a client:

- the methods of the session but `attach`, `attach_all`, `bootstrap`,
  `create`, `destroy`, `detach`, `list`, `move` and `transfer_window`
  (`method not found`), and `own_block` and `disown_block` (`the caller must
  be a client attached to the session`);
- the methods of the other blocks in it, not its own (it would wait for
  itself), `block.close`, `block.event` or `client.*` (`a block cannot call
  …`).

`rex.call` and `rex.invoke`, and everything from the file's own timers and
`rex.on` handlers, use a connection of the plugin's own. It is attached to no
session unless the file sets a `rex.on` handler, or calls `session.attach`; it
then reaches what any client of the server's does. A module also has `io`,
`os` and `rex.exec`, as the configuration file has.

**Differences from Rex 1.1.0-preview.2**, on purpose:

- State is saved about 2 s after a change as well, with a `checkpoint` action,
  as 1.1.0-preview.3 does. preview.2 loses it in a crash.
- A JSON `null` in the state is saved (as preview.3), though it is gone once
  the state is read again, as in Rex, and a state that is a list
  comes back as it was saved, where Rex starts empty.
- A module's process that keeps more than 1 GiB of Lua values ends, and the
  server starts it again. Rex sets no limit.
- A screen is drawn at 2000×2000 at most.
- `ctx` of a method that a block calls names the plugin's own connection as
  its client; Rex's is empty.
- `rex.tui.field`, `rex.tui.text_view`, `frame:list`, `frame:field`,
  `frame:hints` and `frame:text_view` raise an error that says so: they are not
  done yet.

## Not recorded yet

Rex's SDK (`sdk/blockplugin/protocol`) has these too, which no plugin here
sent. GoRex sends `cancel` (`cause` `deadline`, or left to mean `abandoned`).

- `cancel`'s other cause, `shutdown` (from the binary).
- Data streams of blocks (`data.open` {`id`, `timeout_ms`, `block_id`,
  `stream_id`, `ref`, `client_id`, `nonce`, `subprotocol`, `token`},
  `data.input_end`, `data.output_end`, `data.stop_input`, with `count` and
  `lost`) and `host.issue_ticket` {`id`, `timeout_ms`, `call_id`,
  `block_id`, `ref`, `subprotocol`?}: for plugins that serve
  `rex.data.bytes.v1`, such as a file browser. `data.open` and
  `host.issue_ticket` are requests; their shapes come from the binary's
  type strings.
- `net.status`, and the requests `net.accept`, `net.dial` and `net.who_is`.
- When Rex counts its five warnings of a kind anew in a plugin that runs on.

For `rex.json.null` as a member of an entry, Rex 1.1.0-preview.2 takes it as
not set and 1.1.0-preview.3 refuses the entry (`got userdata`). GoRex does as
preview.3.

GoRex does not send the watched frame of preview.3.
