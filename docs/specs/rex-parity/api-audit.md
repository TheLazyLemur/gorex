# API audit: GoRex's app on Rex's server (lane B, 5 Dec)

Question: what does GoRex's Mac app rely on that Rex's server lacks or
does differently, so that the app works on a Rex server as on GoRex's own?

Rex measured: a throwaway `rex server run` of the installed Rex
(Rex.app 1.0.0, server `rex_version` 1.0.1, commit fd6318a2a8b1,
`api_revision` 31), started only through the guarded test helpers, every
block `"shell": "none", "login": false`. The user's live Rex was not
contacted. "Seen" means observed in a run or a probe; "code" means read
in GoRex's code; "inferred" means neither.

Two set-ups matter:

- **User's set-up**: the app's home server is GoRex's, and Rex's server is
  a remote host (Add Remote Host with Rex's socket), often with Rex.app
  showing the same blocks at another size.
- **Rex as home**: the app's own socket is a Rex server. Not how the user
  runs it, but the deepest test of the session and block methods.

## Ranked findings

| # | Finding | Set-up | Evidence | Fix | Size | Owner |
|---|---|---|---|---|---|---|
| 1 | The app drops the terminal stream's in-band `resize` (and `theme`) messages, so a pane whose block another client owns draws at the app's own size while the server's terminal keeps the owner's: lines break early and stray characters sit in the last column (shot 07) | user's | code: `Stream.parse` (internal/rex/client.go:811) discards every `ESC _rex1;…` message; seen: a non-owner's `resize` is held as `desired`, `size` keeps the owner's 100×30, the stream's `resize` names the owner (probe "non-owner resize") | When the app does not own a block, size its terminal grid to the stream's `resize` cols/rows (clip or pad the view), and back to its own when it becomes owner; apply `theme` too | M | lane C |
| 2 | `block.set_font_size` does not exist on Rex: ⌘+/⌘- on a Rex host shows `netapi: no handler…` | user's | seen: Rex returns `APIError{Code: "method_not_found", Status: 404}`; TestFontSizePerBlock and TestRexKeys (its ⇧⌘= check only) fail on Rex | On `method_not_found`, do what Rex's app does (client-wide size, no server call), or check `help.all` once per host | S | lane C |
| 3 | TestParity and TestParityEvents read the user's **live** Rex (`/api/help` on its socket; `block_creator.list` with GOREX_DIR pointed at Rex's live folder) on every full run | tests | code: internal/rex/parity_test.go:96-98, 148-151 | Fetch both from `startRex(t)` instead; drop the "skip when no Rex runs" path | S | lane B or parent |
| 4 | A pane's start directory comes from the first `process` sample. Rex answers it, right after creation, with its pre-exec child (`name` "rex", argv0 the rex CLI path) and no `foreground`; GoRex with the shell at once. `startDir` then stays empty: the hover card's directory and the label's fallback are blank on Rex | both | seen: probe "process at once"; TestOpenFolders and TestScriptSessions fail on Rex as home only on the directory | Take `startDir` from the `cwd` the app asked for when it made the block, else fill it from the first info with a directory (state.go:941, activity.go:414) | S | app |
| 5 | GoRex's server keeps a detached client's `desired` size; Rex drops it on `session.detach` | server | seen: probe "non-owner resize" step 9 (`desired[1]`) | Drop the client's desired sizes when it detaches (internal/rex owners) | S | server |
| 6 | Tailscale app tests cannot run on Rex: the throwaway Rex has no `--tailscale-control-url`, so TestTailscaleSignIn asked it to sign in against Tailscale's real control server (no device approved, nothing kept; its state was in the test's folder) | tests | seen: TestTailscaleSignIn, TestConnectThroughServerTailscale time out on Rex as home | Skip Tailscale tests in the Rex modes, or start Rex with the test Headscale's URL | S | tests |
| 7 | The app ignores `event_dropped`: after an event too large to send, it refetches nothing until the next `session_view_changed`. GoRex's server sends it too, so not Rex-only | both | code: no handler in state.go:651, activity.go:299; Rex docs | On `event_dropped`, refetch the named session's view (or hosts, keymap) | S | app |
| 8 | Process arguments are read from the local process table by PID (internal/rex/client.go:497, a known shortcut): wrong for a host on another machine, Rex's or GoRex's | user's, other machine | code | Leave out args for a remote host, or take them from the server when it sends them | S | app |
| 9 | Copy Version Info, Diagnostics and the menu-bar status menu call the home server "GoRex Server" | Rex as home only | seen: TestCopyVersionInfo on Rex as home | None needed for the user's set-up | — | — |
| 10 | Methods Rex has that GoRex's server lacks: `server.pairing.{open,confirm,reject,close,remove}`, `server.apple.{privacy_status,grant_file_access}`, `com.superlogical.terminal.{list_dir,ports}`, the terminal's `ports_changed` event, `server.status.pairing`. The app calls none of them | — | seen: help.all and block_creator.list diff | Server parity for Rex's own app and CLI on GoRex (pairing, ports, list_dir), not for this app | M each | phases 6-7 |
| 11 | GoRex's only schema difference: `block.set_font_size` and views' `font_size`. Every other method's arguments and results match Rex 1.0.1's | — | seen: methodDiff over GoRex's 76 methods and 21 block methods (Rex 1.0.1 has 82 and 23) | — | — | — |
| 12 | The hello pins `api_min_revision` to 31, GoRex's revision; Rex 1.0.1 is 31 | both | code: internal/rex/client.go `sayHello` | Watch for a Rex bump; nothing to do now | — | — |

No other differences were found: with Rex as a remote host, every app
test passes; with Rex as home, every failure is one of the above or an
artefact of the test (below).

## What ran against Rex

1. **Catalogue** (probe `TestZAuditCatalogue`, not committed): Rex's and
   GoRex's `help.all`, `block_creator.list`, `server.status`,
   `server.version`, Rex's `/llms.txt`. Results: findings 2, 10, 11.
   `server.status` differs only by Rex's `pairing` field. Rex's event
   list has one event GoRex never sends, `creator_changed` (the creators
   never change in GoRex); the app handles neither.
2. **Server differential tests** against Rex 1.0.1 (they were written
   against preview.27): `TestDifferential*`, `TestTransfers`,
   `TestTunnels`, `TestConfigAtStart`: 119 subtests, all pass.
3. **Probe scenarios** in the differential harness (not committed):
   "process at once" (finding 4) and "non-owner resize" (findings 1, 5);
   `block.set_font_size`'s error (finding 2).
4. **The app's root test suite on Rex as home** (`GOREX_TEST_ON_REX=1`,
   onboarding left out, see below): 198 pass, 11 fail. All 11 pass on
   GoRex's server.

   | Test | Cause |
   |---|---|
   | TestFontSizePerBlock, TestRexKeys | finding 2 |
   | TestOpenFolders, TestScriptSessions | finding 4 |
   | TestCopyVersionInfo | finding 9 |
   | TestCopyDebugInfo, TestDiagnostics | test artefact: they expect the test process's PID, as GoRex's test server runs in-process |
   | TestRestartServer | test artefact: its restart starts GoRex's server |
   | TestTailscaleSignIn, TestConnectThroughServerTailscale | finding 6 |
   | TestReloadConfig | test artefact, fixed: the Rex helper read another file than REX_CONFIG; passes now |

5. **The app's root test suite with Rex as every remote host**
   (`GOREX_TEST_REMOTE_REX=1`, onboarding and Tailscale left out): 206
   pass, 0 fail; the hosts were confirmed Rex 1.0.1 (`server.version`
   logged). The remote tests exercise attach, switch, new session, drag a
   tab across hosts, keymap kept from home, forwards, open URL, host
   actions, disconnect, last window.

Running them again: `env -u REX_SERVER -u REX_BLOCK -u REX_SESSION
GOREX_TEST_ON_REX=1 go test -count=1 -skip 'Onboarding|Migrat|Tailscale' .`
(or `GOREX_TEST_REMOTE_REX=1`). Onboarding stays out: its migration pane
starts the agent with a `command` and no `shell`, which on Rex goes
through the account's login shell; the app's own shell blocks get
`"shell": "none", "login": false` from `blockDefaults`, which only the
Rex modes set.

## Semantics recorded for lane C (seen unless marked)

- **Size and owner.** A block's owner is its creator (`reason: create`).
  `session.own_block` `request` only puts a client in line. A non-owner's
  `com.superlogical.terminal.resize` succeeds with `{}` and is held in
  `size`'s `desired` list; the terminal keeps the owner's size. When the
  owner detaches, the block passes to the client in line
  (`block_owner_changed`, `reason: disconnect`, then
  `session_view_changed`) and its held size applies at once. Every data
  stream gets a `resize` message (cols, rows, cell px, owner) right after
  the snapshot and on each size change, not on an owner change alone. The
  app calls `resize` on every attach and local size change regardless of
  ownership (internal/rex/client.go:630, 670) and claims every block it
  did not start with `request` (state.go:808).
- **Font size.** Rex has no server method for it; `block.set_font_size`
  answers `method_not_found` (HTTP-like status 404). Rex's app's
  `client.font.increase/decrease/reset` size the whole client (Rex's docs;
  the app's own comment at settings.go:261). Simplest detection: the
  call's error code.
- **Theme.** `set_theme` from a non-owner is also held until it owns the
  block; streams get `theme` messages. The terminal answers programs'
  colour queries with the owner's theme (inferred from Rex's docs), which
  matters for programs that pick light or dark from the background.
- **Process name.** `process` gives `name`, `argv0`, `invoked_path`,
  `path` per process; the app names a program from `name` and `argv0`
  (internal/rex/client.go:504). Claude Code's binary is a file named by
  its version, so `name` is "2.1.325" (inferred from shot 07, not probed).

## Inventory: what the app calls and handles

Methods through a window's session (`a.call`, state.go:384, adds
`session_id`) or a host's client directly:

- Server: `server.status` (main.go:110, remote.go:361, 560,
  diagnostics.go:208, tailnet.go:147), `server.version` (main.go:194,
  appicon.go:61, diagnostics.go:63), `server.config_reload`
  (commands.go:272), `server.stop` (via Client.Shutdown, client.go:396),
  `client.list` (diagnostics.go:63), any method typed into Diagnostics
  (diagnostics.go:291).
- Hosts, on the home server only (`ownServer`, remote.go:106):
  `hosts.list` (remote.go:122, settingswindow.go:89, scripting.go:150),
  `hosts.put` (remote.go:568), `hosts.remove` (remote.go:618).
- Sessions: `session.list` (main.go:130, state.go:549, activity.go:160,
  tailnet.go:361, scripting.go:139), `session.create` (state.go:576,
  remote.go:412, onboarding.go:83, scripting.go:116, tailnet.go:368),
  `session.attach` (state.go:595, tailnet.go:374), `session.attach_all`
  (activity.go:146 scope all, tailnet.go:145 scope session),
  `session.view` (state.go:793, activity.go:236, debug.go:200),
  `session.list_blocks` (client.go:445), `session.set_label`
  (sessions.go:59), `session.destroy` (sessions.go:88, 122),
  `session.move` (drag.go:188), `client.undo_close` (sessions.go:159).
- Windows: `session.new_window` (state.go:1086, panes.go:213,
  sidebar.go:556, scripting.go:295), `session.close_window`
  (state.go:1193, sidebar.go:666), `session.focus_window` (state.go:1205,
  sessions.go:45), `session.move_window` (state.go:1224, panes.go:220,
  drag.go:156), `session.set_window_label` (state.go:1230),
  `session.transfer_window` (panes.go:58, drag.go:152).
- Blocks and layout: `session.new_split` (state.go:1143,
  onboarding.go:368), `session.new_block` (remote.go:692 dial flavor;
  reach.go:151 tunnels), `block.close` (state.go:1181, panes.go:223,
  remote.go:724, reach.go:164), `session.focus_block` (state.go:1240),
  `session.raise_layer` (state.go:1243), `session.resize_pane`
  (state.go:1270), `session.zoom_block` (state.go:1336),
  `session.swap_blocks` (panes.go:169, drag.go:273), `session.move_block`
  (panes.go:222, 237, drag.go:197, 282, floats.go:61),
  `session.set_block_label` (panes.go:248), `session.own_block`
  (state.go:808), `session.new_layer` (floats.go:38),
  `session.float_block` (floats.go:52), `session.set_layer_state`
  (floats.go:74, 108, 115), `session.resize_layer` (floats.go:131),
  `block.set_font_size` (settings.go:272, GoRex-only).
- Ordered (`InOrder`): `block.event` key, paste, mouse, wheel, focus
  (input.go:21, panes.go:298 Send Key), `client.key` (keymap.go:434),
  `client.action` (keymap.go:359).
- Client: `client.keymap` (keymap.go:58, home only), `client.reply`
  (actions.go:474, prompt.go:64, remote.go:515), `client.set_label`
  (settingswindow.go:510), a host's method relayed for
  `client_call_requested` (remote.go:504, tailnet.go:188).
- Terminal block methods: `resize` and `write` (client.go:630, 670, 845),
  `title` (state.go:1009, activity.go:271), `program_status`
  (activity.go:272), `process` (client.go:454), `set_theme`
  (state.go:977), `download_begin`, `upload_begin` (reach.go:203, 264).
  Onboarding: `state`, `set_step` (onboarding.go:110, 131).
- Data connections: `data.connect` with the terminal stream
  (client.go:632; HELLO, RESUME at client.go:793), the bytes protocol
  for forwards and tunnels (`OpenBytes`, client.go:526), transfer
  tickets (`openTicket`, reach.go:306). Control reconnect with
  `reconnect_token` (`Resume`, reach.go:92).

Events handled (state.go:651, 727; activity.go:299; prompt.go:49;
tailnet.go:138): `client_perform_requested`, `client_prompt_requested`,
`client_prompt_ended`, `client_call_requested` (home only),
`keymap_changed` (home only), `session_created`, `session_destroyed`,
`session_moved`, `session_event` carrying `session_label_changed`,
`session_view_changed` and `block_event` (`title_changed`, `bell`,
`step_changed`, `process_changed`, `program_status_changed`,
`program_status_removed`, `desktop_notification`),
`tailscale_status_changed`. Not handled: `event_dropped` (finding 7),
`hosts_changed`, `block_owner_changed`, the stream's `resize`, `theme`
and `child_exited` messages (finding 1).

## Proposed fix units

1. Lane C (running): findings 1 and 2.
2. App unit, S: findings 4 and 7, each with a regression test that runs on
   Rex as home (`GOREX_TEST_ON_REX`) and on GoRex's server.
3. Tests unit, S: finding 3 (TestParity off the live Rex) and finding 6;
   then add the two Rex modes to the parent's full run so drift in a new
   Rex shows up.
4. Server unit, S: finding 5.
5. Later phases: finding 10's pairing, ports and list_dir; finding 8 with
   remote hosts on other machines (phase 6).
