# Rex parity, phase 4: The Mac client

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** The rest of the Mac client: multiple sessions and windows, sidebar and Activity, floating panes, remaining pane and tab actions, find, prompts, Go to Anything, Quick Look.

## User Stories

### Mac client (phase 4)

55. As a user, I want several sessions on one server, with New Session (`⌘N`), Change Session (`⌘K`), Go to Session, Next/Previous Session, Rename Session and Close Session, so that I can keep projects apart. Done so far: each app window shows one of the server's sessions, as Rex's app gives each window a selected session; the app is one client of the server however many windows it has, attached to each session it showed. `session.new` makes a session and shows it with a tab in home; `session.switch` lists the sessions in the palette; `session.select` takes `session_id` (Rex publishes no arguments for it, and its binary names none); `session.next` and `session.previous` go round `session.list`'s order; `session.rename` takes the name in the palette (`session.set_label`); `session.close` destroys the session so that it can be undone and shows the session after it, else before it, that no other window shows, else a new one. A window whose session another client destroys shows the first session no window shows, else a new one. No window shows which session it is until the sidebar (story 58).
56. As a user, I want several app windows (`⇧⌘N`, `⇧⌘W`, `⌃⌘F`), so that I can put sessions on different screens. Done so far: a session shows in one window at a time, as the server gives a client one stream of a block, and Rex's app names creating a session in a new window and moving a session to this window: `client.window.new` opens a window on a new session (Rex's own choice is unchecked, its app not being one to drive here); choosing a session another window shows brings that window to the front, and the palette says so; `client.window.close` and `client.window.fullscreen.toggle` act on their own window; menus and `client.perform` act on the focused window, else the one opened last; the last window to close takes the connection with it.
57. As a user, I want `⌘W` (`client.close`) to close the focused pane, else the selected tab, else the window, and `client.undo_close` to reopen what I closed last, so that it behaves as in Rex. Done so far: the server keeps what an undoable `block.close`, `session.close_window` or `session.destroy` takes away, and `client.undo_close` reopens it, checked against a throwaway Rex (1-server.md, story 12); the app closes panes, tabs and sessions so that they can be undone, and Undo Close (`session.undo_close`, `⇧⌘T`, the action's name in Rex's table) shows what came back.
58. As a user, I want a sidebar (`⌘/`) listing sessions and their tabs, with collapse and expand, a tab filter and Activity (`⌘.`) by session or by priority, so that I can see all my work at once.
59. As a user, I want tabs I can close (others too), rename, go to by number (`⌘1…9`), move backward and forward (`⌃⇧PageUp`/`PageDown`), move to a new window and move to another session (`session.transfer_window`), so that tab management matches Rex.
60. As a user, I want to split left, right, up, down and best fit (`⇧⌘←`, `⌘D`, `⇧⌘↑`, `⇧⌘D`, `⌘↩`), so that I can split any way.
61. As a user, I want to move panes (`⌥⇧⌘`+arrows), swap them, move a pane to a new tab or another tab, close other panes, balance splits and resize, so that I can rearrange a layout.
62. As a user, I want floating panes: float a pane (`⌥⌘↩`), a new floating pane, minimise one (`⌥⌘M`) or all (`⌥⇧⌘↩`), raise, lower and resize them, held by the server as layers on the window (`session.new_layer`, `close_layer`, `raise_layer`, `lower_layer`, `resize_layer`, `set_layer_state`, `float_block`), so that I can keep a terminal on top.
63. As a user, I want Zoom Pane (`⇧⌘↩`), Rename Pane, Copy Pane ID, Paste into Pane, Copy from Pane, Select All in Pane and Send Key (`⌘⌫`), so that pane actions match Rex.
64. As a user, I want Find (`⌘F`, `⌘G`, `⇧⌘G`) in a pane's scrollback, and Rex's copy mode (`pane.copy_mode.*`) to select and copy from it with the keyboard, so that I can search and take output.
65. As a user, I want Jump to Previous/Next Prompt (`⌘↑`/`⌘↓`) using OSC 133, so that I can move between commands.
66. As a user, I want Go to Anything (`⌘P`), Go to Directory (`⇧⌘G`), Insert Path (`⌃⌘I`) and View Activity, so that I can navigate quickly.
67. As a user, I want Quick Look (`⌘Y`), so that I can preview a file named on screen.
68. As a user, I want the notice banner and Dismiss Notice (`⇧⌘.`), so that in-app notifications behave as in Rex.
69. As a user, I want Rex Diagnostics (`⇧⌘,`), Copy Version Info, Copy Debug Info and Restart Server…, so that I can troubleshoot.
70. As a user, I want Toggle Visibility as a global hotkey, so that I can summon GoRex from any app.

## Found while using

Bugs found while trying installed builds, fixed in this phase rather than
as they come up.

- A server started from a shell keeps that shell's environment, and every
  terminal inherits it: GoRex launched with `open -a` from a Claude Code
  session gave its terminals `CLAUDE_CODE_CHILD_SESSION` and the session's
  other variables. Rex's server runs as a launchd job and starts clean
  however the app was opened. Start GoRex's server as Rex does, or give
  blocks the login environment rather than the server's own.
  Fixed (e0ebe9b): a throwaway Rex shows that Rex's server hands its own
  environment to its blocks, and launchd is what keeps it clean. On macOS
  the app now starts its server as a launchd agent, as Rex's app does,
  named after its socket (`dev.gorex.server.<sha256 of the endpoint>`),
  with launchd's environment, the home, GoRex's directory and Rex's PATH
  (`TestLaunchedEnvironment`). `rex server start` and the CLI's autostart
  still start a server with the shell's environment, and Linux and Windows
  apps keep theirs (shortcut in `internal/rex/launch_other.go`).
