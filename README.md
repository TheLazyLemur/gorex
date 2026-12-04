# GoRex

A replica of [Superlogical's Rex](https://www.superlogical.com/updates/public-testing-beginning)
terminal, written in Go with [MyGo](https://mygo.egoist.dev)'s native UI and its
terminal plugin (Ghostty's libghostty-vt). No webview: one app, whose session
server keeps its terminals in libghostty-vt as Rex's does, linked in with cgo.

![GoRex](docs/screenshot.png)

## What it does

- **Tabs and split panes.** Every pane is a card over the window's gradient,
  with its program's icon, name and directory in its header, and buttons to
  split right, split down, zoom and close. Drag the gaps between panes to
  resize them (double-click resets a split to half).
- **Persistent sessions.** Shells run in a session server, a background
  process of the same binary (`GoRex -server`). Quit GoRex and everything
  keeps running; open it again and every tab, split and pane comes back as
  it was, programs still running. The server keeps each terminal in
  libghostty-vt and starts each stream of it with that library's snapshot,
  as Rex does, so full-screen programs (lazygit, vim, htop…) come back
  exactly.
- **Program activity.** The server watches each terminal's foreground
  process (`tcgetpgrp`, `sysctl`, `proc_pidinfo`; on Windows, the shell's
  newest child, its command line and directory): headers and tabs name the
  program (`Node`, `Git Changes` for lazygit, `Codex`, `SSH host`…) and its
  working directory, a green dot shows a program printing, and an orange dot
  marks a pane whose program finished or rang the bell out of sight. When
  the window is in the background, a long command finishing posts a
  notification.
- **Sidebar and Activity.** The sidebar (⌘/) lists every session and its
  tabs, folding and filtering them; Activity (⌘.) lists each program that
  reports its state with OSC 7501, by priority or by session. Headers,
  tabs and the sidebar show the state too: blocked, failed, done, or
  working with its progress.
- **Tab icons** stack the tiles of a tab's programs, the focused pane's in
  front, as Rex does. Tabs reorder by dragging, rename by double-click, and
  have a context menu.
- **Host chip** with the machine's name and model; its popover shows the
  chip, memory, OS and the session server.
- **Command palette** (⇧⌘P, Ctrl+Shift+P, or the ⌘ button): every action,
  under Rex's groups, fuzzy-matched; ⌘P jumps to a pane.
- Light and dark appearances (View ▸ Appearance), text size (⌘+ ⌘− ⌘0),
  JetBrains Mono embedded.

## Shortcuts

Rex's default shortcuts, by Rex's action names: a Rex user's keys work
unchanged.

| macOS | Windows, Linux | |
|---|---|---|
| ⌘T | Ctrl+Shift+T | New tab (`client.tab.new`) |
| ⌘D or ⇧⌘→ / ⇧⌘D or ⇧⌘↓ | Ctrl+Shift+D / Ctrl+Shift+E | Split right / down (`pane.split.right`, `.down`) |
| ⌘W | Ctrl+Shift+W | Close the pane, else the tab, else the window (`client.close`) |
| ⌥⌘W | | Close the tab (`client.tab.close`) |
| ⇧⌘W | | Close the window (`client.window.close`) |
| ⇧⌘↩ | Ctrl+Shift+Enter | Zoom the pane (`pane.zoom`) |
| ⌥⌘ arrows | Alt+arrows | Focus the pane in that direction (`pane.focus.left`…) |
| ⌘] / ⌘[ | Ctrl+Shift+] / Ctrl+Shift+[ | Focus the next / previous pane (`pane.focus_next`, `_previous`) |
| ⌘1…⌘9 | Ctrl+Shift+1…9 | Go to a tab (`client.tab.goto`) |
| ⌃Tab or ⇧⌘], ⌃⇧Tab or ⇧⌘[ | Ctrl+Tab or Ctrl+PageDown, Ctrl+Shift+Tab or Ctrl+PageUp | Next / previous tab |
| ⇧⌘P | Ctrl+Shift+P | Command palette (`client.palette.toggle`) |
| ⌘P | | Go to a pane (`pane.go_to`) |
| ⇧⌘= or ⌘=, ⌘−, ⌘0 | Ctrl+=, Ctrl+-, Ctrl+0 | Text size (`client.font.*`) |
| ⌃⌘F | F11 | Full screen (`client.window.fullscreen.toggle`) |
| ⌘/ | | Show or hide the sidebar (`client.sidebar.toggle`) |
| ⌘. | | Activity in the sidebar (`client.sidebar.activity.toggle`) |
| ⌥⌘F | | Filter the sidebar's tabs (`client.sidebar.filter.focus`) |
| ⌥⌘U | | Mark a tab unread (`client.tab.unread`) |

Rename Tab (`client.tab.rename`), Balance Splits (`pane.balance`) and
Resize Pane (`pane.resize`) have no default key, as in Rex.

Elsewhere than on macOS, Control and a letter are the terminal's (Ctrl+C,
Ctrl+D, Ctrl+W…), so GoRex's shortcuts take Shift too, as copying and
pasting do (Ctrl+Shift+C, Ctrl+Shift+V), and none take Control and Alt,
which type characters (AltGr) on many keyboards.

## Develop and build

GoRex needs [Go](https://go.dev/dl/) 1.27+, MyGo 0.3.0, whose CLI `go.mod`
pins as a tool, and `git`, `curl` and `pkg-config`. Its server links in
libghostty-vt with cgo, at the version `go.mitchellh.com/libghostty` is
pinned to. `tools/libghostty.sh` builds that library once, with a Zig
0.17.1 it downloads and checks, into a cache of your own
(`~/Library/Caches/gorex`, `~/.cache/gorex` or `%LOCALAPPDATA%\gorex`;
`GOREX_CACHE` names another), and prints what cgo needs. It leaves any
other Zig alone. Run it in each new shell first:

```sh
eval "$(tools/libghostty.sh)"  # the first time, a few minutes to build
go tool mygo dev     # GoRex Dev, rebuilt and restarted as the code changes
go test ./...        # the server, and the view without a window
go vet ./...
go tool mygo build   # build/darwin-arm64/GoRex.app and a .dmg
go run ./tools/mkicon  # redraw resources/icon.png
```

It sets `CGO_ENABLED=1`, without which MyGo builds with cgo off, and
`PKG_CONFIG_PATH`. Given a Zig target, it builds the library for that
platform instead and sets `CC` to Zig's C compiler for it, which checks
or builds GoRex for another platform from this one; libghostty does not
compile without cgo, so even `go vet` needs it:

```sh
eval "$(tools/libghostty.sh x86_64-linux-gnu)" && GOOS=linux GOARCH=amd64 go vet ./...
eval "$(tools/libghostty.sh x86_64-windows-gnu)" && GOOS=windows GOARCH=amd64 go vet ./...
```

A macOS universal build (`--platform darwin/universal`) would need both
architectures' libraries at once, which the script does not give.

`go tool mygo build` first builds GoRex's `rex` command (`cmd/rex`, Rex's
command line for GoRex's server) with `go run ./tools/mkrex`, into
`resources/<GOOS>-<GOARCH>/bin`, which the app of that platform carries
(`Contents/Resources/bin` on macOS). Every terminal GoRex opens finds that
`rex` first on its `PATH`, with `REX_BIN_DIR` naming its folder, as Rex's
terminals find Rex's; elsewhere `rex` is whichever the `PATH` finds first.
`mkrex` builds for the machine it runs on: an app for another platform
(`--platform`) carries a `rex` only once that platform's is built there,
and `mygo dev`'s app carries the one the last build made, if any.

`go get -tool github.com/egoist/mygo/cmd/mygo@latest` updates MyGo and its
CLI together.

The app keeps its state in its data directory: the server's socket and
log, `layout.json` and `settings.json`, in `~/Library/Application
Support/GoRex` for the built app and `GoRex Dev` for `mygo dev`'s, so
that developing never touches the sessions of the app you use
(`GOREX_DIR` names another directory). The sessions outlive the app, but
not a rebuild: a development build replaces a server that an older build
started, ending its sessions, which then start again in the same
directories.

### Windows

Run `tools/libghostty.sh` from Git Bash, with `pkg-config` on the path (as
MSYS2's `pkgconf`). On Windows it always uses Zig's C compiler, and sets
`CGO_LDFLAGS_ALLOW`, without which cgo refuses the library's `.lib`.

GoRex runs on Windows 10 1809 or later, whose ConPTY runs the shells; its
data directory is `%AppData%\GoRex`. Panes run `$SHELL` when it names a
Windows program (`nu`, `C:\Program Files\Git\bin\bash.exe`), else
PowerShell (`pwsh`, then `powershell`), else `cmd`. PowerShell's `cd`
leaves its process's directory where it was, so GoRex starts it with a
prompt that sets it, wrapping the profile's own prompt: the header then
follows it, and new panes open there. The window is frameless and its
title bar draws minimize, maximize and close with the other buttons; it
resizes from its sides and bottom, not its top.

## Layout

| | |
|---|---|
| `main.go` | the app, its window, and `-server` |
| `state.go` | tabs, the tree of splits, panes, saving and restoring the layout |
| `view.go`, `tabs.go`, `host.go`, `commands.go` | the interface: title bar, tabs, panes, host popover, menus and palette |
| `programs.go` | how programs show: names, glyphs, tile colors |
| `activity.go`, `sidebar.go` | every session's tabs and program states; the sidebar and Activity |
| `style.go`, `settings.go` | colors, fonts, terminal themes; appearance and text size |
| `internal/rex` | the session server and its client: PTYs, foreground processes, headless screens, Rex's wire protocol on the socket |
| `cmd/rex`, `internal/cli` | the `rex` command: Rex's command line, for GoRex's server or any that speaks Rex's API |
| `internal/terminfo` | xterm-rex, the terminal type GoRex's terminals claim as Rex's do, and its ssh guard |

Not replicated: Rex's connections to servers on other machines; GoRex's
server listens on a local socket only.

Icons: [Lucide](https://lucide.dev) (ISC) and [Simple Icons](https://simpleicons.org)
(CC0). Font: [JetBrains Mono](https://www.jetbrains.com/lp/mono/) (OFL).
