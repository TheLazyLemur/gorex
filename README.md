# GoRex

GoRex is a terminal multiplexer written in Go: sessions of tabs and split
panes, with floating panes, a sidebar, find and a command palette. It
follows [Rex](https://www.superlogical.com/rex), Superlogical's terminal,
and speaks Rex's protocol, so Rex's CLI, scripts, `init.lua` and agent
skill work against GoRex, and GoRex's work against Rex.

GoRex is not affiliated with or endorsed by Superlogical or Rex.

## What it is

- **A server.** Sessions, tabs (Rex's windows) and panes (blocks) live in a
  server of their own, so they outlive the app: quit it, open it again, and
  every program is still running. The app, the CLI and Lua scripts are all
  clients of the server's API, which has Rex's methods, events and API
  revisions.
- **Side by side with Rex.** GoRex keeps its own state directory
  (`GOREX_DIR`, by default `GoRex` in the user config directory), socket,
  logs and service, so a Rex server and a GoRex server run on the same
  machine without touching each other. They share one configuration file,
  `~/.config/rex/init.lua`, and the agent skill.
- **The `rex` CLI** (`cmd/rex`): Rex's commands, flags, target rules,
  `--json` output and exit codes. The app puts it on its terminals' `PATH`.
- **Lua.** `init.lua` sets bindings, key sequences, modes and custom
  actions; `rex do` runs scripts against a running server.
- **Remote hosts.** Connect to GoRex or Rex servers on other machines over
  SSH, a listener or Tailscale, install a server on a host with
  `rex server install`, and forward ports from links. `rex split --host HOST`
  puts a shell of another machine beside the local ones.
- **Agents.** Programs report their status with OSC 7501, Rex's Program
  Status Protocol, and `rex skill setup` installs Rex's agent skill.

What is done and what is left is in
[docs/specs/rex-parity](docs/specs/rex-parity/README.md), which treats
Rex's documentation as the specification.

## Platforms

macOS comes first and has every feature. Linux and Windows build and are
meant to run the same app, less those features that rest on macOS alone,
such as Quick Look; they are tested less. The server also runs on FreeBSD.

## Building

You need Go (see `go.mod` for the version). GoRex's terminals run on
libghostty-vt, which `tools/libghostty.sh` builds once per Ghostty commit
into a per-user cache, with a Zig it downloads there. In each new shell:

```sh
eval "$(tools/libghostty.sh)"
```

Then:

```sh
go tool mygo dev     # the app, rebuilt as the code changes
go tool mygo build   # a release build in build/
go run . -server     # the server alone, in the foreground
```

On macOS `mygo build` makes a signed `GoRex.app` and a disk image; on Linux
an executable, a Debian package and a tarball; on Windows an executable and
an installer. It first runs `go run ./tools/mkrex`, which builds the `rex`
command into the app's resources, and on Windows puts `OpenConsole.exe`
there too, which hosts each terminal's console as Rex's does.

The app icon, `resources/icon.png`, is drawn by `go run ./tools/mkicon`.

## Testing

```sh
eval "$(tools/libghostty.sh)"
go test ./...
```

Server and CLI tests start a server with its own state directory and drive
it through its API; app tests run a headless app against its own server.
Differential tests compare GoRex with an installed Rex and skip when there
is none.

## Third-party code and assets

| What | Where | Licence |
| --- | --- | --- |
| [MyGo](https://github.com/egoist/mygo), the app framework, changed for GoRex | `third_party/mygo` | MIT |
| [gopher-lua](https://github.com/yuin/gopher-lua), the Lua 5.1 interpreter | `third_party/gopher-lua` | MIT |
| [Lucide](https://lucide.dev) icons | `assets/icons` | ISC |
| Brand icons | `assets/brands` | CC0 1.0 |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) | `assets/fonts` | SIL Open Font Licence 1.1 |
| Symbols Nerd Font, of [Nerd Fonts](https://github.com/ryanoasis/nerd-fonts), cut to its icons | `assets/fonts` | MIT, and those of its icon sets in `SymbolsNerdFont.md` |
| OpenConsole.exe, [Windows Terminal](https://github.com/microsoft/terminal)'s console host, from Microsoft's ConPTY package, which `tools/mkrex` downloads | beside the Windows build's executables, with `LICENSE-OpenConsole.txt` | MIT |

Each directory holds its licence. Go modules GoRex depends on are listed
in `go.mod`, under their own licences.

## History

GoRex began as a fork of [egoist/gorex](https://github.com/egoist/gorex)
and has since been rewritten.
