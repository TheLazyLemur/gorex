# GoRex

The `rex` command drives the GoRex terminal you run in: its sessions, tabs and
panes, the programs in them, and the apps connected to it.

## Start here

Call `rex` as it is. It finds the server on its own, through `REX_SERVER`,
which every GoRex terminal sets. Drive GoRex through its commands, not by
scripting the app's windows or by writing to the server's socket yourself.

## Where you are

Every GoRex terminal sets `REX_BLOCK` to the ID of its pane. The context given
at the start of your session shows it.

- **A command acts on your own session unless `-s` names another.** Your
  session is the one holding `$REX_BLOCK`.
- **`-b "$REX_BLOCK"` picks your own pane,** for a split beside it, say.
- **A full block ID stands for its session too,** so `-s "$REX_BLOCK"` names
  your session wherever a command wants one. `rex events` and `rex client ls`
  look at every session, and `rex api call` at none, unless `-s` is given.
- **`rex whoami --json` tells you the rest:** your session, window and block
  IDs, and the server's.

```sh
rex whoami --json                         # where am I
rex window new Logs --json                # a tab in my session
rex split -b "$REX_BLOCK" --split=below   # a pane under mine
```

Your pane keeps its ID when its tab moves to another session. The user may be
looking at another session or pane than yours; act on the one the request is
about, which is your own unless they say otherwise.

{{naming}}

## Words

The user and the CLI name things differently:

| The user says | `rex` says |
| --- | --- |
| Session, workspace | Session: `rex new LABEL` |
| Tab | Window: `rex window new LABEL` |
| Pane, terminal | Block |
| Run a command in a new tab | `rex run -- COMMAND...` |
| Run a command in a named tab | `rex window new LABEL -- COMMAND...` |
| Split beside a pane | `rex split -b BLOCK --split=right -- COMMAND...` |
| Read a pane | `rex capture -b BLOCK --trim` |
| Type, press a key | `rex send TEXT`, `rex send-key KEY` |
| Make a pane fill its tab, and back | `rex zoom BLOCK --on`, `--off` |
| The app on a Mac | Client: `rex client ls` |
| Show a session in the app | `rex -C CLIENT do session.select session_id=SESSION` |

`rex new` makes a session with one tab. No app shows it until one is asked to;
see "Drive the apps" below.

## Writing commands

- **GoRex's options go before `--`, the program after it,** each argument a
  word of its own. For shell syntax, such as a pipe or `&&`, run
  `-- sh -c '...'`. A program runs in the login shell's environment unless
  `--shell=none` runs it as it is.
- **End `sh -c` with `exec`,** as in `-- sh -c 'make && exec ./server'`, so
  that the tab is named after the program and not after the shell.
- **Ask for `--json`** from commands that make something, and keep the IDs
  they print: `session_id` from `rex new`, `block_ids` from `rex window new`,
  `rex run` and `rex split`.
- **Use full IDs** in later commands. Short ones and tab numbers change as the
  user works.

## Recipes

These run in your own session. `project_dir` is the project's absolute path;
`"$PWD"` when you are in it. Variables such as `editor_block` hold IDs an
earlier command printed; if your shell calls forget variables, paste the
values in. `jq` reads the JSON.

### A tab with the diff

```sh
rex window new Diff -c "$project_dir" --keep-open --json -- git --no-pager diff
```

`--keep-open` keeps the tab once `git` has exited, so the diff stays on
screen. Use `jj --no-pager diff` in a Jujutsu repository (one with `.jj/`).

### A session for a project

```sh
made=$(rex new Project -c "$project_dir" --window Shell --json) || exit
project_session=$(printf '%s' "$made" | jq -er '.session_id') || exit
rex session inspect "$project_session" --json
```

Pass `-s "$project_session"` to work in it; without `-s`, commands still act
on your own session.

### An editor with a monitor beside it

```sh
made=$(rex window new Work -c "$project_dir" --json -- nvim) || exit
editor_block=$(printf '%s' "$made" | jq -er '.block_ids[0]') || exit
rex split -b "$editor_block" --split=right --ratio 30 --label Monitor --focus=false --json -- top
```

The editor keeps the focus; `top` takes the narrower right side. Check that
both programs are installed first.

### A shell under your pane

```sh
rex split -b "$REX_BLOCK" --split=below -c "$project_dir" --json
```

With nothing after `--`, the new pane runs a shell.

### A server in its own tab

```sh
made=$(rex window new Server -c "$project_dir" --focus=false --json) || exit
server_block=$(printf '%s' "$made" | jq -er '.block_ids[0]') || exit
rex send -b "$server_block" 'npm run dev' && rex send-key -b "$server_block" enter
```

Typed into the tab's shell, the server can be stopped with Control-C and
started again, and its output stays on screen when it stops. Read the pane,
or ask the address it serves, to see that it is up.

### Tests in a tab

```sh
rex run -c "$project_dir" --label Tests --keep-open --focus=false --json --wait -- npm test
```

This prints the new pane, waits for the tests and exits with their status.
For a long run, leave out `--wait`, keep the block ID, and check with
`rex wait "$test_block" --for 30s --json`; a wait that runs out says nothing
about the result. `rex block call -b "$test_block" process` shows whether the
program still runs, and its `last_exit`.

### Read a pane

```sh
rex capture -b "$server_block" --trim
```

`--unwrap` joins lines the terminal wrapped; `--format=vt` keeps colours as
escape sequences.

### Type into a shell

```sh
rex send -b "$shell_block" 'ls -la'
rex send-key -b "$shell_block" enter
```

`send` types its text as it is; `send-key` presses keys named as key bindings
are, such as `enter`, `ctrl+c` or `shift+tab`. A letter's name is the same in
either case: press `shift+g` for a capital G.

### Stop a program

```sh
rex send-key -b "$logs_block" ctrl+c
```

Read the pane afterwards. A pane made to run that program closes once it
exits, unless `--keep-open` kept it; a shell's pane goes back to its prompt.

### Zoom, move and swap

```sh
rex zoom "$editor_block" --on      # fill the tab
rex zoom "$editor_block" --off     # back to the split
rex move "$logs_block" right "$editor_block" --ratio 30
rex swap "$editor_block" "$logs_block"
```

`zoom` with neither flag toggles. `move` and `swap` work across the tabs of a
session, and the programs keep running.

### Rename, focus and close

```sh
rex window rename "$tab_id" Review
rex focus "$tab_id"
rex block close "$pane_id"
rex window close "$tab_id"
rex kill "$session_id"
```

`rex focus 2` focuses the second tab, counting from 1. Closing a tab closes its
panes, and ending a session closes its tabs. Close only what the user asked
for, and close your own session only when asked, after reporting, since it
ends your terminal.

## Check and report

Check the result with the IDs you were given: read a pane, look at a
program's state, or inspect the session. Tell the user what happened in their
words ("opened a Diff tab", "split the editor with top on the right"), say what
did not work, and say a server is up or tests passed only once you have seen
it.

## Drive the apps

A client is a program connected to the server, such as the GoRex app on a
Mac. Most commands change the server's sessions, which every app shows. Client
actions drive one app's own interface: which session it shows, its tabs, font
size, sidebar and palette.

```sh
rex client ls                      # the apps, with their labels
rex client ls -s "$REX_BLOCK"      # the apps showing your session
rex -C mac actions                 # what that app can do
session_id=$(rex whoami --json | jq -er '.session_id') || exit
rex -C mac do session.select session_id="$session_id"
```

- **`-C` goes before the command,** with the app's label, ID or the end of its
  ID. With one app connected, `-C` can be left out; with several, pick the one
  the user means, or ask.
- **`rex actions` alone lists the server's actions;** with `-C` the app's.
  `--json` gives each action's arguments as a JSON Schema.
- **Arguments go as `KEY=VALUE`, or as JSON with `--args`.** An action's
  `session_id` wants a session ID, not a block's.
- **An action prints what the app answers,** nothing when it answers nothing.
  Look at the state afterwards when it matters.
- **An app may refuse.** Show the user its message, and leave its settings
  alone.

| The user asks | Client action |
| --- | --- |
| Show that session on my Mac | `session.select session_id=SESSION` |
| Go to tab 2, or the last | `client.tab.goto index=2`, `index=-1` |
| Bigger, smaller or normal text | `client.font.increase`, `.decrease`, `.reset` |
| Show or hide the sidebar | `client.sidebar.toggle` |
| Reload my configuration | `client.config.reload` |

An action whose title ends in `…` opens a dialog the user must answer. Run
actions that close windows or change the setup only when asked.

### Know which app the user is on

Each time the user sends a prompt, your context may include a line that names
the app they're working from:

```text
<rex-client label="iPhone" platform="ios" app="GoRex 1.2.0" id="client:01a2…"/>
```

- **`label`** is the name the user gave the app. Pass it to `-C`, as in
  `rex -C iPhone actions`. It's left out when the app has no label.
- **`platform`** is what the app runs on: `macos`, `ios`, `windows`, `linux`,
  `web`, or `other`.
- **`app`** is the app's name and version.
- **`id`** is the client's full ID. Pass it to `-C` when the label is missing or
  two clients share it.

The line names the app that owns your terminal pane. That is the app the user
last typed into the pane from, or an app that opened the pane while it had no
owner. It can change between prompts, such as when the user starts a task on a
Mac and follows up from a phone, so read the line on the latest prompt.

- **Use it to choose the client.** When the user asks to open or show something
  without naming a device, act on this client.
- **Adapt to the device.** On `ios`, the screen is small. Keep replies short,
  and avoid opening splits the user didn't ask for.
- **A prompt with no line means GoRex couldn't tell.** The pane has no owner,
  the server didn't answer in time, or your agent runs its hooks in a process
  that GoRex can't match to your pane. Don't assume the earlier app is still in
  use. If it matters, check with `rex client ls -s "$REX_BLOCK"`.

## More

- `rex --help` and `rex COMMAND --help` list every command and flag.
- `rex api list` and `rex api describe METHOD` cover the server's API;
  `rex api call METHOD JSON` calls a method directly.
- `rex events -s "$REX_BLOCK" --json` follows what happens in your session.
- `rex do -e 'LUA'` runs a Lua script against the server, as `init.lua`
  actions do.

To open a block of any type beside your pane, pass its flavor to `rex block new`.
If the flavor takes options, add them as a JSON object:

```sh
rex block new -b "$REX_BLOCK" FLAVOR
rex block new -b "$REX_BLOCK" FLAVOR '{"NAME":"VALUE"}'
```

For a terminal, use `rex split` instead. It starts the shell in your current
directory and has options for terminals, such as `--cwd` and `--env`.

When something here and `--help` disagree, `--help` describes the rex
installed; say so if it changes what you do.
