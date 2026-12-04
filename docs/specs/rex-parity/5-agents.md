# Rex parity, phase 5: Agents

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Agents: OSC 7501, `rex skill`, the Coding Agents and Program Activity settings, Program Resume, Rex's rules for agent notifications.

## User Stories

### Agents (phase 5)

71. As an agent author, I want GoRex terminals to implement OSC 7501 revision 0.4 exactly (syntax, records and ids, states, keys, feature detection, limits, lifetime rules), so that programs that report status to Rex report it to GoRex. Done: libghostty parses and checks each report (syntax, ids, states, kinds, limits) and the server keeps the records, at most 64 a terminal, the one updated longest ago evicted, each with the foreground process that reported it; `program_status` lists them sorted by id, and `program_status_changed` (every report, with `effective_app`) and `program_status_removed` (clear, child_exited, reset, prompt, foreground, evicted) go out as Rex sends them, checked against a throwaway Rex by the differential test's five program status scenarios. The server answers the `OSC 7501 ; ?` query as Rex's does; Rex's server also answers device attributes and the other queries, which GoRex's app still answers (shortcut in block.go).
72. As a user, I want tabs, pane headers, the sidebar and Activity to show each program's state (idle, working with progress, done, blocked with its kind and message, error), so that I can see what my agents are doing. App: lane A.
73. As a user, I want `working` and `blocked` records dropped when the program exits or a new prompt begins, and `done` and `error` kept until I look, so that status is never stale. Done on the server: `working` and `blocked` records go as the program exits, at a primary prompt (OSC 133 A, not a secondary one) and, as in Rex, once the process that reported them is neither the foreground nor one of its parents (after Ctrl+C); `done`, `error` and `idle` stay. Clearing them once seen: app, lane A.
74. As a user, I want `rex skill status|setup|remove|show` and Install Rex for Agents (`client.agents.setup`), so that Claude Code, Codex and other agents get Rex's skill and hooks. Done but the menu item: `rex skill status|setup|remove|show` and the `rex __internal session-start|skill` the installed files run, in `internal/agentskill` and `internal/cli/skill.go`, for Rex's four agents (Claude Code, Codex, OpenCode, Pi) in Rex's files and places (each agent's directory variable, `--project` from the repository's top, Rex's older copies), with Rex's states, changes, output columns, JSON and exit statuses, settings files patched with Rex's HuJSON library so that the rest of each file reads as before, checked against a throwaway Rex by the differential test's "skill" run. The skill file's frontmatter, Rex's marker line and its command, and the hook's command, are Rex's, so either app's setup updates the other's install in place; the guide, the hook's text and every note are GoRex's own words. Differences, on purpose: the hook never says the setup is out of date (each app calls the other's install outdated, so agents would keep asking for setup), and always knows the pane (shortcuts in guide.go). `client.agents.setup` runs `agentskill.Setup` as Rex's app runs `rex skill setup`: app, lane A.
75. As an agent, I want to open tabs, split panes, read a terminal's screen and control connected apps through the CLI, so that I can work as I would in Rex.
76. As a user, I want the Coding Agents, Agent Behavior, In-App Notifications, Program Activity and System Notifications settings, so that I control how agent activity reaches me.
77. As a user, I want OSC 9 and OSC 777 desktop notifications and the bell to raise notifications and the Dock badge, so that programs can get my attention. Done on the server: the bell and OSC 9 and OSC 777 notifications reach clients as the terminal's `bell` and `desktop_notification` block events, as Rex's server sends them (the bell at most once a 100 ms throttle; every notification, none for OSC 777 with a title but no body, nor for OSC 99 or OSC 9's numbered forms), checked against a throwaway Rex by the differential test's "desktop notifications" and "terminal events" scenarios. Rex's server has no other notification events: what is shown, the sounds and the Dock badge are the app's. App: lane A.

### From Rex's changelog (phase 5)

Rex's changelog, audited 4 December 2026 against this plan, lists these as missing from it.

108. As a user, I want programs that take part in Rex's Program Resume Protocol, or that a `resume.trust` rule trusts, to start again in their panes after the server restarts, with Rex's built-in rules (Claude Code, Codex, OpenCode, Pi, Gemini CLI, Copilot CLI, Crush, Mistral Vibe), its rule keys (`dir`, `flags`, `except`, `detect`, `run`, `kept_env`, `refuse`), its `untrusted_reason` values and the hook `rex skill setup` installs, run as real jobs of zsh, bash, fish and nushell, and other panes given a shell in their folder, so that my agents survive a restart as in Rex.
109. As a user, I want notifications to come from the main program and not its sub-agents, none for a cancelled agent, a paused turn or an exit while sub-agents run, each cleared once I have seen it or the program has moved on, a newer Done replacing an older one, and an "Animate blocked tabs" setting, so that agent alerts stay worth reading. All in the app: Rex applies these rules in its Mac app (its ProgramActivity, with the notification withdrawal and the Animate Blocked Tabs setting) to the `program_status_changed`, `program_status_removed`, `process_changed`, `desktop_notification` and `bell` events the server sends, which GoRex's server sends as Rex's does (stories 71, 73, 77); Rex's server holds none of them. App: lane A.

## Implementation Decisions

- **OSC 7501 follows revision 0.4** of the Program Status Protocol. Terminal
  parsing feeds `program_status_changed` and `program_status_removed`, and the
  UI reads records from the server like any other client.
