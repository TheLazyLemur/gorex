# Rex parity, phase 5: Agents

Part of [Rex parity](README.md). Its problem statement, shared decisions,
testing seams and scope apply here; this page holds what is particular to
this phase. Story numbers run across all phases.

**Delivers:** Agents: OSC 7501, `rex skill`, the Coding Agents and Program Activity settings.

## User Stories

### Agents (phase 5)

71. As an agent author, I want GoRex terminals to implement OSC 7501 revision 0.4 exactly (syntax, records and ids, states, keys, feature detection, limits, lifetime rules), so that programs that report status to Rex report it to GoRex.
72. As a user, I want tabs, pane headers, the sidebar and Activity to show each program's state (idle, working with progress, done, blocked with its kind and message, error), so that I can see what my agents are doing.
73. As a user, I want `working` and `blocked` records dropped when the program exits or a new prompt begins, and `done` and `error` kept until I look, so that status is never stale.
74. As a user, I want `rex skill status|setup|remove|show` and Install Rex for Agents (`client.agents.setup`), so that Claude Code, Codex and other agents get Rex's skill and hooks.
75. As an agent, I want to open tabs, split panes, read a terminal's screen and control connected apps through the CLI, so that I can work as I would in Rex.
76. As a user, I want the Coding Agents, Agent Behavior, In-App Notifications, Program Activity and System Notifications settings, so that I control how agent activity reaches me.
77. As a user, I want OSC 9 and OSC 777 desktop notifications and the bell to raise notifications and the Dock badge, so that programs can get my attention.

## Implementation Decisions

- **OSC 7501 follows revision 0.4** of the Program Status Protocol. Terminal
  parsing feeds `program_status_changed` and `program_status_removed`, and the
  UI reads records from the server like any other client.
