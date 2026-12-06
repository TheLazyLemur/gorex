//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"gorex/internal/programresume"
	"gorex/internal/rexlua"
)

// RelayResume is the Program Resume half of Claude Code's SessionStart
// hook, as Rex's hook has it: it reports, to the terminal of the agent
// that runs the hook, the command that resumes the session the hook's
// input names, with the flags of the agent's own command line that the
// built-in claude rule keeps; with no session to name, it removes the
// agent's record. The agent is the nearest of the hook's parents that is
// no shell. Nothing is reported for another agent, outside a terminal
// that gave a token, or for an agent started with a subcommand the rule
// excepts.
func RelayResume(agent string, stdin io.Reader, getenv func(string) string) {
	token := getenv(programresume.TokenVar)
	if agent != "claude" || token == "" {
		return
	}
	caller := os.Getppid()
	for n := 0; n < 16 && caller > 1 && slices.Contains(shells, strings.TrimPrefix(inspect(caller).programName(), "-")); n++ {
		caller = inspect(caller).ppid
	}
	tty := terminalOf(caller)
	if caller <= 1 || tty == "" {
		return
	}
	var in struct {
		SessionID string `json:"session_id"`
	}
	json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&in)
	seq := programresume.EncodeClear(caller, time.Now(), token)
	if programresume.IsUUID(in.SessionID) {
		var rule programresume.Rule
		for _, r := range rexlua.BuiltInResumeRules() {
			if r.Name == "claude" {
				rule, _ = programresume.ParseRule(r.Name, r.Rule)
			}
		}
		var kept []string
		if args := inspect(caller).args; len(args) > 0 {
			var why string
			kept, why = rule.Kept(args[1:])
			if why == programresume.WordExcepted {
				return
			}
			if why != "" {
				kept = nil
			}
		}
		seq = programresume.Encode(caller, time.Now(), append([]string{"claude", "--resume", in.SessionID}, kept...), token)
	}
	f, err := os.OpenFile(tty, os.O_WRONLY|noCtty, 0)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(seq)
}

// HookCallers are the command lines of the programs that run this
// process as an agent runs a hook, nearest first, as Rex finds them: its
// parents above the shells nearest it, up to the next shell.
func HookCallers() [][]string {
	var out [][]string
	pid := os.Getppid()
	for n := 0; pid > 1 && n < 64; n++ {
		p := inspect(pid)
		if slices.Contains(shells, strings.TrimPrefix(p.programName(), "-")) {
			if len(out) > 0 {
				break
			}
		} else {
			out = append(out, p.args)
		}
		pid = p.ppid
	}
	return out
}
