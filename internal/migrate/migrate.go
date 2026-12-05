// Package migrate finds the configuration of the terminal programs a new
// user comes from (tmux, Zellij and Ghostty), writes the prompt that has
// a coding agent move their key bindings into init.lua, as Rex's Open
// Onboarding Session… does, and reads Ghostty's theme and font, which the
// app takes itself.
package migrate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Env is where the files are looked for: the account's home and its
// variables.
type Env struct {
	Home   string
	Getenv func(string) string
}

// ThisAccount is the Env of the running process.
func ThisAccount() Env {
	home, _ := os.UserHomeDir()
	return Env{Home: home, Getenv: os.Getenv}
}

// configHome is $XDG_CONFIG_HOME, else ~/.config.
func (e Env) configHome() string {
	if d := e.Getenv("XDG_CONFIG_HOME"); d != "" {
		return d
	}
	return filepath.Join(e.Home, ".config")
}

// Source is a program whose key bindings can move to init.lua, with the
// files of its configuration found, in the order it reads them.
type Source struct {
	Name  string
	Files []string
	// Note is what the agent should know of the source.
	Note string
}

// Find lists the sources with configuration on this machine.
// shortcut: Rex reads tmux's and Ghostty's bindings itself and hands the
// agent each line translated and checked, and reads iTerm2, kitty,
// WezTerm, Alacritty and Herdr too; GoRex has the agent translate tmux,
// Zellij and Ghostty from the files, as Rex does for a source it has no
// table for. Upgrade when the agents' translations prove unreliable.
func Find(e Env) []Source {
	var out []Source
	add := func(name, note string, paths ...string) {
		var found []string
		for _, p := range paths {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				found = append(found, p)
			}
		}
		if len(found) > 0 {
			out = append(out, Source{Name: name, Files: found, Note: note})
		}
	}
	add("tmux", "The prefix starts each binding's key sequence; follow the files it loads with source-file.",
		filepath.Join(e.Home, ".tmux.conf"), filepath.Join(e.configHome(), "tmux", "tmux.conf"))
	zellijDir := cmpOr(e.Getenv("ZELLIJ_CONFIG_DIR"), filepath.Join(e.configHome(), "zellij"))
	add("Zellij", "Its modes become key modes; its layouts are not migrated.",
		cmpOr(e.Getenv("ZELLIJ_CONFIG_FILE"), filepath.Join(zellijDir, "config.kdl")),
		filepath.Join(e.Home, "Library", "Application Support", "org.Zellij-Contributors.Zellij", "config.kdl"))
	add("Ghostty", "Only its keybind lines move; GoRex takes its theme and font itself. Follow the files it loads with config-file.",
		ghosttyFiles(e)...)
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ghosttyFiles are where Ghostty reads its configuration, in its order.
func ghosttyFiles(e Env) []string {
	dir := filepath.Join(e.configHome(), "ghostty")
	app := filepath.Join(e.Home, "Library", "Application Support", "com.mitchellh.ghostty")
	return []string{filepath.Join(dir, "config"), filepath.Join(dir, "config.ghostty"), filepath.Join(app, "config"), filepath.Join(app, "config.ghostty")}
}

// Target is where the bindings go and how they are checked: the
// configuration file, whether it exists and has lines, the rex CLI to
// check it with, and the day, for the backup's name.
type Target struct {
	Config string
	Exists bool
	Rex    string
	Day    string
}

// Prompt is what the agent is asked: to read the sources' files, and
// nothing else of the home, and write their key bindings into init.lua,
// keeping what it has, then check, reload and report.
func Prompt(sources []Source, t Target) string {
	rex := "REX_CONFIG=" + quote(t.Config) + " " + quote(t.Rex)
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("Move my key bindings from the programs below into GoRex, the terminal app this terminal runs in. GoRex takes Rex's init.lua: each binding is a rex.bind line.")
	w("")
	w("## Read only these files of my home")
	for _, s := range sources {
		w("- %s: %s. %s", s.Name, strings.Join(s.Files, ", "), s.Note)
	}
	w("")
	w("## Learn GoRex first")
	w("Run `%s skill show` for how GoRex's configuration works, and `%s actions` for the actions a key can run, with their arguments. Bind only actions that list gives.", quote(t.Rex), quote(t.Rex))
	w("")
	w("## Write to %s", t.Config)
	if t.Exists {
		w("It exists: first copy it to init.lua.bak-%s beside it. Keep every line it has, and add one commented section per program below them. Where a program binds a key the file binds already, ask me which to keep.", t.Day)
	} else {
		w("It does not exist yet: make it, and its folder.")
	}
	w("")
	w("## How keys are written")
	w("- Lower case, modifiers first, joined with +: `ctrl+a`, `cmd+shift+t`, `alt+left`. A capital letter in a binding is shift and the letter.")
	w("- Shifted symbols are written as the unshifted key with shift, as on a US keyboard: `%%` is `shift+5`, `|` is `shift+\\`.")
	w("- A prefix and the key after it are a sequence: `ctrl+a>c`. A key that starts a sequence no longer reaches programs, so also bind `rex.bind(\"ctrl+a>ctrl+a\", \"pane.send_key\", { key = \"ctrl+a\" })`.")
	w("- A program's modes or key tables become key modes: `rex.mode(\"resize\", { exclusive = true })`, keys in them as `resize/h`, entered with `client.mode.enter` and left with `client.mode.exit`.")
	w("- GoRex binds cmd+k to the session picker (session.switch). If a program binds cmd+k to clear the screen, ask me whether to keep the picker there, or clear (com.superlogical.terminal.clear) and move the picker to a key nothing uses.")
	w("- Never bind the keys macOS keeps: cmd+q, cmd+h, cmd+m, cmd+tab, cmd+space, cmd+shift+3, cmd+shift+4, cmd+shift+5, ctrl+cmd+q.")
	w("- A binding with no matching action is left out and reported, never replaced by something close. Themes, fonts, colours and window settings are not written to init.lua.")
	w("- When two programs bind the same key, ask me which to keep, once per pair of programs, naming the keys.")
	w("")
	w("## Check")
	w("1. `%s config check` must pass with no errors or warnings; fix the file until it does.", rex)
	w("2. `%s config reload`, once, without asking me. If your sandbox blocks it, say so in one line and that I can choose Reload Config in GoRex.", rex)
	w("3. After a reload, `%s keymap --json` must list no diagnostics.", rex)
	w("")
	w("## Report, briefly")
	w("The file's path, then: the bindings moved (each source line, its file and line, and the key and action it became); the GoRex defaults they replaced; the conflicts and which side won; and every binding or setting not moved, quoted, with why. Leave no binding out of all four lists.")
	return b.String()
}

// quote is a word for a shell, quoted when it needs to be.
func quote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
