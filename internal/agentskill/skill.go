package agentskill

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// marker is the line that marks a skill as installed by rex skill setup.
// It is Rex's own, word for word, because Rex's CLI tells its skill from
// another by it: with it, each app's setup updates the other's skill in
// place rather than refusing it as someone else's.
const marker = `<!-- Installed by "rex skill setup". Remove it with "rex skill remove". -->`

// noNaming is what the skill's and the hook's commands carry when the
// agent is not to name the session.
const noNaming = " --feature-session-naming=false"

// stub is the SKILL.md setup installs: frontmatter agents read to find
// the skill, Rex's marker, and the command that prints the guide, so that
// the guide is always the installed CLI's. It is Rex's own, byte for byte,
// as README's decisions say: each app's status calls a skill whose text is
// not its own outdated, and Rex's hook then tells the agent to run setup.
func stub(naming bool) string {
	flag := ""
	if !naming {
		flag = noNaming
	}
	return `---
name: rex
description: Use the rex CLI to manage Rex sessions, open tabs, arrange panes, run commands, inspect terminal output, and control connected Rex apps.
metadata:
  rex-stub: "2"
---
` + marker + `

Run ` + "`rex __internal skill" + flag + "`" + ` and follow the guide it prints. The guide comes from
the installed Rex CLI, so it describes the commands available in that version.

If the command fails, the installed Rex version predates the guide. Start with
` + "`rex whoami --json`" + `, then use ` + "`rex --help`" + ` and ` + "`rex COMMAND --help`" + `.
`
}

// skillFile is the file of a skill directory.
func skillFile(dir string) string { return filepath.Join(dir, "SKILL.md") }

// skillState is the state of the skill in dir, and, when setup installed
// it, this rex or another, whether it tells the agent to name the session.
func skillState(dir string) (state string, naming *bool, err error) {
	b, err := os.ReadFile(skillFile(dir))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Missing, nil, nil
	case err != nil:
		return Unreadable, nil, err
	case !strings.Contains(string(b), marker):
		return Foreign, nil, nil
	}
	on := !strings.Contains(string(b), noNaming)
	if string(b) == stub(on) {
		return Current, &on, nil
	}
	return Outdated, &on, nil
}

// writeSkill installs the skill in dir, through any symlink.
func writeSkill(dir string, naming bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return replaceFile(skillFile(dir), []byte(stub(naming)), 0o644)
}

// removeSkill takes away the skill in dir, and dir once nothing else is
// in it.
func removeSkill(dir string) error {
	if err := os.Remove(skillFile(dir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
		return os.Remove(dir)
	}
	return nil
}

// replaceFile writes data to path at once, through a symlink to the
// file it names, keeping an existing file's mode, else giving it mode.
func replaceFile(path string, data []byte, mode fs.FileMode) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	} else if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		path = filepath.Join(dir, filepath.Base(path))
	}
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
