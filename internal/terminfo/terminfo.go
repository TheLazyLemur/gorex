// Package terminfo is xterm-rex, the terminfo entry GoRex's terminals
// claim as Rex's do, and the ssh guard that keeps the name from hosts
// without the entry: what rex terminfo installs and reports, and what a
// server gives its terminals as TERM. Its files are Rex's, so that one
// setup serves both apps.
package terminfo

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:generate sh -c "tic -x -o compiled.tmp xterm-rex.terminfo && cp compiled.tmp/*/xterm-rex xterm-rex.compiled && rm -r compiled.tmp"

// Source is the entry's terminfo source, which rex terminfo show prints
// and rex terminfo host install compiles on another machine.
//
//go:embed xterm-rex.terminfo
var Source string

// compiled is Source as tic compiles it.
//
//go:embed xterm-rex.compiled
var compiled []byte

const (
	// Name is the entry's name, and Fallback the TERM a terminal gets
	// where the entry is not ready.
	Name     = "xterm-rex"
	Fallback = "xterm-256color"
	// probeHost is the host ssh -G is asked about: one that has not the
	// entry.
	probeHost = "rex-guard-probe.invalid"
	// SystemEntryDir and SystemGuard are where rex terminfo setup --system
	// installs the entry and the guard for every account.
	SystemEntryDir = "/usr/share/terminfo"
	SystemGuard    = "/etc/ssh/ssh_config.d/50-rex.conf"
	// CommentLine marks the Include line, as Rex marks it, so that either
	// app's rex terminfo remove finds the other's.
	CommentLine = `# Added by "rex terminfo setup". Remove it with "rex terminfo remove".`
)

// installed are the files the entry is installed as below a terminfo
// directory: under both its names, in the letter and the hexadecimal
// directories, which readers on different systems look in.
var installed = []string{"x/xterm-rex", "78/xterm-rex", "r/rex", "72/rex"}

// Account is where the account's files are: its home, Rex's configuration
// directory, and the environment that decides what a server gives.
type Account struct {
	Home, ConfigDir string
	Getenv          func(string) string
}

// ThisAccount is the account of this process, as its environment gives
// it.
func ThisAccount() (Account, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Account{}, err
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		dir = filepath.Join(home, ".config")
	}
	return Account{Home: home, ConfigDir: filepath.Join(dir, "rex"), Getenv: os.Getenv}, nil
}

// EntryDir is the account's terminfo directory, Guard the ssh guard,
// HostsFile the hosts recorded as having the entry, and SSHConfig the ssh
// configuration that includes the guard.
func (a Account) EntryDir() string  { return filepath.Join(a.Home, ".terminfo") }
func (a Account) Guard() string     { return filepath.Join(a.ConfigDir, "ssh_config") }
func (a Account) HostsFile() string { return filepath.Join(a.ConfigDir, "terminfo-hosts") }
func (a Account) SSHConfig() string { return filepath.Join(a.Home, ".ssh", "config") }

// IncludeLine is the line of the ssh configuration that reads the guard.
func (a Account) IncludeLine() string { return fmt.Sprintf("Include %q", a.Guard()) }

// searchDirs are where readers find terminfo entries, the account's first.
// shortcut: TERMINFO and TERMINFO_DIRS are not followed, as nothing tells how Rex follows them; follow them once that is settled.
func (a Account) searchDirs() []string {
	return []string{a.EntryDir(), "/etc/terminfo", "/lib/terminfo", "/usr/share/terminfo", "/usr/lib/terminfo", "/usr/local/share/terminfo"}
}

// FindEntry is the file the entry is found in, or "", and the directories
// looked in until then.
func (a Account) FindEntry() (string, []string) {
	var searched []string
	for _, dir := range a.searchDirs() {
		searched = append(searched, dir)
		for _, sub := range installed[:2] {
			if st, err := os.Stat(filepath.Join(dir, sub)); err == nil && !st.IsDir() {
				return filepath.Join(dir, sub), searched
			}
		}
	}
	return "", searched
}

// EntryInstalled tells whether the account's terminfo directory holds the
// entry as tic compiles it, under each of its files, and EntryInstalledIn
// whether dir does.
func (a Account) EntryInstalled() bool { return EntryInstalledIn(a.EntryDir()) }

func EntryInstalledIn(dir string) bool {
	for _, f := range installed {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || !bytes.Equal(b, compiled) {
			return false
		}
	}
	return true
}

// InstallEntry writes the entry into the account's terminfo directory, and
// InstallEntryIn into dir, each file that differs, as Rex's does.
func (a Account) InstallEntry() error { return InstallEntryIn(a.EntryDir()) }

func InstallEntryIn(dir string) error {
	for _, f := range installed {
		p := filepath.Join(dir, f)
		if b, err := os.ReadFile(p); err == nil && bytes.Equal(b, compiled) {
			continue
		}
		err := os.MkdirAll(filepath.Dir(p), 0o755)
		if err == nil {
			err = writeFile(p, compiled, 0o644)
		}
		if err != nil {
			return fmt.Errorf("installing terminfo entry %s: %w", p, err)
		}
	}
	return nil
}

// writeFile writes b to path through a temporary file beside it, as Rex's
// does, so that no reader sees part of it.
func writeFile(path string, b []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(perm)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}

// Hosts are the hosts recorded as having the entry, a line each, and
// HostsError why their file cannot be read where it is there, in Rex's
// words.
func (a Account) Hosts() []string {
	b, err := a.readHosts()
	if err != nil {
		return nil
	}
	var hosts []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			hosts = append(hosts, l)
		}
	}
	return hosts
}

func (a Account) HostsError() error {
	_, err := a.readHosts()
	return err
}

// readHosts is the hosts file, or nothing where there is none.
func (a Account) readHosts() ([]byte, error) {
	b, err := os.ReadFile(a.HostsFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("reading %s: %w", a.HostsFile(), err)
	}
	return b, nil
}

// RecordHost records host as having the entry, unless it is recorded
// already in any case, and ForgetHost forgets it in any case; each tells
// whether it changed the record, and writes the guard again where there
// is one, so that it lets the recorded hosts through.
func (a Account) RecordHost(host string) (bool, error) {
	// The guard names the host in a Match line, which other characters
	// would break.
	for _, r := range host {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune(".-_:", r)) {
			return false, fmt.Errorf("invalid host: %q contains %q, and a host may use only letters, digits, '.', '-', '_' and ':'", host, r)
		}
	}
	b, err := a.readHosts()
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(a.Hosts(), func(h string) bool { return strings.EqualFold(h, host) }) {
		return false, nil
	}
	if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
		b = append(b, '\n')
	}
	return true, a.writeHosts(append(b, host+"\n"...))
}

func (a Account) ForgetHost(host string) (bool, error) {
	b, err := a.readHosts()
	if err != nil {
		return false, err
	}
	var kept []string
	found := false
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if strings.EqualFold(strings.TrimSpace(l), host) {
			found = true
		} else {
			kept = append(kept, l)
		}
	}
	if !found {
		return false, nil
	}
	return true, a.writeHosts([]byte(strings.Join(kept, "")))
}

func (a Account) writeHosts(b []byte) error {
	if err := os.MkdirAll(a.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(a.HostsFile(), b, 0o644); err != nil {
		return err
	}
	if _, err := os.Stat(a.Guard()); err != nil {
		return nil
	}
	return a.WriteGuard()
}

// guardHeader is the guard's comment, in GoRex's words; a guard is
// current when what follows its comments is what GuardText writes.
const guardHeader = `# The ssh guard of "rex terminfo setup", GoRex's or Rex's; the next setup
# writes it again, so edit %[2]s instead, then run setup.
# "rex terminfo remove" removes it.
#
# A terminal may say it is %[1]s, which a host without that terminfo entry
# does not know, so ssh tells every host but those %[2]s records that it is
# %[3]s instead. It does nothing outside such a terminal.
`

// GuardText is the guard, letting the recorded hosts through.
func (a Account) GuardText() string {
	match := "Match "
	if hosts := a.Hosts(); len(hosts) > 0 {
		var not []string
		for _, h := range hosts {
			not = append(not, "!"+h)
		}
		match += "host " + strings.Join(not, ",") + ",* "
	}
	return fmt.Sprintf(guardHeader, Name, a.HostsFile(), Fallback) + "\n" + guardRules(match)
}

// guardRules are the lines of the guard that ssh reads.
func guardRules(match string) string {
	return fmt.Sprintf("%sexec \"/bin/sh -c '[ x$TERM = x%s ]'\"\n    SetEnv TERM=%s\n", match, Name, Fallback)
}

// GuardState is "missing", "current" when the guard's rules are those
// GuardText writes, whatever its comments say, so that Rex's guard is
// current too, or "stale".
func (a Account) GuardState() string { return guardState(a.Guard(), a.GuardText()) }

func guardState(path, text string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	if rules(string(b)) == rules(text) {
		return "current"
	}
	// Rex's word for a guard that differs, as it calls GoRex's, whose
	// comments are GoRex's own.
	return "stale"
}

// systemGuardText is the guard every account reads, in GoRex's words but
// for its rules, which are Rex's.
const systemGuardText = `# The ssh guard of "rex terminfo setup --system", GoRex's or Rex's, for
# every account on this machine. "rex terminfo remove --system" removes it.
#
# A terminal may say it is ` + Name + `, which a host without that terminfo entry
# does not know, so ssh tells every host that it is ` + Fallback + ` instead.
# An account with a guard of its own, from "rex terminfo setup", lets
# through the hosts it records, and this one leaves the decision to it. It
# does nothing outside such a terminal.

Match exec "/bin/sh -c '[ x$TERM = x` + Name + ` ] && [ ! -f ~/.config/rex/ssh_config ]'"
    SetEnv TERM=` + Fallback + `
`

// SystemGuardState is GuardState for the system guard.
func SystemGuardState() string { return guardState(SystemGuard, systemGuardText) }

// systemGuardDefersTo is the account guard the system guard defers to:
// the one in the home's .config, as ssh's ~ names it, whatever
// XDG_CONFIG_HOME says.
func (a Account) systemGuardDefersTo() string {
	return filepath.Join(a.Home, ".config", "rex", "ssh_config")
}

// FreeBSD's ssh reads no directory of configuration files, so there
// setup --system includes the system guard's from the top of
// SystemSSHConfig, as Rex's does.
const (
	SystemSSHConfig   = "/etc/ssh/ssh_config"
	SystemIncludeLine = `Include "/etc/ssh/ssh_config.d/*.conf"`
	SystemCommentLine = `# Added by "rex terminfo setup --system". Remove it with "rex terminfo remove --system".`
)

// SystemIncludeState is, on FreeBSD, "already first" when SystemSSHConfig
// starts with an Include line for the system guard's directory, quoted or
// not, after comments, "not first" when one is elsewhere, and "added"
// when there is none; elsewhere it is "".
func SystemIncludeState() string {
	if runtime.GOOS != "freebsd" {
		return ""
	}
	b, _ := os.ReadFile(SystemSSHConfig)
	state, first := "added", true
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == SystemIncludeLine || t == strings.ReplaceAll(SystemIncludeLine, `"`, "") {
			if first {
				return "already first"
			}
			state = "not first"
		}
		first = false
	}
	return state
}

// SystemSSHConfigWritable tells whether this account may write
// SystemSSHConfig, which Rex's asks before it adds or removes the Include
// line.
// shortcut: a missing SystemSSHConfig counts as writable, so an account without root learns otherwise when the write fails; check Rex's dry run for one where it is missing.
func SystemSSHConfigWritable() bool {
	f, err := os.OpenFile(SystemSSHConfig, os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err == nil {
		f.Close()
	}
	return err == nil
}

// AddSystemInclude puts the Include line, and its comment, at the top of
// SystemSSHConfig.
func AddSystemInclude() error {
	b, err := os.ReadFile(SystemSSHConfig)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeSystemSSHConfig(SystemCommentLine + "\n" + SystemIncludeLine + "\n" + string(b))
}

// RemoveSystemInclude takes the Include line out of SystemSSHConfig where
// its comment marks it as setup's, and tells whether it found one.
func RemoveSystemInclude(dryRun bool) (bool, error) {
	b, err := os.ReadFile(SystemSSHConfig)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	lines := strings.SplitAfter(string(b), "\n")
	for i := 0; i+1 < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == SystemCommentLine && strings.TrimSpace(lines[i+1]) == SystemIncludeLine {
			if dryRun {
				return true, nil
			}
			return true, writeSystemSSHConfig(strings.Join(slices.Delete(lines, i, i+2), ""))
		}
	}
	return false, nil
}

func writeSystemSSHConfig(text string) error {
	perm := os.FileMode(0o644)
	if st, err := os.Stat(SystemSSHConfig); err == nil {
		perm = st.Mode().Perm()
	}
	if err := writeFile(SystemSSHConfig, []byte(text), perm); err != nil {
		return fmt.Errorf("writing %s: %w", SystemSSHConfig, err)
	}
	return nil
}

// WriteSystemGuard writes the system guard.
func WriteSystemGuard() error {
	err := os.MkdirAll(filepath.Dir(SystemGuard), 0o755)
	if err == nil {
		err = writeFile(SystemGuard, []byte(systemGuardText), 0o644)
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", SystemGuard, err)
	}
	return nil
}

// rules are a file's lines but comments and blank ones.
func rules(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// WriteGuard writes the guard.
func (a Account) WriteGuard() error {
	if err := os.MkdirAll(a.ConfigDir, 0o755); err != nil {
		return err
	}
	if err := writeFile(a.Guard(), []byte(a.GuardText()), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", a.Guard(), err)
	}
	return nil
}

// IncludeFirst tells whether the ssh configuration starts with the
// Include line, after comments, and IncludePresent whether it has it.
func (a Account) IncludeFirst() bool {
	for _, l := range a.sshConfigLines() {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			return t == a.IncludeLine()
		}
	}
	return false
}

func (a Account) IncludePresent() bool {
	return slices.ContainsFunc(a.sshConfigLines(), func(l string) bool { return strings.TrimSpace(l) == a.IncludeLine() })
}

func (a Account) sshConfigLines() []string {
	b, err := os.ReadFile(a.SSHConfig())
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

// AddInclude puts the Include line, and its comment, at the top of the
// ssh configuration, taking it from anywhere else.
// shortcut: an Include line present but not first is moved to the top, and reported as added; what Rex says of one is unchecked.
func (a Account) AddInclude() error {
	rest := a.withoutInclude()
	if err := os.MkdirAll(filepath.Dir(a.SSHConfig()), 0o700); err != nil {
		return err
	}
	return os.WriteFile(a.SSHConfig(), []byte(CommentLine+"\n"+a.IncludeLine()+"\n"+rest), 0o600)
}

// RemoveInclude takes the Include line and its comment out of the ssh
// configuration.
func (a Account) RemoveInclude() error {
	return os.WriteFile(a.SSHConfig(), []byte(a.withoutInclude()), 0o600)
}

func (a Account) withoutInclude() string {
	b, _ := os.ReadFile(a.SSHConfig())
	var out []string
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if t := strings.TrimSpace(l); t != CommentLine && t != a.IncludeLine() {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

// SSH is what ssh says of itself and of the guard.
type SSH struct {
	Client, Version string
	SupportsSetenv  bool
}

// FindSSH finds the ssh on PATH and its version.
func FindSSH() SSH {
	client, err := exec.LookPath("ssh")
	if err != nil {
		// As Rex's: no ssh refuses SetEnv.
		return SSH{SupportsSetenv: true}
	}
	var out bytes.Buffer
	cmd := exec.Command(client, "-V")
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Run()
	version, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
	s := SSH{Client: client, Version: version}
	if m := openSSH.FindStringSubmatch(version); m != nil {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		// SetEnv came with OpenSSH 7.8.
		s.SupportsSetenv = major > 7 || major == 7 && minor >= 8
	}
	return s
}

var openSSH = regexp.MustCompile(`^OpenSSH_(\d+)\.(\d+)`)

// Downgrades tells whether ssh, run from a terminal whose TERM is term,
// would tell host that it is Fallback: with the configuration the account
// reads, or, with config, that file alone.
func (s SSH) Downgrades(term, host, config string) bool {
	if s.Client == "" {
		return false
	}
	args := []string{"-G"}
	if config != "" {
		args = append(args, "-F", config)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Client, append(args, "--", host)...)
	cmd.Env = append(os.Environ(), "TERM="+term)
	out, err := cmd.Output()
	return err == nil && slices.Contains(strings.Split(string(out), "\n"), "setenv TERM="+Fallback)
}

// GuardWorksAlone tells whether the guard GuardText writes downgrades a
// terminal of the entry, read on its own.
func (a Account) GuardWorksAlone(s SSH) bool {
	f, err := os.CreateTemp("", "rex-guard-*.conf")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(a.GuardText())
	f.Close()
	return err == nil && s.Downgrades(Name, probeHost, f.Name())
}

// ExternalGuard tells whether a guard not Rex's own, such as the one
// home-manager's module includes, keeps the name from hosts: the
// account's ssh configuration, read alone, has no Include line of Rex's,
// and downgrades a terminal of the entry, though not every terminal.
// include is the first file it includes of the guards packaged beside
// this program, as Rex's names one.
func (a Account) ExternalGuard(s SSH) (external bool, include string) {
	config := a.SSHConfig()
	if a.IncludePresent() || !s.Downgrades(Name, probeHost, config) || s.Downgrades(Fallback, probeHost, config) {
		return false, ""
	}
	exe, err := os.Executable()
	if err != nil {
		return true, ""
	}
	packaged := filepath.Join(filepath.Dir(exe), "..", "share", "rex", "ssh_config.d") + string(filepath.Separator)
	// shortcut: a path starting with ~, or relative to ~/.ssh, is not taken as packaged; check Rex's with one where a package lies in the home.
	for _, l := range a.sshConfigLines() {
		m := includeArgs.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		for _, w := range configWord.FindAllString(m[1], -1) {
			if w = strings.Trim(w, `"`); strings.HasPrefix(filepath.Clean(w), packaged) {
				return true, w
			}
		}
	}
	return true, ""
}

// includeArgs are the arguments of an Include line, which ssh reads in any
// case and with an = as well, and configWord one of them, quoted or not.
var (
	includeArgs = regexp.MustCompile(`(?i)^\s*include(?:\s*=\s*|\s+)(.*)$`)
	configWord  = regexp.MustCompile(`"[^"]*"|[^\s"]+`)
)

// Status is what rex terminfo status reports, in Rex's order: the TERM a
// server started with this account's environment would give, and why.
type Status struct {
	Term                   string   `json:"term"`
	Reason                 string   `json:"reason"`
	Entry                  string   `json:"entry"`
	Searched               []string `json:"searched,omitempty"`
	Guard                  string   `json:"guard,omitempty"`
	GuardDetail            string   `json:"guard_detail,omitempty"`
	SSHClient              string   `json:"ssh_client"`
	SSHVersion             string   `json:"ssh_version"`
	SSHSupportsSetenv      bool     `json:"ssh_supports_setenv"`
	GuardFile              string   `json:"guard_file"`
	GuardFileState         string   `json:"guard_file_state"`
	IncludeLine            string   `json:"include_line"`
	SystemGuardFile        string   `json:"system_guard_file"`
	SystemGuardState       string   `json:"system_guard_state"`
	HostsFile              string   `json:"hosts_file"`
	Hosts                  []string `json:"hosts"`
	SystemIncludeLine      string   `json:"system_include_line,omitempty"`
	SystemGuardDefersTo    string   `json:"system_guard_defers_to"`
	DowngradeInEffect      bool     `json:"downgrade_in_effect"`
	DowngradeUnconditional bool     `json:"downgrade_unconditional"`
	GuardWorksAlone        bool     `json:"guard_works_alone"`
	ExternalGuardInEffect  bool     `json:"external_guard_in_effect"`
	ExternalGuardInclude   string   `json:"external_guard_include,omitempty"`
	EntryHomeOnly          bool     `json:"entry_home_only"`
	AutoTerm               string   `json:"auto_term"`
	AutoReason             string   `json:"auto_reason"`
	Mode                   string   `json:"mode"`
	ShellTerm              string   `json:"shell_term,omitempty"`
	Conclusion             string   `json:"conclusion"`
	Fix                    string   `json:"fix,omitempty"`
	Error                  string   `json:"error,omitempty"`
	// HostLetThrough is the first recorded host, when ssh lets it through,
	// and DefersUnread whether the system guard defers to an account guard
	// the account's ssh configuration does not include.
	HostLetThrough string `json:"-"`
	DefersUnread   bool   `json:"-"`
}

// Reasons for a TERM.
const (
	reasonNoEntry = "the xterm-rex entry is not installed on this host"
	reasonNoGuard = "ssh would carry the name to hosts that lack the entry"
	reasonReady   = "the entry is installed and the ssh guard is "
	reasonMode    = "REX_TERM names this entry"
	reasonConPTY  = "a Windows child talks to ConPTY, whose capabilities are not the emulator's"
	// incomplete is the conclusion of a report something was not read for.
	incomplete = "This report is incomplete, because something could not be read."
)

// Check reports what a server started with the account's environment
// would give its terminals.
func (a Account) Check() Status {
	if runtime.GOOS == "windows" {
		return a.given(a.checkWindows())
	}
	s := Status{
		GuardFile: a.Guard(), GuardFileState: a.GuardState(), IncludeLine: "added",
		SystemGuardFile: SystemGuard, SystemGuardState: SystemGuardState(), HostsFile: a.HostsFile(), Hosts: a.Hosts(),
		SystemIncludeLine: SystemIncludeState(), SystemGuardDefersTo: a.systemGuardDefersTo(), Mode: a.Getenv("REX_TERM"),
	}
	if _, err := os.Stat(s.SystemGuardDefersTo); err == nil && s.SystemGuardState == "current" {
		s.DefersUnread = !a.IncludePresent()
	}
	switch {
	case a.IncludeFirst():
		s.IncludeLine = "already first"
	case a.IncludePresent():
		s.IncludeLine = "not first"
	}
	s.Entry, s.Searched = a.FindEntry()
	// As Rex's: sudo and su give root's HOME, except on macOS, where sudo
	// keeps the account's.
	if runtime.GOOS != "darwin" && s.Entry != "" && strings.HasPrefix(s.Entry, a.EntryDir()+string(filepath.Separator)) {
		s.EntryHomeOnly = !slices.ContainsFunc(a.searchDirs()[1:], func(dir string) bool {
			return slices.ContainsFunc(installed[:2], func(sub string) bool {
				_, err := os.Stat(filepath.Join(dir, sub))
				return err == nil
			})
		})
	}
	if err := a.HostsError(); err != nil {
		return a.given(a.checkUnread(s, err))
	}
	ssh := FindSSH()
	s.SSHClient, s.SSHVersion, s.SSHSupportsSetenv = ssh.Client, ssh.Version, ssh.SupportsSetenv
	s.DowngradeInEffect = ssh.Downgrades(Name, probeHost, "")
	s.DowngradeUnconditional = ssh.Downgrades(Fallback, probeHost, "")
	s.GuardWorksAlone = a.GuardWorksAlone(ssh)
	s.ExternalGuardInEffect, s.ExternalGuardInclude = a.ExternalGuard(ssh)
	if ssh.Client != "" && len(s.Hosts) > 0 && !ssh.Downgrades(Name, s.Hosts[0], "") {
		s.HostLetThrough = s.Hosts[0]
	}
	switch {
	case s.Entry == "":
		s.AutoTerm, s.AutoReason = Fallback, reasonNoEntry
		s.Conclusion, s.Fix = "Not ready: the xterm-rex entry is not installed for this account.", "rex terminfo setup"
	case ssh.Client != "" && !s.DowngradeInEffect:
		s.AutoTerm, s.AutoReason = Fallback, reasonNoGuard
		s.Guard, s.GuardDetail = "absent", "ssh -G would forward TERM unchanged"
		s.Conclusion, s.Fix = "Not ready: ssh would forward Rex's terminal type to hosts that may not have the entry.", "rex terminfo setup"
		if s.SystemGuardState == "current" && s.SystemIncludeLine == "added" {
			s.Conclusion = fmt.Sprintf("Not ready: ssh never reads the machine-wide guard %s, because %s has no Include line for its directory.", SystemGuard, SystemSSHConfig)
			s.Fix = "sudo rex terminfo setup --system"
		}
	default:
		s.Guard = "active"
		if ssh.Client == "" {
			// Nothing can carry the name to another host.
			s.Guard = "no-ssh-client"
		}
		s.AutoTerm, s.AutoReason = Name, reasonReady+s.Guard
		s.Conclusion = "Ready: a terminal started here is given TERM=xterm-rex."
		if s.named() {
			s.Conclusion = fmt.Sprintf("Ready, but REX_TERM names %s, so that is what a terminal started here is given. Remove the variable to use what this account is set up for.", s.Mode)
		}
		if s.OwnSetEnv() {
			s.Conclusion = fmt.Sprintf("Working, but every ssh connection is downgraded by a SetEnv TERM of your own rather than by Rex's guard, so no recorded host will ever be sent xterm-rex. Remove it from %s to use the records.", a.SSHConfig())
		}
	}
	return a.given(s)
}

// checkWindows is Check on Windows, as Rex's reports there: the entry is
// not looked for and ssh is not asked, because ConPTY stands between a
// terminal and its program, and the guard cannot be read, because the
// hosts file it would name has backslashes in its path.
func (a Account) checkWindows() Status {
	return Status{
		SSHSupportsSetenv: true, GuardFile: a.Guard(), IncludeLine: "unknown", SystemGuardFile: SystemGuard,
		HostsFile: a.HostsFile(), Hosts: a.Hosts(), SystemGuardDefersTo: a.systemGuardDefersTo(), Mode: a.Getenv("REX_TERM"),
		AutoTerm: Fallback, AutoReason: reasonConPTY, Conclusion: incomplete,
		Error: fmt.Sprintf("ssh guard: cannot use %q in ssh configuration, because it contains %q (set XDG_CONFIG_HOME to use a configuration directory without it)", a.HostsFile(), `\`),
	}
}

// checkUnread is Check where the recorded hosts cannot be read, as Rex's
// reports there: the entry s found, and neither the guards nor ssh asked,
// as though there were no ssh.
func (a Account) checkUnread(s Status, err error) Status {
	u := Status{
		Entry: s.Entry, Searched: s.Searched, EntryHomeOnly: s.EntryHomeOnly, SSHSupportsSetenv: true,
		GuardFile: a.Guard(), IncludeLine: "unknown", SystemGuardFile: SystemGuard, HostsFile: a.HostsFile(),
		SystemGuardDefersTo: a.systemGuardDefersTo(), Mode: s.Mode,
		AutoTerm: Fallback, AutoReason: reasonNoEntry, Conclusion: incomplete, Error: err.Error(),
	}
	if s.Entry != "" {
		u.AutoReason, u.Guard, u.GuardDetail = reasonNoGuard, "absent", "ssh -G would forward TERM unchanged"
	}
	return u
}

// given is s with the TERM a terminal is given, and the one this shell
// was.
func (a Account) given(s Status) Status {
	s.Term, s.Reason = s.AutoTerm, s.AutoReason
	if s.named() {
		// shortcut: REX_TERM naming an entry no directory has is given as it is; Rex's JSON for one is unchecked.
		s.Term, s.Reason = s.Mode, reasonMode
	}
	if a.Getenv("TERM_PROGRAM") == "rex" {
		s.ShellTerm = a.Getenv("TERM")
	}
	return s
}

// OwnSetEnv tells whether ssh downgrades every terminal, whatever its TERM,
// by a setting the account's ssh configuration has of its own: the guards
// downgrade only a terminal of the entry.
func (s Status) OwnSetEnv() bool {
	return s.DowngradeInEffect && s.DowngradeUnconditional && !s.ExternalGuardInEffect
}

// named tells whether REX_TERM names the entry to give.
func (s Status) named() bool { return s.Mode != "" && s.Mode != "auto" }

// Term is the TERM a server started with the account's environment gives
// its terminals: REX_TERM's entry, else the entry once it is installed and
// ssh, where there is one, keeps its name from hosts without it, else
// Fallback, which a Windows terminal is always given, as ConPTY stands
// between it and its program. It asks ssh only once the entry is found.
func (a Account) Term() string {
	if m := a.Getenv("REX_TERM"); m != "" && m != "auto" {
		return m
	}
	if entry, _ := a.FindEntry(); entry == "" || runtime.GOOS == "windows" {
		return Fallback
	}
	if ssh := FindSSH(); ssh.Client != "" && !ssh.Downgrades(Name, probeHost, "") {
		return Fallback
	}
	return Name
}
