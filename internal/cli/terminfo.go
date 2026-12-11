package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"gorex/internal/terminfo"
)

// terminfoCmd is rex terminfo: the xterm-rex entry, and the ssh guard
// that keeps its name from hosts without it.
func terminfoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "terminfo",
		Short: "Install and report xterm-rex, the terminal type GoRex's terminals claim once ssh is kept from passing it on",
	}
	cmd.AddCommand(terminfoStatusCmd(), terminfoSetupCmd(), terminfoRemoveCmd(), &cobra.Command{
		Use:   "show",
		Short: "Print the terminfo source of xterm-rex",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), terminfo.Source)
			return err
		},
	}, terminfoHostCmd())
	return cmd
}

// terminfoHostCmd is rex terminfo host: xterm-rex on other machines, and
// the record of them that the guard lets through.
func terminfoHostCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "host",
		Short: "Install xterm-rex on other machines",
	}
	var asJSON bool
	ls := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the hosts recorded as having xterm-rex",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := account()
			if err != nil {
				return err
			}
			if err := a.HostsError(); err != nil {
				return fail(exitFailed, "%v", err)
			}
			hosts, w := a.Hosts(), cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, struct {
					File  string   `json:"file"`
					Hosts []string `json:"hosts"`
				}{a.HostsFile(), hosts})
			}
			if len(hosts) == 0 {
				_, err = fmt.Fprintf(w, "no hosts are recorded in %s\n", a.HostsFile())
				return err
			}
			_, err = fmt.Fprintln(w, strings.Join(hosts, "\n"))
			return err
		},
	}
	ls.Flags().BoolVar(&asJSON, "json", false, "print the list as JSON")
	forget := &cobra.Command{
		Use:   "forget HOST",
		Short: "Forget that a host has xterm-rex",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := account()
			if err != nil {
				return err
			}
			found, err := a.ForgetHost(args[0])
			if err != nil {
				return fail(exitFailed, "%v", err)
			}
			if found {
				fmt.Fprintf(cmd.OutOrStdout(), "forgot %s\n", args[0])
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "%s was not recorded in %s\n", args[0], a.HostsFile())
			}
			return nil
		},
	}
	cmd.AddCommand(terminfoHostInstallCmd(), forget, ls)
	return cmd
}

// installedMarker is what the install script prints once tic has compiled
// the entry, so that a host where it never ran is told apart.
const installedMarker = "rex-terminfo-installed"

// installScript compiles the entry, read from stdin, into the remote
// account's terminfo directory.
const installScript = `mkdir -p "$HOME/.terminfo" || exit; out=$(tic -x -o "$HOME/.terminfo" - 2>&1) || { status=$?; printf "%s\n" "$out" >&2; exit $status; }; echo ` + installedMarker

func terminfoHostInstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install DESTINATION [-- SSH_OPTIONS...]",
		Short: "Install xterm-rex on a host over ssh, and record the host",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dests, opts := args, []string(nil)
			if n := cmd.ArgsLenAtDash(); n >= 0 {
				dests, opts = args[:n], args[n:]
			}
			if len(dests) != 1 {
				return usageError{fmt.Sprintf("expected one destination, got %d. Put ssh's own options after --, as in \"rex terminfo host install %s -- -p 2222\"", len(dests), args[0])}
			}
			dest := dests[0]
			host, target, port := hostOf(dest)
			opts = append(opts, port...)
			if host == "" {
				return usageError{fmt.Sprintf("%q names no host", dest)}
			}
			a, err := account()
			if err != nil {
				return err
			}
			ssh := exec.Command("ssh", slices.Concat([]string{"-T", "-o", "ControlMaster=no", "-o", "ControlPath=none"}, opts, []string{"--", target, "sh", "-c", shellWord(installScript)})...)
			ssh.Stdin, ssh.Stderr = strings.NewReader(terminfo.Source), cmd.ErrOrStderr()
			out, err := ssh.Output()
			var exit *exec.ExitError
			switch {
			// 127 is the shell's status for a command it cannot find.
			case errors.As(err, &exit) && exit.ExitCode() == 127, err == nil && !bytes.Contains(out, []byte(installedMarker)):
				return fail(exitFailed, "%s has no tic, so the entry cannot be compiled there. Install ncurses (ncurses-bin on Debian and Ubuntu, ncurses on Fedora and RHEL) and try again. Nothing was recorded, so sessions to that host keep TERM=%s, which is safe", dest, terminfo.Fallback)
			case err != nil:
				return fail(exitFailed, "ssh %s: %v", dest, err)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "installed %s on %s\n", terminfo.Name, host)
			config, err := sshConfigFor(opts, target)
			if err != nil {
				return err
			}
			// A guard included after the account's Host blocks compares the
			// name HostName rewrote the destination to.
			spellings := []string{host}
			for _, l := range config {
				if name, ok := strings.CutPrefix(l, "hostname "); ok && name != host {
					spellings = append(spellings, name)
				}
			}
			for _, s := range spellings {
				added, err := a.RecordHost(s)
				if err != nil {
					return fail(exitFailed, "%v", err)
				}
				if added {
					fmt.Fprintf(w, "recorded %s in %s\n", s, a.HostsFile())
				} else {
					fmt.Fprintf(w, "%s was already recorded in %s\n", s, a.HostsFile())
				}
			}
			if len(spellings) > 1 {
				fmt.Fprintln(w, "the second spelling is the one a guard included after your own Host blocks compares against")
			}
			fmt.Fprintln(w, "other spellings of this machine are still downgraded; install to each one you use")
			if _, err := os.Stat(a.Guard()); err != nil {
				fmt.Fprintf(w, "this account has no ssh guard of its own at %s, and only that guard lets recorded hosts through. Run \"rex terminfo setup\" to write it\n", a.Guard())
			}
			if config, err = sshConfigFor(opts, target); err != nil {
				return err
			}
			if slices.Contains(config, "setenv TERM="+terminfo.Fallback) {
				fmt.Fprintf(w, "ssh still sends TERM=%s to %s. A SetEnv TERM of your own is parsed before Rex's guard, and ssh keeps the first one it sees. Run \"rex terminfo status\" to see which configuration that is\n", terminfo.Fallback, dest)
			} else {
				fmt.Fprintf(w, "verified: ssh sends TERM=%s to %s\n", terminfo.Name, dest)
			}
			return nil
		},
	}
}

// sshConfigFor is the configuration ssh -G says it would use for dest,
// from a terminal of the entry, a line each.
func sshConfigFor(opts []string, dest string) ([]string, error) {
	c := exec.Command("ssh", slices.Concat([]string{"-G"}, opts, []string{"--", dest})...)
	c.Env = append(os.Environ(), "TERM="+terminfo.Name)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return nil, fail(exitFailed, "ssh -G %s: %v: %s", dest, err, strings.TrimSpace(stderr.String()))
	}
	return strings.Split(string(out), "\n"), nil
}

// hostOf is the host a destination names, as ssh takes one, [USER@]HOST
// or ssh://[USER@]HOST[:PORT], and the destination and options ssh is
// given for it: dest as it is, but for an ssh:// address of an IPv6 host,
// which ssh cannot read, [USER@]HOST and -p PORT.
func hostOf(dest string) (host, target string, port []string) {
	rest, isURL := strings.CutPrefix(dest, "ssh://")
	user := ""
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		user, rest = rest[:i+1], rest[i+1:]
	}
	if !isURL {
		return rest, dest, nil
	}
	host = strings.Trim(rest, "[]")
	if h, p, err := net.SplitHostPort(rest); err == nil {
		host, port = h, []string{"-p", p}
	}
	if !strings.Contains(host, ":") {
		return host, dest, nil
	}
	return host, user + host, port
}

// account is this account's terminfo files.
func account() (terminfo.Account, error) {
	a, err := terminfo.ThisAccount()
	if err != nil {
		return a, fail(exitFailed, "%v", err)
	}
	return a, nil
}

func terminfoStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the TERM a server started here would give its terminals, and why",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := account()
			if err != nil {
				return err
			}
			s := a.Check()
			w := cmd.OutOrStdout()
			if asJSON {
				return printJSON(w, s)
			}
			printStatus(w, a, s)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return cmd
}

// printStatus writes the report as lines, as Rex's does.
func printStatus(w io.Writer, a terminfo.Account, s terminfo.Status) {
	fmt.Fprintf(w, "term: %s (%s)\n", s.AutoTerm, s.AutoReason)
	switch {
	case runtime.GOOS == "windows":
		fmt.Fprintf(w, "entry: %s was not looked for: %s\n", terminfo.Name, s.AutoReason)
	case s.Entry == "":
		fmt.Fprintf(w, "entry: %s is not installed here\n", terminfo.Name)
		for _, d := range s.Searched {
			fmt.Fprintf(w, "searched: %s\n", d)
		}
	default:
		fmt.Fprintf(w, "entry: %s\n", s.Entry)
	}
	if s.SSHClient == "" {
		fmt.Fprint(w, "ssh: no client on PATH, so nothing can carry the name to another host\n")
	} else {
		fmt.Fprintf(w, "ssh: %s (%s)\n", s.SSHClient, s.SSHVersion)
	}
	// A guard of Rex's that is missing is not needed where another guard
	// is in effect.
	notNeeded := "not needed, because the guard is already in effect"
	if s.ExternalGuardInEffect && s.GuardFileState == "missing" {
		fmt.Fprintf(w, "guard: %s is %s\n", s.GuardFile, notNeeded)
	} else {
		fmt.Fprintf(w, "guard: %s is %s\n", s.GuardFile, stateWords(s.GuardFileState))
	}
	switch {
	case s.IncludeLine == "already first":
		fmt.Fprintf(w, "include: first in %s\n", a.SSHConfig())
	case s.IncludeLine == "not first":
		fmt.Fprintf(w, "include: present in %s but not first, so a SetEnv above it wins\n", a.SSHConfig())
	case s.ExternalGuardInEffect:
		fmt.Fprintf(w, "include: not needed, because %s already includes a guard\n", a.SSHConfig())
	default:
		fmt.Fprintf(w, "include: missing from %s\n", a.SSHConfig())
	}
	switch {
	case s.ExternalGuardInEffect && s.SystemGuardState == "missing":
		fmt.Fprintf(w, "system guard: %s is %s\n", s.SystemGuardFile, notNeeded)
	case s.SystemGuardState == "current" && s.SystemIncludeLine == "added":
		fmt.Fprintf(w, "system guard: %s is current, but %s has no Include line for it, so ssh never reads it\n", s.SystemGuardFile, terminfo.SystemSSHConfig)
	case s.SystemGuardState == "current" && s.SystemIncludeLine == "not first":
		fmt.Fprintf(w, "system guard: %s is current, but settings above its Include line in %s win over it\n", s.SystemGuardFile, terminfo.SystemSSHConfig)
	default:
		fmt.Fprintf(w, "system guard: %s is %s\n", s.SystemGuardFile, stateWords(s.SystemGuardState))
	}
	if len(s.Hosts) == 0 {
		fmt.Fprintf(w, "hosts: none recorded in %s\n", s.HostsFile)
	} else {
		fmt.Fprintf(w, "hosts: %d recorded in %s\n", len(s.Hosts), s.HostsFile)
	}
	// Whether ssh reads a current guard: the account's, included first,
	// or the system's, unless FreeBSD's ssh configuration lacks the
	// Include line that reads it.
	guardRead := s.GuardFileState == "current" && (s.IncludeLine == "already first" || s.IncludeLine == "not first") || s.SystemGuardState == "current" && s.SystemIncludeLine != "added"
	switch {
	case s.SSHClient == "":
		fmt.Fprint(w, "downgrade: not checked, because there is no ssh client to ask\n")
	case s.OwnSetEnv():
		fmt.Fprint(w, "downgrade: in effect for every terminal, so it is a SetEnv TERM of your own rather than Rex's guard\n")
	case s.DowngradeInEffect:
		from := "Rex's guard"
		if s.ExternalGuardInEffect {
			from = "a guard your ssh configuration includes on its own"
			if s.ExternalGuardInclude != "" {
				from += " (" + s.ExternalGuardInclude + ")"
			}
		}
		switch {
		case s.HostLetThrough != "":
			from += fmt.Sprintf(", and %s is let through as recorded", s.HostLetThrough)
		case len(s.Hosts) > 0:
			from += fmt.Sprintf(", but %s is downgraded although it is recorded", s.Hosts[0])
		}
		fmt.Fprintf(w, "downgrade: in effect, from %s\n", from)
	case s.DefersUnread:
		fmt.Fprint(w, "downgrade: not in effect, because the machine-wide guard defers to this account's guard, which ssh does not read\n")
	case s.GuardWorksAlone && guardRead:
		fmt.Fprint(w, "downgrade: not in effect, although Rex's guard works when read on its own, so something parsed before it is winning\n")
	default:
		fmt.Fprint(w, "downgrade: not in effect: ssh would forward the name to hosts that may not have the entry\n")
	}
	if s.Mode != "" && s.Mode != "auto" {
		// shortcut: REX_TERM=auto prints no line, unchecked against Rex's text.
		fmt.Fprintf(w, "REX_TERM: %s (given to every terminal started here, whatever the other lines say)\n", s.Mode)
	}
	switch {
	case s.ExternalGuardInEffect && len(s.Hosts) > 0:
		fmt.Fprintf(w, "warning: the guard that %s includes downgrades every host, recorded or not. Include %s ahead of it, then run \"rex terminfo setup\", to let recorded hosts through\n", a.SSHConfig(), s.GuardFile)
	case s.DefersUnread:
		fmt.Fprintf(w, "warning: the machine-wide guard defers to %s, but %s does not include it, so neither guard applies. Run \"rex terminfo setup\", or add its Include line yourself\n", s.SystemGuardDefersTo, a.SSHConfig())
	// shortcut: whether Rex's asks the guard's Include line to be there too is unchecked.
	case len(s.Hosts) > 0 && s.SystemGuardState == "current" && s.GuardFileState == "current" && s.GuardFile != s.SystemGuardDefersTo:
		fmt.Fprintf(w, "warning: the machine-wide guard defers only to %s, but this account's guard is %s, so recorded hosts are downgraded anyway. Unset XDG_CONFIG_HOME or remove the machine-wide guard\n", s.SystemGuardDefersTo, s.GuardFile)
	case len(s.Hosts) > 0 && (s.Error != "" || s.SSHClient != "" && !(s.DowngradeInEffect && s.HostLetThrough != "")):
		fmt.Fprint(w, "warning: only this account's own guard lets recorded hosts through, and it is not in effect. Run \"rex terminfo setup\" to give this account a current guard of its own\n")
	}
	if s.EntryHomeOnly {
		fmt.Fprintf(w, "warning: %s is under this account's home directory and no system database has the entry. sudo and su start a program with root's HOME, so programs run through them fail with \"'%s': unknown terminal type\". Run \"sudo rex terminfo setup --system\" to install the entry, and the guard, for every account on this machine\n", s.Entry, terminfo.Name)
	}
	if s.Error != "" {
		fmt.Fprintf(w, "error: %s\n", s.Error)
	}
	fmt.Fprintf(w, "\n%s\n", s.Conclusion)
	if s.Fix != "" {
		fmt.Fprintf(w, "Fix it with: %s\n", s.Fix)
	}
	fmt.Fprint(w, "\nThis is what a server started with this environment would decide. A running server\ndecides from its own environment, which can differ.\n")
	if s.ShellTerm != "" {
		fmt.Fprintf(w, "This shell was started by a Rex server, and it was given TERM=%s.\n", s.ShellTerm)
	}
}

// stateWords is a guard's state as Rex's report says it in lines: on
// Windows, where none is read, missing.
func stateWords(state string) string {
	switch state {
	case "stale":
		return "out of date"
	case "":
		return "missing"
	}
	return state
}

// refuseWindows is setup's and remove's refusal on Windows, as Rex's.
func refuseWindows() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return fail(exitFailed, "rex terminfo setup and remove are not supported on Windows, where Rex terminals keep TERM=%s", terminfo.Fallback)
}

// fileStep is what setup or remove did to one file, as --json reports it.
type fileStep struct {
	Directory   string `json:"directory,omitempty"`
	Path        string `json:"path,omitempty"`
	ConfigFile  string `json:"config_file,omitempty"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	CommentLine string `json:"comment_line,omitempty"`
	IncludeLine string `json:"include_line,omitempty"`
}

// verification is what ssh said after setup.
type verification struct {
	DowngradeInEffect bool   `json:"downgrade_in_effect"`
	SSHVersion        string `json:"ssh_version"`
	SSHSupportsSetenv bool   `json:"ssh_supports_setenv"`
	Message           string `json:"message"`
}

// dryRunLine starts what setup and remove print when they change nothing.
const dryRunLine = "dry run: nothing below is written"

func terminfoSetupCmd() *cobra.Command {
	var entryOnly, dryRun, system, asJSON bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Install xterm-rex for this account, and the ssh guard that keeps the name from hosts without it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := refuseWindows(); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if dryRun && !asJSON {
				fmt.Fprintln(w, dryRunLine)
			}
			if system {
				return setupSystem(w, dryRun, asJSON)
			}
			a, err := account()
			if err != nil {
				return err
			}
			out := struct {
				DryRun                bool          `json:"dry_run"`
				Entry                 fileStep      `json:"entry"`
				Guard                 *fileStep     `json:"guard,omitempty"`
				Include               *fileStep     `json:"include,omitempty"`
				ExternalGuardInEffect bool          `json:"external_guard_in_effect,omitempty"`
				ExternalGuardInclude  string        `json:"external_guard_include,omitempty"`
				Verification          *verification `json:"verification,omitempty"`
			}{DryRun: dryRun}
			// step does change, unless this is a dry run, then says line,
			// as Rex's does, so that a failure leaves what was done said.
			step := func(change func() error, line string) error {
				if !dryRun && change != nil {
					if err := change(); err != nil {
						return fail(exitFailed, "%v", err)
					}
				}
				if !asJSON {
					fmt.Fprintln(w, line)
				}
				return nil
			}

			out.Entry = fileStep{Directory: a.EntryDir(), Status: "already installed"}
			if a.EntryInstalled() {
				err = step(nil, fmt.Sprintf("%s is already installed in %s", terminfo.Name, a.EntryDir()))
			} else {
				out.Entry.Status = map[bool]string{true: "would install", false: "installed"}[dryRun]
				err = step(a.InstallEntry, fmt.Sprintf("installed %s in %s", terminfo.Name, a.EntryDir()))
			}
			if err != nil {
				return err
			}
			if !entryOnly {
				if err := a.HostsError(); err != nil {
					return fail(exitFailed, "%v", err)
				}
				out.ExternalGuardInEffect, out.ExternalGuardInclude = a.ExternalGuard(terminfo.FindSSH())
			}
			if out.ExternalGuardInEffect {
				// As Rex's, a guard of the account's ssh configuration, such
				// as home-manager's, is left to do the guard's work.
				line := "the ssh guard is already in effect from your ssh configuration"
				if out.ExternalGuardInclude != "" {
					line += ", which includes " + out.ExternalGuardInclude
				}
				step(nil, line+", so nothing was added")
			} else if !entryOnly {
				out.Guard = &fileStep{Path: a.Guard(), Status: "already current"}
				if a.GuardState() == "current" {
					err = step(nil, "the ssh guard is already current: "+a.Guard())
				} else {
					out.Guard.Status = "written"
					err = step(a.WriteGuard, "wrote the ssh guard "+a.Guard())
				}
				if err != nil {
					return err
				}
				out.Include = &fileStep{ConfigFile: a.SSHConfig(), Status: "already first", CommentLine: terminfo.CommentLine, IncludeLine: a.IncludeLine()}
				if a.IncludeFirst() {
					err = step(nil, "the Include line is already first in "+a.SSHConfig())
				} else {
					out.Include.Status = "added"
					err = step(a.AddInclude, "added the Include line to "+a.SSHConfig())
				}
				if err != nil {
					return err
				}
			}
			var failed error
			if !entryOnly && !dryRun {
				// shortcut: an ssh before OpenSSH 7.8, which refuses SetEnv, is not told apart, as Rex does; check it where one runs.
				ssh := terminfo.FindSSH()
				v := &verification{DowngradeInEffect: ssh.Downgrades(terminfo.Name, "rex-guard-probe.invalid", ""), SSHVersion: ssh.Version, SSHSupportsSetenv: ssh.SupportsSetenv}
				switch {
				case ssh.Client == "":
					v.Message = "no ssh client on PATH, so the guard is installed but unverified"
				case v.DowngradeInEffect:
					v.Message = "verified: ssh sends TERM=xterm-256color to hosts without the entry"
				default:
					v.Message = "ssh does not send TERM=xterm-256color to hosts without the entry. The usual cause is a SetEnv of your own parsed before the Include line, because ssh keeps the first one it sees"
					failed = fail(exitFailed, "%s", v.Message)
				}
				if failed == nil && !asJSON {
					fmt.Fprintln(w, v.Message)
				}
				out.Verification = v
			}
			if asJSON {
				if err := printJSON(w, out); err != nil {
					return err
				}
			}
			return failed
		},
	}
	f := cmd.Flags()
	f.BoolVar(&entryOnly, "entry-only", false, "install the entry alone, leaving ssh's configuration as it is; terminals claim the name only once the guard is there too")
	f.BoolVar(&dryRun, "dry-run", false, "say what would change, changing nothing")
	f.BoolVar(&system, "system", false, "install for every account of this machine")
	f.BoolVar(&asJSON, "json", false, "print what was done as JSON")
	cmd.MarkFlagsMutuallyExclusive("entry-only", "system")
	return cmd
}

// setupSystem is setup --system: the entry in the system's terminfo
// database and the guard every account reads. As Rex's, it asks ssh
// nothing, and prints each line once its step is done, so that a failure
// leaves what was done said.
func setupSystem(w io.Writer, dryRun, asJSON bool) error {
	if runtime.GOOS == "darwin" {
		return fail(exitFailed, "macOS has no writable system terminfo database, so the entry is installed per account. sudo there keeps HOME, so \"rex terminfo setup\" on its own is enough")
	}
	out := struct {
		DryRun        bool      `json:"dry_run"`
		Entry         fileStep  `json:"entry"`
		SystemGuard   fileStep  `json:"system_guard"`
		SystemInclude *fileStep `json:"system_include,omitempty"`
	}{DryRun: dryRun, Entry: fileStep{Directory: terminfo.SystemEntryDir, Status: "already installed"},
		SystemGuard: fileStep{Path: terminfo.SystemGuard, Status: "already current"}}
	say := func(line string) {
		if !asJSON {
			fmt.Fprintln(w, line)
		}
	}
	if terminfo.EntryInstalledIn(terminfo.SystemEntryDir) {
		say(fmt.Sprintf("%s is already installed in %s", terminfo.Name, terminfo.SystemEntryDir))
	} else {
		out.Entry.Status = map[bool]string{true: "would install", false: "installed"}[dryRun]
		if !dryRun {
			if err := terminfo.InstallEntryIn(terminfo.SystemEntryDir); err != nil {
				return failSudo(err)
			}
		}
		say(fmt.Sprintf("installed %s in %s", terminfo.Name, terminfo.SystemEntryDir))
	}
	if terminfo.SystemGuardState() == "current" {
		say("the system ssh guard is already current: " + terminfo.SystemGuard)
	} else {
		out.SystemGuard.Status = "written"
		if !dryRun {
			if err := terminfo.WriteSystemGuard(); err != nil {
				return failSudo(err)
			}
		}
		say("wrote the system ssh guard " + terminfo.SystemGuard)
	}
	if state := terminfo.SystemIncludeState(); state != "" {
		inc := systemInclude(state)
		out.SystemInclude = inc
		switch {
		case state == "already first":
			say("the Include line is already first in " + terminfo.SystemSSHConfig)
		case state == "not first":
			say("the Include line is in " + terminfo.SystemSSHConfig + ", but not first. Move it above every other line, because ssh keeps the first SetEnv it parses")
		case !terminfo.SystemSSHConfigWritable():
			inc.Status, inc.Reason = "skipped", notWritable
			say(fmt.Sprintf("%s was left alone: %s\nadd these lines at the top of it yourself:\n\n    %s\n    %s\n", terminfo.SystemSSHConfig, notWritable, terminfo.SystemCommentLine, terminfo.SystemIncludeLine))
		default:
			if !dryRun {
				if err := terminfo.AddSystemInclude(); err != nil {
					return failSudo(err)
				}
			}
			say("added the Include line to " + terminfo.SystemSSHConfig)
		}
	}
	if asJSON {
		return printJSON(w, out)
	}
	return nil
}

// notWritable is why --system leaves FreeBSD's ssh configuration alone
// for an account without root.
const notWritable = "it is not writable by this account"

// systemInclude is the step of FreeBSD's Include line, in state.
func systemInclude(state string) *fileStep {
	return &fileStep{ConfigFile: terminfo.SystemSSHConfig, Status: state, CommentLine: terminfo.SystemCommentLine, IncludeLine: terminfo.SystemIncludeLine}
}

// failSudo is err, which --system meets as an account without root, as
// Rex's says it.
func failSudo(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fail(exitFailed, "%v. Rerun with sudo", err)
	}
	return fail(exitFailed, "%v", err)
}

func terminfoRemoveCmd() *cobra.Command {
	var dryRun, system, asJSON bool
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove the ssh guard and its Include line, leaving the entry for the shells that use it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := refuseWindows(); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			var lines []string
			if dryRun {
				lines = append(lines, dryRunLine)
			}
			if system {
				out := struct {
					DryRun        bool      `json:"dry_run"`
					SystemGuard   fileStep  `json:"system_guard"`
					SystemInclude *fileStep `json:"system_include,omitempty"`
				}{DryRun: dryRun, SystemGuard: fileStep{Path: terminfo.SystemGuard, Status: "absent"}}
				if terminfo.SystemIncludeState() != "" {
					out.SystemInclude = systemInclude("absent")
					// As Rex's, an account without root is told what to
					// remove, whether or not the line is there.
					if !terminfo.SystemSSHConfigWritable() {
						out.SystemInclude.Status, out.SystemInclude.Reason = "skipped", notWritable
						lines = append(lines, fmt.Sprintf("%s was left alone: %s\nremove this line yourself:\n\n    %s\n", terminfo.SystemSSHConfig, notWritable, terminfo.SystemIncludeLine))
					} else {
						found, err := terminfo.RemoveSystemInclude(dryRun)
						switch {
						case err != nil:
							return failSudo(err)
						case found:
							out.SystemInclude.Status = "removed"
							lines = append(lines, "removed the Include line from "+terminfo.SystemSSHConfig)
						default:
							lines = append(lines, "there is no Include line in "+terminfo.SystemSSHConfig)
						}
					}
				}
				if _, err := os.Stat(terminfo.SystemGuard); err == nil {
					out.SystemGuard.Status = "removed"
					if !dryRun {
						if err := os.Remove(terminfo.SystemGuard); err != nil {
							// Rex's says what it did, and the line of remove
							// without --system, before it fails.
							if !asJSON {
								fmt.Fprintln(w, strings.Join(append(lines, "left the terminfo entry alone, so running shells keep working"), "\n"))
							}
							return failSudo(fmt.Errorf("removing %s: %w", terminfo.SystemGuard, err))
						}
					}
					lines = append(lines, "removed the system ssh guard "+terminfo.SystemGuard)
				} else {
					lines = append(lines, "there is no system ssh guard at "+terminfo.SystemGuard)
				}
				lines = append(lines, "left the terminfo entry in /usr/share/terminfo alone, so running shells keep working")
				return printSteps(w, asJSON, out, lines)
			}
			a, err := account()
			if err != nil {
				return err
			}
			out := struct {
				DryRun  bool     `json:"dry_run"`
				Guard   fileStep `json:"guard"`
				Include fileStep `json:"include"`
			}{DryRun: dryRun, Guard: fileStep{Path: a.Guard(), Status: "absent"},
				Include: fileStep{ConfigFile: a.SSHConfig(), Status: "absent", CommentLine: terminfo.CommentLine, IncludeLine: a.IncludeLine()}}
			if a.IncludePresent() {
				out.Include.Status = "removed"
				lines = append(lines, "removed the Include line from "+a.SSHConfig())
				if !dryRun {
					if err := a.RemoveInclude(); err != nil {
						return fail(exitFailed, "%v", err)
					}
				}
			} else {
				lines = append(lines, "there is no Include line in "+a.SSHConfig())
			}
			// As Rex's, a guard that cannot be looked at is there to remove.
			if _, err := os.Stat(a.Guard()); !errors.Is(err, os.ErrNotExist) {
				out.Guard.Status = "removed"
				if !dryRun {
					if err := os.Remove(a.Guard()); err != nil && !errors.Is(err, os.ErrNotExist) {
						// Rex's says what it did before it fails.
						if !asJSON {
							fmt.Fprintln(w, strings.Join(append(lines, "left the terminfo entry alone, so running shells keep working"), "\n"))
						}
						return fail(exitFailed, "removing %s: %v", a.Guard(), err)
					}
				}
				lines = append(lines, "removed the ssh guard "+a.Guard())
			} else {
				lines = append(lines, "there is no ssh guard at "+a.Guard())
			}
			lines = append(lines, "left the terminfo entry alone, so running shells keep working")
			return printSteps(w, asJSON, out, lines)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&dryRun, "dry-run", false, "say what would change, changing nothing")
	f.BoolVar(&system, "system", false, "remove the guard every account of this machine reads")
	f.BoolVar(&asJSON, "json", false, "print what was done as JSON")
	return cmd
}

// printSteps writes what remove did: out as JSON, else the lines.
func printSteps(w io.Writer, asJSON bool, out any, lines []string) error {
	if asJSON {
		return printJSON(w, out)
	}
	_, err := fmt.Fprintln(w, strings.Join(lines, "\n"))
	return err
}
