package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// rex server install ssh://HOST puts GoRex's rex on a Linux host, under
// installDir, GoRex's own, never where Rex's rex is, has that rex install
// its systemd units there, as Rex's has its own, and adds the host; rex
// server uninstall ssh://HOST has it remove them, then removes the rex.
// Each change on the host is shown, as the ssh command that makes it, and
// asked first, unless --yes. Where Rex's fetches its package or a release
// channel's build, GoRex's copies its own rex: it has no package.

// installProbe tells what the host is, as Rex's install first asks.
const installProbe = `printf "os=%s\n" "$(uname -s)"; printf "arch=%s\n" "$(uname -m)"; printf "user=%s\n" "$(id -un)"; printf "systemctl=%s\n" "$(command -v systemctl)"; b="$HOME/` + installDir + `/rex"; [ -x "$b" ] && printf "gorex=%s\n" "$b"; true`

// goArch is Go's name of an architecture uname -m names.
var goArch = map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}

// installer makes the changes on a host over ssh, each shown and asked.
type installer struct {
	r   *sshRoute
	yes bool
	w   io.Writer // where the steps are shown
}

// shown is an ssh command as a step shows it.
func (in installer) shown(script string) string {
	return "+ ssh " + strings.TrimPrefix(in.r.dest, "ssh://") + " sh -c " + shellWord(script)
}

// confirm shows a change and asks before it is made.
func (in installer) confirm(step string) error {
	fmt.Fprintln(in.w, step)
	if in.yes {
		return nil
	}
	if !isTerminal(os.Stdin) {
		return fail(exitFailed, "this changes %s, so it asks first, and nothing here can answer; pass --yes to answer yes", in.r.host)
	}
	fmt.Fprint(in.w, "Run it? [y/N] ")
	line, _ := readLine(os.Stdin)
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return fail(exitFailed, "stopped: nothing more was changed on %s", in.r.host)
	}
	return nil
}

// run runs a script on the host with stdin, failing on ssh's failure or
// the script's.
func (in installer) run(script string, stdin io.Reader) (string, error) {
	cmd := in.r.command(context.Background(), script)
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &errOut
	err := cmd.Run()
	code := cmd.ProcessState.ExitCode()
	switch {
	case err == nil:
		in.w.Write(errOut.Bytes()) // the steps the host's rex showed
		return out.String(), nil
	case code == 255:
		e := in.r.failure(errOut.String())
		f := fail(exitUnreachable, "%s", e.msg)
		f.lines = e.lines
		return "", f
	}
	return "", fail(exitFailed, "on %s: %s", in.r.host, cmp.Or(strings.TrimSpace(errOut.String()), err.Error()))
}

// newInstaller is the installer for the ssh:// endpoint args names, its
// ssh asking at this terminal when there is one.
func newInstaller(args []string, yes bool, w io.Writer) (installer, error) {
	var ask *askServer
	if isTerminal(os.Stdin) && isTerminal(os.Stderr) {
		var err error
		if ask, err = newAskServer(terminalAsker{}); err != nil {
			return installer{}, err
		}
	}
	r, err := newRoute(args[0], ask)
	if err == nil && r.named {
		err = usageError{fmt.Sprintf("%q names a server's socket, but this is about GoRex's own server there: leave the socket out", args[0])}
	}
	if err != nil {
		return installer{}, usageError{err.Error()}
	}
	return installer{r: r, yes: yes, w: w}, nil
}

// localRex is the rex to put on a host of os and arch: this one, or one
// built for it beside this one, named rex-OS-ARCH.
func localRex(goos, arch string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if goos == runtime.GOOS && arch == runtime.GOARCH {
		return exe, nil
	}
	other := filepath.Join(filepath.Dir(exe), "rex-"+goos+"-"+arch)
	if _, err := os.Stat(other); err != nil {
		return "", fail(exitFailed, "the host needs a rex for %s/%s, and this one is for %s/%s; put one built for it at %s", goos, arch, runtime.GOOS, runtime.GOARCH, other)
	}
	return other, nil
}

func serverInstallCmd(g *globals) *cobra.Command {
	var userOnly, asJSON, pkg, yes bool
	var label, channel string
	cmd := &cobra.Command{
		Use:   "install [flags] [ssh://[USER@]HOST[:PORT]] [-- SERVER-FLAG...]",
		Short: "Start your server at boot and keep it running",
		RunE: func(cmd *cobra.Command, args []string) error {
			if pkg || channel != "" {
				return fail(exitFailed, "GoRex has no package or release channel to install from: it copies this rex")
			}
			w, o := cmd.ErrOrStderr(), cmd.OutOrStdout()
			endpoint, serverFlags := args, []string(nil)
			if n := cmd.ArgsLenAtDash(); n >= 0 {
				endpoint, serverFlags = args[:n], args[n:]
			}
			switch {
			case len(endpoint) > 1:
				return usageError{fmt.Sprintf("unexpected argument %q: give server flags after --", endpoint[1])}
			case len(endpoint) == 1 && !strings.HasPrefix(endpoint[0], "ssh://"):
				return usageError{fmt.Sprintf("unexpected argument %q: give an ssh://[USER@]HOST[:PORT] address", endpoint[0])}
			case len(endpoint) == 0 && len(serverFlags) > 0:
				return fail(exitFailed, `On Linux, systemd starts the server, so rex server install does not take server flags. Set them in a drop-in file instead: run "systemctl --user edit gorex.service" and set ExecStart= as the comments in gorex.service show. Nothing was changed`)
			case len(serverFlags) > 0:
				return usageError{`server flags after -- cannot be used with an ssh:// endpoint. On the other machine, set them in a drop-in file for gorex.service with "systemctl --user edit gorex.service"`}
			case len(endpoint) == 1 && userOnly:
				return usageError{"--user cannot be used with an ssh:// endpoint. A server that stops at logout would stop as soon as ssh disconnects, so over ssh the server always starts at boot"}
			case len(endpoint) == 0:
				account, err := user.Current()
				if err != nil {
					return err
				}
				u, err := installUnits(w, userOnly, account)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSON(o, u)
				}
				u.print(o, w, account.Username)
				return nil
			}
			in, err := newInstaller(args, yes, w)
			if err != nil {
				return err
			}
			fmt.Fprintln(w, in.shown(installProbe))
			out, err := in.run(installProbe, nil)
			if err != nil {
				return err
			}
			facts := map[string]string{}
			for _, l := range strings.Split(out, "\n") {
				if k, v, ok := strings.Cut(l, "="); ok {
					facts[k] = v
				}
			}
			if facts["os"] != "Linux" {
				return fail(exitFailed, "%s runs %s: GoRex installs on Linux alone", in.r.host, cmp.Or(facts["os"], "an unknown system"))
			}
			arch, ok := goArch[facts["arch"]]
			if !ok {
				return fail(exitFailed, "%s is a %s machine, which GoRex does not build for", in.r.host, facts["arch"])
			}
			bin, err := localRex("linux", arch)
			if err != nil {
				return err
			}
			copyScript := fmt.Sprintf(`set -e; d="$HOME/%s"; mkdir -p "$d"; cat > "$d/rex.new"; chmod 755 "$d/rex.new"; mv -f "$d/rex.new" "$d/rex"; ln -sf rex "$d/rex-open"`, installDir)
			if err := in.confirm(in.shown(copyScript) + " < " + bin); err != nil {
				return err
			}
			f, err := os.Open(bin)
			if err != nil {
				return err
			}
			_, err = in.run(copyScript, f)
			f.Close()
			if err != nil {
				return err
			}
			install := "GODEBUG= ~/" + installDir + "/rex server install --json"
			if err := in.confirm(in.shown(install)); err != nil {
				return err
			}
			out, err = in.run(install, nil)
			if err != nil {
				return err
			}
			var u unitInstall
			if err := json.Unmarshal([]byte(out), &u); err != nil {
				return fail(exitFailed, "GoRex's rex on %s said nothing GoRex reads: %s", in.r.host, strings.TrimSpace(out))
			}
			status := "GODEBUG= ~/" + installDir + "/rex server status --json"
			fmt.Fprintln(w, in.shown(status))
			out, err = in.run(status, nil)
			if err != nil {
				return err
			}
			var st struct {
				HostID string `json:"host_id"`
			}
			if err := json.Unmarshal([]byte(out), &st); err != nil {
				return fail(exitFailed, "the server on %s said nothing GoRex reads: %s", in.r.host, strings.TrimSpace(out))
			}
			if label == "" {
				label = in.r.host
			}
			added, err := g.addSSHHost(label, in.r.dest)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(o, map[string]any{
					"host": strings.TrimPrefix(in.r.dest, "ssh://"), "host_info": facts, "method": "user",
					"executable": "~/" + installDir + "/rex", "install": u, "server": st,
					"record": map[string]any{"label": label, "written": added, "existing": !added},
				})
			}
			fmt.Fprintf(o, "Installed GoRex's rex in ~/%s on %s.\n", installDir, in.r.host)
			u.print(o, w, cmp.Or(facts["user"], "USER"))
			fmt.Fprintf(o, "The server on %s answered through ssh.\n", in.r.host)
			if added {
				fmt.Fprintf(o, "Added %s to your hosts. Reach it with: rex -S %s\n", label, label)
			} else {
				fmt.Fprintf(o, "%s is already in your hosts.\n", in.r.dest)
			}
			fmt.Fprintf(o, "To run GoRex's rex in shells on %s that are not GoRex's, put ~/%s first on their PATH.\n", in.r.host, installDir)
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&userOnly, "user", false, "start the server when you sign in and stop it when you sign out, instead of at boot")
	f.BoolVar(&asJSON, "json", false, "output what the command did as JSON")
	f.BoolVar(&pkg, "package", false, "not GoRex's: it has no package")
	f.StringVar(&label, "label", "", "over ssh, add the machine to your hosts as `LABEL`")
	f.Lookup("label").DefValue = "its host name"
	f.StringVar(&channel, "channel", "", "not GoRex's: it has no release channels (`NAME`)")
	f.BoolVar(&yes, "yes", false, "over ssh, answer yes to every question")
	return cmd
}

// addSSHHost adds a host reached at endpoint, unless one already is.
func (g *globals) addSSHHost(label, endpoint string) (bool, error) {
	v, err := g.view()
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(v.hosts, func(h listedHost) bool { return slices.Contains(h.Endpoints, endpoint) }) {
		return false, nil
	}
	return true, g.addHost(io.Discard, v, label, []string{endpoint}, "")
}

func serverUninstallCmd() *cobra.Command {
	var userOnly, asJSON, yes bool
	cmd := &cobra.Command{
		Use:   "uninstall [ssh://[USER@]HOST[:PORT]] [flags]",
		Short: "Stop starting your server on its own",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			w, o := cmd.ErrOrStderr(), cmd.OutOrStdout()
			if len(args) == 0 {
				removed, err := uninstallUnits(w)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSON(o, struct {
						Disabled bool     `json:"disabled"`
						Removed  []string `json:"removed,omitempty"`
					}{len(removed) > 0, removed})
				}
				if len(removed) == 0 {
					fmt.Fprintln(o, "No units for a personal server are installed, so there was nothing to undo.")
					return nil
				}
				fmt.Fprintln(o, "Disabled and stopped gorex.socket and gorex.service.")
				fmt.Fprintf(o, "Removed %s.\n", strings.Join(removed, " and "))
				if account, err := user.Current(); err == nil && lingering(account.Username) {
					fmt.Fprintln(o, "Lingering stays on for your account, because other services may need it. Turn it off with: loginctl disable-linger")
				}
				return nil
			}
			if !strings.HasPrefix(args[0], "ssh://") {
				return usageError{fmt.Sprintf("unexpected argument %q: give an ssh://[USER@]HOST[:PORT] address", args[0])}
			}
			in, err := newInstaller(args, yes, w)
			if err != nil {
				return err
			}
			// The units go first, so that none is left to start a rex that is gone.
			script := fmt.Sprintf(`d="$HOME/%s"; [ -x "$d/rex" ] || { echo absent; exit 0; }; GODEBUG= "$d/rex" server uninstall >&2 || exit 1; GODEBUG= "$d/rex" server stop >/dev/null 2>&1; rm -rf "$HOME/.local/share/gorex"; echo removed`, installDir)
			if err := in.confirm(in.shown(script)); err != nil {
				return err
			}
			out, err := in.run(script, nil)
			if err != nil {
				return err
			}
			removed := strings.TrimSpace(out) == "removed"
			if asJSON {
				return printJSON(o, map[string]any{"host": in.r.dest, "removed": removed})
			}
			if !removed {
				fmt.Fprintf(o, "GoRex's rex was not installed on %s; nothing changed.\n", in.r.host)
				return nil
			}
			fmt.Fprintf(o, "Stopped the GoRex server on %s and removed ~/.local/share/gorex there.\n", in.r.host)
			fmt.Fprintln(o, "Its saved sessions and logs stay in GoRex's folder there, and the machine stays in your hosts: rex hosts remove LABEL removes it.")
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&userOnly, "user", false, "accepted so that both commands take the same flags; uninstall does the same without it")
	f.BoolVar(&asJSON, "json", false, "output what the command did as JSON")
	f.BoolVar(&yes, "yes", false, "over ssh, answer yes to every question")
	return cmd
}
