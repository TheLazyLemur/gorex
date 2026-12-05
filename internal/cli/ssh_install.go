package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// rex server install ssh://HOST puts GoRex's rex on a Linux host, under
// installDir, GoRex's own, never where Rex's rex is, starts its server
// and adds the host; rex server uninstall ssh://HOST stops that server
// and removes the rex. Each change on the host is shown, as the ssh
// command that makes it, and asked first, unless --yes. Unlike Rex's,
// GoRex's copies its own rex, as there is no GoRex package to fetch.

// installProbe tells what the host is, as Rex's install first asks.
const installProbe = `printf "os=%s\n" "$(uname -s)"; printf "arch=%s\n" "$(uname -m)"; printf "systemctl=%s\n" "$(command -v systemctl)"; b="$HOME/` + installDir + `/rex"; [ -x "$b" ] && printf "gorex=%s\n" "$b"; true`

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
	if len(args) == 0 || !strings.HasPrefix(args[0], "ssh://") {
		// shortcut: GoRex installs a server on another machine over ssh alone; a local install (systemd unit, Windows service) waits for a GoRex package.
		return installer{}, fail(exitFailed, "GoRex sets up a server on another machine alone, over ssh: give an ssh://[USER@]HOST[:PORT] address")
	}
	var ask *askServer
	if isTerminal(os.Stdin) && isTerminal(os.Stderr) {
		var err error
		if ask, err = newAskServer(terminalAsker{}); err != nil {
			return installer{}, err
		}
	}
	r, err := newRoute(args[0], false, ask)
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
		// shortcut: GoRex ships no rex for other platforms yet; ship rex-linux-amd64 and rex-linux-arm64 beside the app's rex.
		return "", fail(exitFailed, "the host needs a rex for %s/%s, and this one is for %s/%s; put one built for it at %s", goos, arch, runtime.GOOS, runtime.GOARCH, other)
	}
	return other, nil
}

func serverInstallCmd(g *globals) *cobra.Command {
	var user, asJSON, pkg, yes bool
	var label, channel string
	cmd := &cobra.Command{
		Use:   "install [flags] [ssh://[USER@]HOST[:PORT]] [-- SERVER-FLAG...]",
		Short: "Put GoRex on a Linux machine over ssh, start its server there and add it to your hosts",
		RunE: func(cmd *cobra.Command, args []string) error {
			if pkg || channel != "" {
				return fail(exitFailed, "GoRex has no package or release channel to install from: it copies this rex")
			}
			w := cmd.ErrOrStderr()
			in, err := newInstaller(args, yes, w)
			if err != nil {
				return err
			}
			var serverFlags []string
			if n := cmd.ArgsLenAtDash(); n >= 0 {
				serverFlags = args[n:]
			} else if len(args) > 1 {
				return usageError{fmt.Sprintf("unexpected argument %q: give server flags after --", args[1])}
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
			start := "GODEBUG= ~/" + installDir + "/rex server start --json"
			for _, a := range serverFlags {
				start += " " + shellWord(a)
			}
			if err := in.confirm(in.shown(start)); err != nil {
				return err
			}
			out, err = in.run(start, nil)
			if err != nil {
				return err
			}
			var st struct {
				Endpoint string `json:"endpoint"`
				PID      int    `json:"pid"`
				Started  bool   `json:"started"`
			}
			if err := json.Unmarshal([]byte(out), &st); err != nil {
				return fail(exitFailed, "the server on %s said nothing GoRex reads: %s", in.r.host, strings.TrimSpace(out))
			}
			// shortcut: no systemd unit is written, so the server starts when GoRex first reaches the host, not at boot, and --user changes nothing; write gorex.service where a systemd host can test it.
			if label == "" {
				label = in.r.host
			}
			added, err := g.addSSHHost(label, in.r.dest)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(cmd.OutOrStdout(), map[string]any{
					"host": in.r.dest, "os": "linux", "arch": arch, "path": "~/" + installDir + "/rex",
					"server": st, "label": label, "added": added, "starts_at_boot": false,
				})
			}
			o := cmd.OutOrStdout()
			fmt.Fprintf(o, "Installed GoRex's rex in ~/%s on %s.\n", installDir, in.r.host)
			if st.Started {
				fmt.Fprintf(o, "Started its server at %s (pid %d).\n", st.Endpoint, st.PID)
			} else {
				fmt.Fprintf(o, "Its server was already running at %s (pid %d), and runs the rex it started with until it is stopped.\n", st.Endpoint, st.PID)
			}
			fmt.Fprintln(o, "It is started again whenever GoRex reaches the host, but not when the machine boots.")
			if added {
				fmt.Fprintf(o, "Added %s.\n", label)
			} else {
				fmt.Fprintf(o, "%s is already in your hosts.\n", in.r.dest)
			}
			fmt.Fprintf(o, "To run GoRex's rex in shells on %s that are not GoRex's, put ~/%s first on their PATH.\n", in.r.host, installDir)
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&user, "user", false, "accepted as Rex's is; GoRex's server starts when it is reached either way")
	f.BoolVar(&asJSON, "json", false, "print what the command did as JSON")
	f.BoolVar(&pkg, "package", false, "not GoRex's: it has no package")
	f.StringVar(&label, "label", "", "add the machine to your hosts as `LABEL`")
	f.Lookup("label").DefValue = "its host name"
	f.StringVar(&channel, "channel", "", "not GoRex's: it has no release channels (`NAME`)")
	f.BoolVar(&yes, "yes", false, "answer yes to every question")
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
	var user, asJSON, yes bool
	cmd := &cobra.Command{
		Use:   "uninstall [ssh://[USER@]HOST[:PORT]] [flags]",
		Short: "Stop the server rex server install started on a machine and remove GoRex's rex there",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			in, err := newInstaller(args, yes, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			script := fmt.Sprintf(`d="$HOME/%s"; [ -x "$d/rex" ] || { echo absent; exit 0; }; GODEBUG= "$d/rex" server stop >/dev/null 2>&1; rm -rf "$HOME/.local/share/gorex"; echo removed`, installDir)
			if err := in.confirm(in.shown(script)); err != nil {
				return err
			}
			out, err := in.run(script, nil)
			if err != nil {
				return err
			}
			removed := strings.TrimSpace(out) == "removed"
			if asJSON {
				return printJSON(cmd.OutOrStdout(), map[string]any{"host": in.r.dest, "removed": removed})
			}
			o := cmd.OutOrStdout()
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
	f.BoolVar(&user, "user", false, "accepted as Rex's is; it changes nothing")
	f.BoolVar(&asJSON, "json", false, "print what the command did as JSON")
	f.BoolVar(&yes, "yes", false, "answer yes to every question")
	return cmd
}
