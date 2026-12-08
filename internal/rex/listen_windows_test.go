package rex

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// TestTailnetOnWindowsLikeRex checks a server's tailnet listeners on
// Windows against Rex's: through a tailscaled with a TUN device it
// listens on tailnet://, as tailscaled's named pipe names no owner it
// never needs there; through one in userspace networking it refuses, as
// elsewhere outside Linux; and it refuses tailnet-serve://, as Windows
// has no Unix socket to serve on. Each tailscaled is a fake LocalAPI on
// a named pipe whose tailnet address is 127.0.0.1, never the machine's
// own.
func TestTailnetOnWindowsLikeRex(t *testing.T) {
	// given
	// ... Rex's CLI and GoRex's, a LocalAPI of a tailscaled with a TUN device and one in userspace networking, and the listeners each server is asked for
	rexBin, err := exec.LookPath("rex")
	if err != nil {
		t.Skip("no rex on PATH")
	}
	testHome(t)
	bins := map[string]string{"Rex": rexBin, "GoRex": gorexCLIBin(t)}
	tailscaled := map[string]string{"tun": fakeTailscaled(t, true), "userspace": fakeTailscaled(t, false)}
	cases := []struct{ tailscaled, flags string }{
		{"tun", "--extra-listen tailnet://:0"},
		{"tun", "--extra-listen tailnet://127.0.0.1:0"},
		{"userspace", "--extra-listen tailnet://:0"},
		{"userspace", "--extra-listen tailnet://127.0.0.1:0"},
		{"tun", "--extra-listen tailnet-serve:///C:/rex.sock"},
		{"tun", "--extra-listen tailnet-serve:////localhost/C$/rex.sock"},
		{"tun", "--listen tailnet-serve:////localhost/C$/rex.sock"},
	}

	// when
	// ... each runs a server with each, for a few seconds at most, and what it says is wrong is kept
	got := map[string]string{}
	for name, bin := range bins {
		for _, c := range cases {
			dir := testDir(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, append([]string{"server", "run", "--listen", "npipe:////./pipe/" + filepath.Base(dir), "--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", filepath.Join(dir, "init.lua"), "--tailscaled-socket", tailscaled[c.tailscaled]}, strings.Fields(c.flags)...)...)
			for _, kv := range os.Environ() {
				if !strings.HasPrefix(kv, "REX_") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			out, err := cmd.CombinedOutput()
			errs := regexp.MustCompile(`(?m)^Error: .*$`).FindAllString(strings.ReplaceAll(string(out), "GoRex", "Rex"), -1)
			got[name] += fmt.Sprintf("%s %s: %v, still running %t, %q\n", c.tailscaled, c.flags, err, ctx.Err() != nil, errs)
		}
	}

	// then
	// ... GoRex's listens or refuses each as Rex's does
	if got["GoRex"] != got["Rex"] {
		t.Errorf("GoRex's server:\n%s\nRex's:\n%s", got["GoRex"], got["Rex"])
	}
}

// fakeTailscaled serves a LocalAPI on a named pipe of its own, answering
// every request with the status of a tailscaled whose tailnet address is
// 127.0.0.1, with a TUN device or in userspace networking.
func fakeTailscaled(t *testing.T, tun bool) string {
	pipe := `\\.\pipe\` + filepath.Base(testDir(t))
	ln, err := winio.ListenPipe(pipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Version":"1.80.0","TUN":%t,"BackendState":"Running","TailscaleIPs":["127.0.0.1"],"Self":{"ID":"n1","HostName":"h","DNSName":"h.gorex-test.ts.net.","UserID":1,"TailscaleIPs":["127.0.0.1"],"Online":true}}`, tun)
	}))
	return pipe
}

// TestElevatedPipeAdmitsElevatedAlone checks that a server with
// administrator rights, as one started from a terminal opened with Run as
// administrator is, refuses its user's programs without them: GoRex's
// CLI, run as the same account at Medium integrity, cannot connect and
// says why, as Rex's does, where with the rights it connects.
func TestElevatedPipeAdmitsElevatedAlone(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("the test runs without administrator rights, so its server has none to guard")
	}
	// given
	// ... a server with the test's administrator rights, and GoRex's CLI to run at Medium integrity
	dir := testDir(t)
	c, _ := serveAt(t, dir)
	defer c.Shutdown()
	sock := socketIn(dir)
	lowered := guardedCmd(t, gorexCLIBin(t), sock, nil, "ls")
	lowered.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(mediumToken(t))}
	var said bytes.Buffer
	lowered.Stderr = &said

	// when
	// ... the CLI lists the sessions at Medium integrity, then with the rights
	err := lowered.Run()
	_, _, elevatedErr := gorexCLI(t, sock, nil, "", "ls")

	// then
	// ... only the CLI with the rights connects
	if err == nil || !strings.Contains(said.String(), "permission denied connecting to the Rex server at "+sock+". It most likely runs with administrator rights") || elevatedErr != nil {
		t.Errorf("at Medium integrity: %v, %q; with the rights: %v", err, said.String(), elevatedErr)
	}
}

// TestServerStartDropsAdminRights checks that server start, from a
// terminal opened with Run as administrator, starts a server without
// those rights, as Rex's does: its process is not elevated and runs at
// Medium integrity, the CLI at Medium integrity reaches it, and server
// start --elevated then refuses, as a server without them runs.
func TestServerStartDropsAdminRights(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("the test runs without administrator rights, so it has none to drop")
	}
	// given
	// ... GoRex's CLI, and Rex's when there is one, each with a pipe and state directory of its own
	bins := map[string]string{"GoRex": gorexCLIBin(t)}
	if rexBin, err := exec.LookPath("rex"); err == nil {
		bins["Rex"] = rexBin
	}
	want := "elevated false, integrity 0x2000, ls at Medium <nil>, --elevated refused true"

	// when
	// ... each starts a server, its process's token is read, it lists the sessions at Medium integrity, and asks to start one --elevated
	got := map[string]string{}
	for name, bin := range bins {
		dir := testDir(t)
		sock := socketIn(dir)
		start := guardedCmd(t, bin, sock, nil, "server", "start", "--json", "--state-dir", filepath.Join(dir, "st"))
		out, err := start.CombinedOutput()
		if err != nil {
			t.Fatalf("%s's server start: %v\n%s", name, err, out)
		}
		t.Cleanup(func() { guardedCmd(t, bin, sock, nil, "server", "stop").Run() })
		var st struct {
			PID int `json:"pid"`
		}
		json.Unmarshal(out, &st)
		elevated, integrity := processRights(t, st.PID)
		lowered := guardedCmd(t, bin, sock, nil, "ls")
		lowered.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(mediumToken(t))}
		lsErr := lowered.Run()
		var said bytes.Buffer
		again := guardedCmd(t, bin, sock, nil, "server", "start", "--elevated")
		again.Stderr = &said
		refused := again.Run() != nil && strings.Contains(said.String(), "a Rex server without administrator rights already runs at "+sock+". Stop it with rex server stop, then try again")
		got[name] = fmt.Sprintf("elevated %t, integrity %#x, ls at Medium %v, --elevated refused %t", elevated, integrity, lsErr, refused)
	}

	// then
	// ... each server runs without the rights, reachable at Medium integrity
	for name, g := range got {
		if g != want {
			t.Errorf("%s: %s\nwant %s", name, g, want)
		}
	}
}

// processRights reports whether process pid is elevated, and the
// relative ID of its integrity level: 0x2000 for Medium, 0x3000 High.
func processRights(t *testing.T, pid int) (elevated bool, integrity uint32) {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("opening process %d: %v", pid, err)
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	b, err := tokenInfo(tok, windows.TokenIntegrityLevel)
	if err != nil {
		t.Fatal(err)
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid
	return tok.IsElevated(), sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
}

// mediumToken is a primary token of the test's own account at Medium
// integrity, as a program started without administrator rights has.
func mediumToken(t *testing.T) windows.Token {
	t.Helper()
	var self, tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &self); err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tok.Close() })
	sid, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(tok, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestPipeNameWidth checks that a server's pipe is named with eight hex
// digits even when its directory's hash has fewer, so that every pipe's
// name is as long as the next, in the CLI's aligned columns too.
func TestPipeNameWidth(t *testing.T) {
	// given
	// ... a directory whose hash, 0xda0d5e1, has seven digits
	dir := `C:\gorex\10`

	// when
	// ... its pipe is named
	pipe := socketIn(dir)

	// then
	// ... the digits are padded to eight
	if pipe != `\\.\pipe\gorex-0da0d5e1` {
		t.Errorf("pipe %s", pipe)
	}
}

// TestParsePipeListen checks the named pipes ParseListen takes and
// refuses on Windows, in the words Rex 1.0.2's server run used for each
// as an --extra-listen there: npipe:////./pipe/<name>, its scheme and
// pipe in any case, or \\.\pipe\<name>, each named back in the first
// form; and a unix:// socket, whose path Windows never counts absolute.
func TestParsePipeListen(t *testing.T) {
	// given
	// ... endpoints, and what Rex made of each, as the Listen parsed and
	// the error
	cases := []struct{ endpoint, want string }{
		{"npipe:////./pipe/p28", `{npipe:////./pipe/p28 npipe \\.\pipe\p28}<nil>`},
		{"NPIPE:////./PIPE/p28", `{npipe:////./pipe/p28 npipe \\.\pipe\p28}<nil>`},
		{`\\.\pipe\p28`, `{npipe:////./pipe/p28 npipe \\.\pipe\p28}<nil>`},
		{"npipe://", `{  }named pipe endpoint "npipe://" must use npipe:////./pipe/<name> or \\.\pipe\<name>`},
		{"npipe:////host/pipe/x", `{  }named pipe endpoint "npipe:////host/pipe/x" must use npipe:////./pipe/<name> or \\.\pipe\<name>`},
		{"npipe:///C:/x", `{  }named pipe endpoint "npipe:///C:/x" must use npipe:////./pipe/<name> or \\.\pipe\<name>`},
		{"npipe:////./pipe/", `{  }named pipe endpoint "npipe:////./pipe/" requires a non-empty name without separators`},
		{"npipe:////./pipe/a/b", `{  }named pipe endpoint "npipe:////./pipe/a/b" requires a non-empty name without separators`},
		{`npipe:////./pipe/a\b`, `{  }named pipe endpoint "npipe:////./pipe/a\\b" requires a non-empty name without separators`},
		{"npipe://./pipe/x", `{  }named pipe endpoint "npipe://./pipe/x" must not include a host, user information, a query, or a fragment`},
		{"npipe://u@/x", `{  }named pipe endpoint "npipe://u@/x" must not include a host, user information, a query, or a fragment`},
		{"npipe:////./pipe/p28?x", `{  }named pipe endpoint "npipe:////./pipe/p28?x" must not include a host, user information, a query, or a fragment`},
		{"unix:///x.sock", `{  }Unix server endpoint "unix:///x.sock" must contain an absolute path`},
		{"unix:///C:/x.sock", `{  }Unix server endpoint "unix:///C:/x.sock" must contain an absolute path`},
	}

	// when
	// ... each is parsed
	var got []string
	for _, c := range cases {
		l, err := ParseListen(c.endpoint)
		got = append(got, fmt.Sprint(l)+fmt.Sprint(err))
	}

	// then
	// ... each is taken or refused as Rex's was
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: got %s, want %s", c.endpoint, got[i], c.want)
		}
	}
}
