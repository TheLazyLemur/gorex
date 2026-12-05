package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"gorex/internal/rex"
)

// TestCopyVersionInfo checks that Copy Version Info copies the app's
// version and the server's, and says so.
func TestCopyVersionInfo(t *testing.T) {
	// given
	// ... the app on its server
	a, tt := newTestApp(t)

	// when
	// ... Copy Version Info runs
	run(a, "client.version.copy", nil)

	// then
	// ... both versions are on the clipboard, and a notice says it copied them
	got := tt.Clipboard()
	if !strings.HasPrefix(got, "GoRex "+rex.Version+" (") || !strings.Contains(got, "\nGoRex Server "+rex.Version+" (") || a.notice == nil || a.notice.title != "Copied version info" {
		t.Errorf("copied %q, notice %+v", got, a.notice)
	}
}

// TestCopyDebugInfo checks that Copy Debug Info copies a report naming
// the server's process, where it listens, its clients and the app's
// windows.
func TestCopyDebugInfo(t *testing.T) {
	// given
	// ... the app on its server, its window showing a session
	a, tt := newTestApp(t)

	// when
	// ... Copy Debug Info runs
	run(a, "client.debug.copy", nil)

	// then
	// ... the report names the server's process, its socket, the app as a client and the window's session
	got := tt.Clipboard()
	for _, want := range []string{fmt.Sprintf("PID %d,", os.Getpid()), "listening on " + rex.Endpoint(rex.SocketPath()), "app GoRex " + rex.Version, a.session + ": 1 tabs"} {
		if !strings.Contains(got, want) {
			t.Errorf("the report lacks %q:\n%s", want, got)
		}
	}
}

// TestRestartServer checks that after Restart Server the window shows
// its session again on the new server's connection, its tab back and its
// shell running, with no error.
func TestRestartServer(t *testing.T) {
	// given
	// ... the app on its server, its tab named kept, and a restart that starts this test's server again
	a, tt := newTestApp(t)
	session := a.session
	a.setTabName(a.tab(), "kept")
	var next *rex.Client
	a.restart = func(c *rex.Client, _ int) (*rex.Client, error) {
		c.Shutdown()
		// The server stopping holds its lock until it has saved.
		go func() {
			for err := serve(); err != nil && strings.Contains(err.Error(), "already runs"); err = serve() {
				time.Sleep(20 * time.Millisecond)
			}
		}()
		next = dial(t)
		return next, nil
	}
	t.Cleanup(func() { next.Shutdown() })

	// when
	// ... Restart Server runs, past its question
	a.restartServer()
	tt.Frame()

	// then
	// ... the window shows the same session on the new connection, its tab kept and a shell at its prompt
	if a.client != next || a.session != session || len(a.tabs) != 1 || a.tabs[0].Name != "kept" || a.err != "" {
		t.Fatalf("client new %v, session %s (was %s), tabs %d, err %q", a.client == next, a.session, session, len(a.tabs), a.err)
	}
	p := a.tab().Focus
	waitFor(t, tt, "the shell after the restart", func() bool { return p.term != nil && strings.Contains(p.term.Text(), testShell.prompt) })
}

// TestDiagnostics checks that Rex Diagnostics shows the server's report,
// and calls a method typed in it, showing the answer.
func TestDiagnostics(t *testing.T) {
	// given
	// ... Rex Diagnostics open on the app's server
	a, _ := newTestApp(t)
	run(a, "client.diagnostics", nil)
	dt := ui.NewTester(a.diag.view, 720, 640)
	waitFor(t, dt, "the server's report", func() bool { return shows(dt, fmt.Sprintf("PID %d,", os.Getpid())) })

	// when
	// ... session.list is typed as the method, and Send is clicked
	a.diag.method = "session.list"
	dt.Frame()
	if err := dt.Click("Send"); err != nil {
		t.Fatal(err)
	}

	// then
	// ... the answer lists the window's session
	waitFor(t, dt, "the answer", func() bool { return shows(dt, `"session_id": "`+a.session+`"`) })
}
