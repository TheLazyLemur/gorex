package main

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/egoist/mygo"

	"gorex/internal/rex"
)

// macOS reaches the app from outside it: AppleScript, through the
// dictionary resources/darwin/GoRex.sdef with Rex's terms and codes;
// Finder's and the Services menu's New GoRex Tab and Session at Folder
// (mygo.json's NSServices, Rex's messages); folders opened with the app;
// and gorex://settings links. MyGo leaves each out on other systems.

// The classes of the dictionary, and the application's keys that list
// their objects, as the dictionary's cocoa elements name them.
const (
	scriptSession = "RexScriptSession"
	scriptHost    = "RexScriptHost"
	scriptAction  = "RexScriptAction"
	// localHost is this machine's ID among the hosts, which hosts.list
	// does not list. Rex's is unpublished.
	localHost = "local"
)

// handleSystem has the app answer what macOS sends it from outside.
func (s *shared) handleSystem() {
	mygo.App.SetScripting(mygo.Scripting{
		Classes:  map[string]string{scriptSession: "scriptSessions", scriptHost: "scriptHosts", scriptAction: "scriptActions"},
		Commands: []string{"RexRunCommandScriptCommand", "RexNewSessionScriptCommand", "RexShowScriptCommand", "RexPerformScriptCommand"},
		Keys:     []string{"scriptSessions", "scriptHosts", "scriptActions", "scriptCurrentSession"},
		Value:    s.scriptValue,
		Command:  s.scriptCommand,
	})
	mygo.App.HandleService("newTabAtFolder", func(dirs []string) error { return s.openFolders(dirs, false) })
	mygo.App.HandleService("newSessionAtFolder", func(dirs []string) error { return s.openFolders(dirs, true) })
	mygo.App.OnOpenFile(func(path string) {
		if err := s.openFolders([]string{path}, false); err != nil {
			log.Print(err)
		}
	})
	mygo.App.OnOpenURL(s.openAppLink)
}

// frontWindow is the window what comes from outside acts in, the app's
// windows opening first when none is open.
func (s *shared) frontWindow() (*App, error) {
	if a := s.front(); a != nil {
		return a, nil
	}
	s.open()
	if a := s.front(); a != nil {
		return a, nil
	}
	return nil, errors.New("GoRex could not open a window")
}

// openFolders opens a tab at each folder, a file's folder for a file,
// in the front window's session, or each in a new session it shows.
func (s *shared) openFolders(paths []string, sessions bool) error {
	a, err := s.frontWindow()
	if err != nil {
		return err
	}
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			p = filepath.Dir(p)
		}
		if sessions {
			id, err := a.createSessionAt("", p, "")
			if err != nil {
				return err
			}
			a.goToSession(id)
		} else if a.newTab(p) == nil {
			return fmt.Errorf("GoRex could not open a tab at %s: %s", p, a.err)
		}
	}
	a.bringForward()
	return nil
}

// bringForward brings the app to the front, at the window that shows the
// window's session.
func (a *App) bringForward() {
	w := a
	if o := a.shownIn(a.session); o != nil {
		w = o
	}
	if w.win != nil {
		w.win.Focus()
	}
	w.update(func() {})
}

// createSessionAt makes a session named name, "" for the server to choose,
// with a tab at dir that runs line, a command line typed into its shell,
// "" for none.
func (a *App) createSessionAt(name, dir, line string) (string, error) {
	params := map[string]any{"initial_windows": []any{map[string]any{"layout": shellRunning(dir, line)}}}
	if name != "" {
		params["label"] = name
	}
	var out struct {
		ID string `json:"session_id"`
	}
	err := a.client.Call("session.create", params, &out)
	return out.ID, err
}

// shellRunning is a tab's shell at dir, typing line into it, as Rex runs
// a script's command line in the host's shell, the tab staying when it
// ends (inferred: Rex's way of running it is unpublished).
func shellRunning(dir, line string) *rex.LayoutNode {
	l := shell(dir, 0, 0)
	if line != "" {
		l.Block.Options.InitialInput = line + "\n"
	}
	return l
}

// scriptSessions are the sessions of the hosts the app is connected to.
func (s *shared) scriptSessions() []sessionInfo {
	if s.listening && s.world != nil {
		return (&App{shared: s}).worldSessions()
	}
	var list struct {
		Sessions []sessionInfo `json:"sessions"`
	}
	if err := ownServer(func(c *rex.Client) error { return c.Call("session.list", map[string]any{}, &list) }); err != nil {
		log.Printf("AppleScript: session.list: %v", err)
	}
	return list.Sessions
}

// scriptHosts are this machine and the hosts the server keeps.
func (s *shared) scriptHosts() []hostEntry {
	var out struct {
		Hosts []hostEntry `json:"hosts"`
	}
	if err := ownServer(func(c *rex.Client) error { return c.Call("hosts.list", map[string]any{}, &out) }); err != nil {
		log.Printf("AppleScript: hosts.list: %v", err)
	}
	return append([]hostEntry{{ID: localHost, Label: thisMachine()}}, out.Hosts...)
}

// scriptAction is an action perform runs: an app's action that takes no
// arguments, or one of the server's, the configuration file's among them.
type scriptActionInfo struct{ name, title, group string }

func (s *shared) scriptActions() []scriptActionInfo {
	var list []scriptActionInfo
	for _, act := range actions {
		if act.args == nil || act.bare {
			list = append(list, scriptActionInfo{act.name, act.title, act.group})
		}
	}
	for _, sa := range s.serverActions {
		if sa.Args == nil && sa.Title != "" {
			list = append(list, scriptActionInfo{sa.Name, sa.Title, sa.Category})
		}
	}
	return list
}

// scriptValue answers a script's question about an object, or about the
// application when obj is nil.
func (s *shared) scriptValue(obj *mygo.ScriptObject, key string) any {
	if obj == nil {
		var out []mygo.ScriptObject
		switch key {
		case "scriptSessions":
			for _, ss := range s.scriptSessions() {
				out = append(out, mygo.ScriptObject{Class: scriptSession, ID: ss.ID})
			}
		case "scriptHosts":
			for _, h := range s.scriptHosts() {
				out = append(out, mygo.ScriptObject{Class: scriptHost, ID: h.ID})
			}
		case "scriptActions":
			for _, act := range s.scriptActions() {
				out = append(out, mygo.ScriptObject{Class: scriptAction, ID: act.name})
			}
		case "scriptCurrentSession":
			if a := s.front(); a != nil && a.session != "" {
				return mygo.ScriptObject{Class: scriptSession, ID: a.session}
			}
			return nil
		}
		return out
	}
	switch obj.Class {
	case scriptSession:
		i := slices.IndexFunc(s.scriptSessions(), func(ss sessionInfo) bool { return ss.ID == obj.ID })
		switch key {
		case "uniqueID":
			return obj.ID
		case "name":
			if i >= 0 {
				return s.scriptSessions()[i].Label
			}
		case "hostName":
			if i >= 0 && s.scriptSessions()[i].host != nil {
				return s.scriptSessions()[i].host.hostName()
			}
			return thisMachine()
		case "isRemote":
			return i >= 0 && s.scriptSessions()[i].host != nil && s.scriptSessions()[i].host.remote != nil
		}
	case scriptHost:
		hosts := s.scriptHosts()
		i := slices.IndexFunc(hosts, func(h hostEntry) bool { return h.ID == obj.ID })
		switch {
		case key == "uniqueID":
			return obj.ID
		case i < 0:
		case key == "name":
			return hosts[i].Label
		case key == "isConnected":
			h := hosts[i]
			if h.ID == localHost {
				h.ID = ""
			}
			return s.listening && s.connected(h)
		}
	case scriptAction:
		list := s.scriptActions()
		i := slices.IndexFunc(list, func(act scriptActionInfo) bool { return act.name == obj.ID })
		switch {
		case key == "uniqueID":
			return obj.ID
		case i < 0:
		case key == "name":
			return list[i].title
		case key == "category":
			return list[i].group
		case key == "summary":
			// GoRex's actions have no sentences of their own yet.
			return ""
		}
	}
	return nil
}

// scriptError is an error a script sees with an AppleScript error
// number.
type scriptError struct {
	code int
	msg  string
}

func (e scriptError) Error() string          { return e.msg }
func (e scriptError) ScriptErrorNumber() int { return e.code }

// errAENoSuchObject is AppleScript's error for an object that is not there.
const errAENoSuchObject = -1728

// scriptCommand performs a script's command, as Rex's dictionary
// describes them.
func (s *shared) scriptCommand(c mygo.ScriptCommand, done func(any, error)) {
	a, err := s.frontWindow()
	if err != nil {
		done(nil, err)
		return
	}
	switch c.Name {
	case "run command":
		line, _ := c.Direct.(string)
		id := a.session
		if in := c.Args["session"]; in != nil {
			if id, err = s.sessionOf(in); err != nil {
				done(nil, err)
				return
			}
		}
		dir := scriptFolder(c.Args["folder"])
		if dir == "" {
			dir = a.currentDir()
		}
		var tab struct {
			WindowID string `json:"window_id"`
		}
		if id == "" {
			id, err = a.createSessionAt("", dir, line)
		} else {
			err = a.client.Call("session.new_window", map[string]any{"session_id": id, "layout": shellRunning(dir, line)}, &tab)
		}
		if err != nil {
			done(nil, err)
			return
		}
		a.goToSession(id)
		w := a
		if o := a.shownIn(id); o != nil {
			w = o
		}
		w.update(func() {
			w.sync()
			if i := slices.IndexFunc(w.tabs, func(t *Tab) bool { return t.WID == tab.WindowID }); i >= 0 {
				w.selectTab(i)
			}
		})
		a.bringForward()
		done(mygo.ScriptObject{Class: scriptSession, ID: id}, nil)
	case "new session":
		if h := c.Args["host"]; h != nil {
			hc := s.scriptConn(h)
			if hc == nil {
				done(nil, scriptError{errAENoSuchObject, "GoRex makes sessions only on a host it is connected to"})
				return
			}
			a.useHost(hc)
		}
		name, _ := c.Args["name"].(string)
		line, _ := c.Args["command"].(string)
		id, err := a.createSessionAt(name, scriptFolder(c.Args["folder"]), line)
		if err != nil {
			done(nil, err)
			return
		}
		a.goToSession(id)
		a.bringForward()
		done(mygo.ScriptObject{Class: scriptSession, ID: id}, nil)
	case "show":
		id, err := s.sessionOf(first(c.Direct))
		if err != nil {
			done(nil, err)
			return
		}
		a.goToSession(id)
		a.bringForward()
		done(nil, nil)
	case "perform":
		var names []string
		for _, in := range all(c.Direct) {
			name, err := s.actionOf(in)
			if err != nil {
				done(nil, err)
				return
			}
			names = append(names, name)
		}
		a.performAll(names, done)
	default:
		done(nil, fmt.Errorf("GoRex does not know the command %q", c.Name))
	}
}

// performAll runs actions in the window one after another, then calls
// done.
func (a *App) performAll(names []string, done func(any, error)) {
	if len(names) == 0 {
		a.update(func() {})
		done(nil, nil)
		return
	}
	a.runActionThen(names[0], nil, "applescript", func(err error) {
		if err != nil {
			done(nil, err)
			return
		}
		a.performAll(names[1:], done)
	})
}

// all are a direct parameter's values: each of a list's, or it alone.
func all(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return []any{v}
}

// first is a direct parameter's first value.
func first(v any) any {
	if l := all(v); len(l) > 0 {
		return l[0]
	}
	return nil
}

// sessionOf is the session a script names: a session, or its ID or name.
func (s *shared) sessionOf(v any) (string, error) {
	if o, ok := v.(mygo.ScriptObject); ok {
		v = o.ID
	}
	name, _ := v.(string)
	for _, ss := range s.scriptSessions() {
		if ss.ID == name {
			return ss.ID, nil
		}
	}
	for _, ss := range s.scriptSessions() {
		if ss.Label == name {
			return ss.ID, nil
		}
	}
	return "", scriptError{errAENoSuchObject, fmt.Sprintf("GoRex has no session %q", name)}
}

// actionOf is the action a script names: an action, or its name or title.
func (s *shared) actionOf(v any) (string, error) {
	if o, ok := v.(mygo.ScriptObject); ok {
		v = o.ID
	}
	name, _ := v.(string)
	for _, act := range s.scriptActions() {
		if act.name == name || strings.EqualFold(act.title, name) {
			return act.name, nil
		}
	}
	return "", scriptError{errAENoSuchObject, fmt.Sprintf("GoRex has no action %q", name)}
}

// scriptConn is the connection to a script's host, a host or its ID or
// name, nil when the app is not connected to it.
func (s *shared) scriptConn(v any) *hostConn {
	if o, ok := v.(mygo.ScriptObject); ok {
		v = o.ID
	}
	name, _ := v.(string)
	for _, h := range s.scriptHosts() {
		if h.ID == name || h.Label == name {
			if h.ID == localHost {
				h.ID = ""
			}
			if c := s.connOf(h.ID); c != nil && c.client != nil {
				return c
			}
		}
	}
	return nil
}

// scriptFolder is a script's folder, a path with ~ for the home folder,
// "" for none.
func scriptFolder(v any) string {
	dir, _ := v.(string)
	if rest, ok := strings.CutPrefix(dir, "~"); ok && (rest == "" || rest[0] == '/') {
		home, _ := os.UserHomeDir()
		dir = home + rest
	}
	return dir
}

// openAppLink opens a link to the app: gorex://settings, then a page, a
// group of settings or a setting, as Rex's rex://settings/terminal/cursor
// does, the link's settings marked.
func (s *shared) openAppLink(link string) {
	u, err := url.Parse(link)
	if err != nil || u.Host != "settings" {
		log.Printf("GoRex does not open the link %s", link)
		return
	}
	a, err := s.frontWindow()
	if err != nil {
		log.Print(err)
		return
	}
	a.showSettings()
	if w := s.settings; w != nil {
		w.update(func() { w.goTo(strings.Trim(u.Path, "/")) })
		if w.win != nil {
			w.win.Focus()
		}
	}
}
