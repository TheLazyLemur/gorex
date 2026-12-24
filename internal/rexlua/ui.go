package rexlua

import (
	"fmt"
	"math"
	"slices"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// rex.ui.input and rex.ui.pick ask the person a question in the apps'
// palettes, from the body of an action of the configuration file: the
// action's coroutine yields while the server waits for an answer, and
// resumes with it. Anywhere else in the file they fail, with a warning;
// in a script, whose CLI has no palette, they answer unsupported.

func init() {
	members["ui"] = []string{"input", "pick"}
	bodies["rex.ui.input"] = func(r *run, L *lua.LState) int { return r.prompt(L, "input") }
	bodies["rex.ui.pick"] = func(r *run, L *lua.LState) int { return r.prompt(L, "pick") }
}

// Prompt is a question rex.ui asks, as client_prompt_requested carries
// it.
type Prompt struct {
	Kind        string       `json:"kind"`
	Title       string       `json:"title"`
	Placeholder string       `json:"placeholder,omitempty"`
	Value       string       `json:"value,omitempty"`
	Confirm     string       `json:"confirm,omitempty"`
	Multiple    bool         `json:"multiple,omitempty"`
	AllowOther  bool         `json:"allow_other,omitempty"`
	Items       []PromptItem `json:"items,omitempty"`
}

// PromptItem is one of a pick prompt's choices.
type PromptItem struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Icon     string `json:"icon,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Selected bool   `json:"selected,omitempty"`
}

// Answer is how a prompt ended: with the Text or the IDs the person
// gave, else with Reason, one of cancelled, timeout, busy, no_client,
// unsupported and failed, Message saying why for failed.
type Answer struct {
	Text    *string
	IDs     []string
	Reason  string
	Message string
}

// Prompt timeouts, as a script gives them in seconds.
const (
	defaultPromptTimeout = 5 * time.Minute
	maxPromptTimeout     = time.Hour
)

// icons are the names of the pictures an item may show; an item naming
// another shows none.
var icons = []string{"document", "folder", "branch", "terminal", "code", "server", "database", "package", "globe", "link",
	"person", "tag", "clock", "star", "gear", "plus"}

// asked is a question the running action yields to ask.
type asked struct {
	prompt  Prompt
	timeout time.Duration
}

// prompt is rex.ui.input{...} and rex.ui.pick{...}: it checks the
// options, then yields the question to the action that runs, which
// resumes it with what the person answered.
func (r *run) prompt(L *lua.LState, kind string) int {
	name := "rex.ui." + kind
	p, timeout, err := promptOptions(L.Get(1), kind)
	if err != "" {
		L.RaiseError("%s: %s", name, err)
	}
	// A script has no client to ask, and says so as an answer does: no text, why, no message.
	if r.ctx == scriptLoad || r.ctx == scriptLater {
		L.Push(lua.LNil)
		L.Push(lua.LString("unsupported"))
		L.Push(lua.LNil)
		return 3
	}
	if r.base == 0 || !r.inActionBody(L) {
		msg := name + ": only the body of an action asks: not a function bound to a key, an event handler, pcall, xpcall, " +
			"rex.invoke, a coroutine of its own or a callback such as table.sort's; bind the key to an action that asks instead"
		r.warn(r.where(L), msg)
		L.Push(lua.LNil)
		L.Push(lua.LString("failed"))
		L.Push(lua.LString(msg))
		return 3
	}
	r.asked = &asked{prompt: p, timeout: timeout}
	return L.Yield()
}

// whyNoPause is why the running function cannot pause the action that
// runs, as Rex words it, "" when it can.
func (r *run) whyNoPause(L *lua.LState) string {
	switch {
	case r.depth > r.base:
		return "inside an action run by rex.invoke"
	case r.plugin != nil && L != r.thread:
		return "inside a coroutine the callback made"
	case L != r.thread:
		return "inside a coroutine the action made"
	case !r.inActionBody(L):
		return "inside pcall, a metamethod, an iterator, or a function a library function calls"
	}
	return ""
}

// whyNoWait is why the running function cannot pause a plugin's callback to
// wait for something, "" when it can: draw is why within a draw.
func (r *run) whyNoWait(L *lua.LState, draw string) string {
	switch {
	case r.ctx == pluginLoad:
		return "the file is still loading, and nothing can wait for an answer until it has. To make a call when the plugin starts, put it in rex.after(0, function() ... end)"
	case r.thread == nil:
		return draw
	}
	return r.whyNoPause(L)
}

// inActionBody reports whether the running function was called from an
// action's coroutine by Lua functions alone, so that the coroutine can
// yield to the action: a Go function on the way, such as pcall, or a
// metamethod or an iterator, could not be resumed through.
func (r *run) inActionBody(L *lua.LState) bool {
	return r.thread != nil && L == r.thread && L.CanYield()
}

// promptOptions reads rex.ui's options for a prompt of kind, or says
// what is wrong with them.
func promptOptions(v lua.LValue, kind string) (Prompt, time.Duration, string) {
	t, ok := v.(*lua.LTable)
	if !ok {
		return Prompt{}, 0, fmt.Sprintf("expected a table of options, got %s", v.Type())
	}
	p := Prompt{Kind: kind}
	for _, f := range []struct {
		name string
		to   *string
	}{{"title", &p.Title}, {"placeholder", &p.Placeholder}, {"value", &p.Value}, {"confirm", &p.Confirm}} {
		s, err := optString(t.RawGetString(f.name), f.name)
		if err != "" {
			return Prompt{}, 0, err
		}
		*f.to = s
	}
	if p.Title == "" {
		return Prompt{}, 0, "title is required"
	}
	timeout := defaultPromptTimeout
	switch n := t.RawGetString("timeout").(type) {
	case *lua.LNilType:
	case lua.LNumber:
		if !(n > 0) {
			return Prompt{}, 0, fmt.Sprintf("timeout is a number of seconds above zero, not %s", n)
		}
		timeout = time.Duration(math.Min(float64(n), maxPromptTimeout.Seconds()) * float64(time.Second))
	default:
		return Prompt{}, 0, fmt.Sprintf("timeout is a number of seconds, not %s", n.Type())
	}
	if kind == "input" {
		return p, timeout, ""
	}
	for _, f := range []struct {
		name string
		to   *bool
	}{{"multiple", &p.Multiple}, {"allow_other", &p.AllowOther}} {
		switch b := t.RawGetString(f.name).(type) {
		case *lua.LNilType:
		case lua.LBool:
			*f.to = bool(b)
		default:
			return Prompt{}, 0, fmt.Sprintf("%s is true or false, not %s", f.name, b.Type())
		}
	}
	if p.Multiple && p.AllowOther {
		return Prompt{}, 0, "allow_other and multiple cannot both be set"
	}
	items, ok := t.RawGetString("items").(*lua.LTable)
	if !ok {
		return Prompt{}, 0, fmt.Sprintf("items is a list, not %s", t.RawGetString("items").Type())
	}
	for i := 1; i <= items.Len(); i++ {
		item, err := promptItem(items.RawGetInt(i))
		if err != "" {
			return Prompt{}, 0, fmt.Sprintf("items[%d]: %s", i, err)
		}
		if slices.ContainsFunc(p.Items, func(o PromptItem) bool { return o.ID == item.ID }) {
			return Prompt{}, 0, fmt.Sprintf("items[%d]: the id %q is an earlier item's", i, item.ID)
		}
		p.Items = append(p.Items, item)
	}
	return p, timeout, ""
}

// promptItem reads one of a pick prompt's items: a string, its id and
// title, or a table.
func promptItem(v lua.LValue) (PromptItem, string) {
	switch v := v.(type) {
	case lua.LString:
		return PromptItem{ID: string(v), Title: string(v)}, ""
	case *lua.LTable:
		var it PromptItem
		for _, f := range []struct {
			name string
			to   *string
		}{{"id", &it.ID}, {"title", &it.Title}, {"subtitle", &it.Subtitle}, {"icon", &it.Icon}, {"detail", &it.Detail}} {
			s, err := optString(v.RawGetString(f.name), f.name)
			if err != "" {
				return PromptItem{}, err
			}
			*f.to = s
		}
		if it.ID == "" {
			return PromptItem{}, "id is required"
		}
		if it.Title == "" {
			it.Title = it.ID
		}
		if !slices.Contains(icons, it.Icon) {
			it.Icon = ""
		}
		it.Selected = lua.LVAsBool(v.RawGetString("selected"))
		return it, ""
	}
	return PromptItem{}, fmt.Sprintf("an item is a string or a table, not %s", v.Type())
}

// optString reads an option that is text: a string, a number as Lua
// would write it, or nothing.
func optString(v lua.LValue, name string) (string, string) {
	switch v := v.(type) {
	case *lua.LNilType:
		return "", ""
	case lua.LString:
		return string(v), ""
	case lua.LNumber:
		return v.String(), ""
	}
	return "", fmt.Sprintf("%s is a string, not %s", name, v.Type())
}

// answerValues are the three values rex.ui returns for an answer to a:
// the text, or for a pick the id chosen, the ids chosen in the items'
// order when several may be, or a table of the text typed in place of an
// item; else nil and why, and for failed what the app said.
func answerValues(L *lua.LState, a *asked, ans Answer) []lua.LValue {
	p := a.prompt
	var v lua.LValue = lua.LNil
	switch {
	case ans.Text != nil && p.Kind == "input":
		v = lua.LString(*ans.Text)
	case ans.Text != nil:
		t := L.NewTable()
		t.RawSetString("text", lua.LString(*ans.Text))
		v = t
	case ans.IDs != nil && !p.Multiple:
		v = lua.LString(ans.IDs[0])
	case ans.IDs != nil:
		t := L.NewTable()
		for _, it := range p.Items {
			if slices.Contains(ans.IDs, it.ID) {
				t.Append(lua.LString(it.ID))
			}
		}
		v = t
	case ans.Reason == "failed":
		return []lua.LValue{lua.LNil, lua.LString("failed"), lua.LString("an app could not show the prompt: " + ans.Message)}
	default:
		return []lua.LValue{lua.LNil, lua.LString(ans.Reason), lua.LNil}
	}
	return []lua.LValue{v, lua.LNil, lua.LNil}
}
