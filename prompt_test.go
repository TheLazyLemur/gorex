package main

import (
	"context"
	"testing"

	"gorex/internal/rex"

	"github.com/egoist/mygo/ui"
)

// promptConfig defines a pick action as the user's own configuration
// file does, and one that asks for a line of text.
const promptConfig = `
rex.action{
  name  = "pick",
  title = "Pick from a List",
  args  = { title = "string", items = "array" },
  run   = function(ctx, args)
    local choice, why = rex.ui.pick{ title = args.title, items = args.items }
    if choice == nil then error(why or "cancelled", 0) end
    return choice
  end,
}
rex.action{
  name = "branch", title = "New Branch",
  run = function()
    local name, why = rex.ui.input{ title = "Branch name", placeholder = "feature/…" }
    return name or why
  end,
}
rex.action{
  name = "stage", title = "Stage Files",
  run = function()
    local ids = rex.ui.pick{ title = "Stage", confirm = "Stage", multiple = true,
      items = { { id = "a.go", title = "a.go", icon = "document", detail = "M", selected = true }, "b.go", "c.go" } }
    return table.concat(ids, ",")
  end,
}
`

// askFromCLI runs a configuration file action as the rex command line
// does, which the apps answer, and returns its result or why it failed.
func askFromCLI(t *testing.T, action string, args map[string]any) <-chan string {
	t.Helper()
	cli, err := rex.DialCLIForApp(context.Background(), rex.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	out := make(chan string, 1)
	go func() {
		var res struct {
			Result string `json:"result"`
		}
		err := cli.Call("client.action", map[string]any{"action": action, "args": args}, &res)
		if err != nil {
			res.Result = err.Error()
		}
		out <- res.Result
	}()
	return out
}

// TestPalettePicks checks that the palette shows the items rex.ui.pick
// asks to choose from, and that choosing one answers with it.
func TestPalettePicks(t *testing.T) {
	// given
	// ... an app, and the configuration file's pick action asked from the command line
	a, tt := newConfiguredApp(t, func(string) string { return promptConfig })
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })
	got := askFromCLI(t, "pick", map[string]any{"title": "Colour", "items": []string{"red", "blue"}})
	waitFor(t, tt, "the question", func() bool { return a.paletteOpen && a.paletteFor == palettePrompt })
	header := a.promptHeader()

	// when
	// ... the person chooses the second item
	items := a.paletteItems()
	a.paletteOpen = false
	items[1].run()

	// then
	// ... the palette listed both under the question, and the action returned the one chosen
	if titles := []string{items[0].title, items[1].title}; len(items) != 2 || titles[0] != "red" || titles[1] != "blue" ||
		header != "Colour · Pick from a List" || <-got != "blue" {
		t.Errorf("header %q, items %+v", header, items)
	}
}

// TestPalettePicksSeveral checks that, where several items may be chosen,
// the palette's items are picked and put back, the ones that start out
// chosen chosen, and its first row answers with those chosen.
func TestPalettePicksSeveral(t *testing.T) {
	// given
	// ... an app showing the question of an action that stages files, a.go chosen to begin with
	a, tt := newConfiguredApp(t, func(string) string { return promptConfig })
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })
	got := askFromCLI(t, "stage", nil)
	waitFor(t, tt, "the question", func() bool { return a.paletteOpen && a.paletteFor == palettePrompt })

	// when
	// ... c.go, then a.go, are picked, and the first row chosen
	choose := func(title string) {
		for _, it := range a.paletteItems() {
			if it.title == title {
				a.paletteOpen = false
				it.run()
			}
		}
	}
	choose("c.go")
	choose("a.go")
	choose("c.go")
	choose("b.go")
	confirm := a.paletteItems()[0]
	choose("Stage")

	// then
	// ... the first row said how many were chosen, and the action had them in the items' order
	if result := <-got; confirm.detail != "1 chosen" || result != "b.go" {
		t.Errorf("confirm %+v, result %q", confirm, result)
	}
}

// TestPaletteTakesText checks that the palette asks for the line of text
// rex.ui.input asks for, under its title, and answers with what is typed.
func TestPaletteTakesText(t *testing.T) {
	// given
	// ... an app, and an action that asks for a branch name asked from the command line
	a, tt := newConfiguredApp(t, func(string) string { return promptConfig })
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })
	got := askFromCLI(t, "branch", nil)
	waitFor(t, tt, "the question", func() bool { return a.paletteOpen && a.paletteFor == palettePrompt })
	header := a.promptHeader()

	// when
	// ... a name is typed in the palette and Return pressed
	tt.Frame()
	tt.Type("feature/prompts")
	tt.Key(0, ui.KeyEnter)
	tt.Frame()

	// then
	// ... the palette named the question and its action, closed, and the action had the name
	if header != "Branch name · New Branch" || a.paletteOpen || <-got != "feature/prompts" {
		t.Errorf("header %q, palette open %v", header, a.paletteOpen)
	}
}

// TestPaletteCancels checks that closing the palette on a question
// cancels it.
func TestPaletteCancels(t *testing.T) {
	// given
	// ... an app showing the question of an action asked from the command line
	a, tt := newConfiguredApp(t, func(string) string { return promptConfig })
	waitFor(t, tt, "the keymap", func() bool { return a.bound != nil && len(a.tabs) == 1 })
	got := askFromCLI(t, "branch", nil)
	waitFor(t, tt, "the question", func() bool { return a.paletteOpen && a.paletteFor == palettePrompt })

	// when
	// ... the person presses Escape
	tt.Frame()
	tt.Key(0, ui.KeyEscape)
	tt.Frame()

	// then
	// ... the action heard the question was cancelled
	if result := <-got; a.paletteOpen || result != "cancelled" {
		t.Errorf("palette open %v, result %q", a.paletteOpen, result)
	}
}
