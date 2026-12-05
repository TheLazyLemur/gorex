package main

import (
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
)

// linkQuestion is what a pane asks before a link opens another app, as
// Links That Open Apps' Ask First has it.
type linkQuestion struct {
	url  string
	open bool
}

// webSchemes are the links that open in the browser, or the system's own
// handlers, rather than another app.
// shortcut: Rex's list of schemes that open no other app is
// unpublished; widen it if Rex asks about fewer.
var webSchemes = []string{"http", "https", "mailto", "file", "ftp"}

// linkScheme is a link's scheme, in lower case.
func linkScheme(url string) string {
	s, _, _ := strings.Cut(url, ":")
	return strings.ToLower(s)
}

// openLink opens a link Command+clicked in a pane: one that opens another
// app as Links That Open Apps says, asking first by default unless its
// scheme is trusted.
func (a *App) openLink(url string) {
	scheme := linkScheme(url)
	switch {
	case slices.Contains(webSchemes, scheme), prefs.LinkApps == "always", slices.Contains(prefs.TrustedLinks, scheme):
		a.services.OpenURL(url)
	case prefs.LinkApps == "never":
		a.say("Link not opened", "Links That Open Apps is set to Never Open.")
	default:
		a.linkAsk = &linkQuestion{url: url, open: true}
	}
}

// linkAlert asks before a link opens another app: Open opens it, Always
// Open trusts its scheme too, Cancel or Escape leaves it.
func (a *App) linkAlert(c *ui.Context) {
	q := a.linkAsk
	if q == nil {
		return
	}
	switch ui.AlertDialog(c, &q.open, "Open a link to another app?", q.url, "Cancel", "Always Open", "Open") {
	case 1:
		prefs.TrustedLinks = append(prefs.TrustedLinks, linkScheme(q.url))
		saveSettings()
		a.services.OpenURL(q.url)
	case 2:
		a.services.OpenURL(q.url)
	}
	if !q.open {
		a.linkAsk = nil
	}
}

// trustedLinks lists the schemes Always Open trusted, each with a button
// that removes it.
func (w *settingsWindow) trustedLinks(c *ui.Context, k *colors) {
	ui.Column(c).Gap(6).AlignItems(ui.End).Children(func() {
		if len(prefs.TrustedLinks) == 0 {
			ui.Text(c, "No trusted links").FontSize(12.5).TextColor(k.textMuted)
		}
		for _, s := range slices.Clone(prefs.TrustedLinks) {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, s+"://").FontSize(12.5).TextColor(k.textMuted)
				if ui.Button(c, "Remove").Label("Remove " + s).Clicked() {
					prefs.TrustedLinks = slices.DeleteFunc(prefs.TrustedLinks, func(x string) bool { return x == s })
					saveSettings()
				}
			})
		}
	})
}
