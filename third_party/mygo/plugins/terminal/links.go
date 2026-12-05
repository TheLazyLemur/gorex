package terminal

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// urlPattern finds the URLs programs print as text, which a Command+click
// opens as it does hyperlinks: a scheme and ://, as https:// or ssh://,
// or one written without, as mailto:, tel:, magnet: and news:. Invisible
// characters end one.
var urlPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>` + "`" + `\x00-\x1f\p{Cf}]+|(?:mailto|tel|magnet|news):[^\s"'<>` + "`" + `\x00-\x1f\p{Cf}]+`)

// urlAt returns the URL of text, a row whose runes are in columns cols, at
// column col, or "". A web address without a host is none.
func urlAt(text []rune, cols []int, col int) string {
	s := string(text)
	for _, m := range urlPattern.FindAllStringIndex(s, -1) {
		u := trimURL(s[m[0]:m[1]])
		start := len([]rune(s[:m[0]]))
		end := start + len([]rune(u))
		if start < len(cols) && cols[start] <= col && col <= cols[end-1] {
			if p, err := url.Parse(u); err == nil && slices.Contains([]string{"http", "https", "ftp"}, p.Scheme) && p.Host == "" {
				return ""
			}
			return u
		}
	}
	return ""
}

// trimURL trims what likely ends the sentence around a URL rather than the
// URL: punctuation, and closing brackets that the URL did not open.
func trimURL(u string) string {
	for len(u) > 0 {
		switch last := u[len(u)-1]; last {
		case '.', ',', ';', ':', '!', '?':
			u = u[:len(u)-1]
			continue
		case ')', ']', '}':
			open := map[byte]string{')': "(", ']': "[", '}': "{"}[last]
			if strings.Count(u, open) < strings.Count(u, string(last)) {
				u = u[:len(u)-1]
				continue
			}
		}
		return u
	}
	return u
}

// Path is text a program printed that may name a file, as a
// Command+click finds it: the path, and the line and column it ends in,
// as path:12:3 or path#L12C3 give them, 0 when it gives none.
type Path struct {
	Path         string
	Line, Column int
}

// noPathCommands are programs whose arguments name images, containers,
// pods and hosts rather than files, which a row running one leaves
// unlinked.
var noPathCommands = []string{"docker", "podman", "kubectl", "telnet"}

// maxPathWords is how many words, each a single space from the next, a
// path with spaces that is not quoted may take.
const maxPathWords = 4

// lineSuffix is the line and column a path may end in: path:12,
// path:12:3 and a compiler's path:12:3:, or path#L12, path#L12C3 and a
// range of them.
var lineSuffix = regexp.MustCompile(`^(.+?)(?::(\d+)(?::(\d+))?:?|#L(\d+)(?:C(\d+))?(?:-L?\d+(?:C\d+)?)?)$`)

// PathsAt returns what the row text may name as a file at its rune at,
// longest first, for the caller to look for: the quoted text around it,
// then the word there joined with its neighbours a single space away, up
// to four words, each as printed and then without the punctuation that
// ends a sentence, a diff's a/ or b/, or what an option= puts before it.
// None on a blank, or on a row running docker, podman, kubectl or telnet.
func PathsAt(text []rune, at int) []Path {
	if at < 0 || at >= len(text) || pathBreak(text[at]) {
		return nil
	}
	for _, w := range strings.Fields(string(text[:at])) {
		if slices.Contains(noPathCommands, w) {
			return nil
		}
	}
	var out []Path
	add := func(s string) {
		for _, v := range pathVariants(s) {
			p := Path{Path: v}
			if m := lineSuffix.FindStringSubmatch(v); m != nil {
				p.Path = m[1]
				p.Line, _ = strconv.Atoi(m[2] + m[4])
				p.Column, _ = strconv.Atoi(m[3] + m[5])
			}
			if p.Path != "" && !strings.Contains(p.Path, "://") && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	for _, q := range []rune{'"', '\'', '`'} {
		open := at - 1
		for open >= 0 && text[open] != q {
			open--
		}
		end := slices.Index(text[at:], q)
		if open >= 0 && end > 0 && strings.Count(string(text[:open]), string(q))%2 == 0 {
			add(string(text[open+1 : at+end]))
		}
	}
	// The words of the row, as [start, end) of runes.
	var words [][2]int
	for i := 0; i < len(text); {
		if pathBreak(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && !pathBreak(text[j]) {
			j++
		}
		words = append(words, [2]int{i, j})
		i = j
	}
	k := slices.IndexFunc(words, func(w [2]int) bool { return w[0] <= at && at < w[1] })
	var spans [][2]int
	for i := k; i >= 0 && i > k-maxPathWords; i-- {
		if i < k && (text[words[i][1]] != ' ' || words[i][1]+1 != words[i+1][0]) {
			break
		}
		for j := k; j < len(words) && j-i < maxPathWords; j++ {
			if j > k && (text[words[j-1][1]] != ' ' || words[j-1][1]+1 != words[j][0]) {
				break
			}
			spans = append(spans, [2]int{words[i][0], words[j][1]})
		}
	}
	slices.SortStableFunc(spans, func(a, b [2]int) int { return (b[1] - b[0]) - (a[1] - a[0]) })
	for _, s := range spans {
		add(string(text[s[0]:s[1]]))
	}
	return out
}

// pathBreak reports whether a rune ends a word that may be a path.
func pathBreak(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("\"'`<>|;,", r)
}

// pathVariants are the ways a word may name a file: as printed, without
// the punctuation and unopened brackets that end a sentence around it,
// without a diff's a/ or b/, and after an option's =.
func pathVariants(s string) []string {
	out := []string{s}
	t := trimURL(s)
	// Brackets around it, or opened before it, are the sentence's; a
	// path's own stay, as app/[slug].
	for len(t) > 1 && strings.IndexByte("([{", t[0]) >= 0 {
		closer := ")]}"[strings.IndexByte("([{", t[0])]
		if t[len(t)-1] == closer {
			t = trimURL(t[1 : len(t)-1])
		} else if strings.Count(t, t[:1]) > strings.Count(t, string(closer)) {
			t = trimURL(t[1:])
		} else {
			break
		}
	}
	out = append(out, t)
	for _, p := range []string{"a/", "b/"} {
		if rest, ok := strings.CutPrefix(t, p); ok {
			out = append(out, rest)
		}
	}
	if _, rest, ok := strings.Cut(t, "="); ok {
		out = append(out, rest)
	}
	return out
}
