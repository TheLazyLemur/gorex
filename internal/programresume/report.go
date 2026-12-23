// Package programresume is Rex's Program Resume Protocol: the OSC 7577
// reports in which a program tells its terminal how to start it again
// after a restart, each signed with the terminal's token, and the trust
// rules that decide which commands a restart runs without asking.
package programresume

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// TokenVar is the variable that holds a terminal's token.
const TokenVar = "OSC7577_TOKEN"

// Prefix starts a report: OSC 7577, its body, then BEL or ST.
const Prefix = "\x1b]7577;"

// MaxSequence is the longest report a terminal takes, its OSC prefix
// and terminator included, and MaxArgs the most words its command has.
const (
	MaxSequence = 2048
	MaxArgs     = 64
)

// window is how far a report's time may be from the terminal's clock.
// shortcut: Rex's window is unpublished; five minutes either side, until a probe of Rex finds its bounds.
const window = 5 * time.Minute

// NewToken is a terminal's token: 16 random bytes, as Rex's are.
func NewToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Report is what a program reported: its process, when, and the command
// that starts it again, or that its record is to go.
type Report struct {
	PID  int
	Time time.Time
	// Argv is the command, Cwd the directory to run it in when the
	// program named one, and Clear set when the program removes its
	// record instead.
	Argv  []string
	Cwd   string
	Clear bool
}

var (
	// ErrIgnored is a report the terminal drops without a word: one not
	// signed with its token, or from outside its time.
	ErrIgnored = errors.New("programresume: report ignored")
	// ErrRejected is a signed report that breaks the protocol: the
	// terminal removes the record of the process it names.
	ErrRejected = errors.New("programresume: report rejected")
)

// Parse reads a report's body, what follows Prefix up to the terminator,
// signed with token, at now. A report that is not signed, or is from
// outside the time window, gives ErrIgnored; any other fault gives
// ErrRejected and, when the report names one, the process.
func Parse(body, token string, now time.Time) (Report, error) {
	var r Report
	i := strings.LastIndex(body, ":mac=")
	if token == "" || i < 0 || len(Prefix)+len(body)+2 > MaxSequence {
		return r, ErrIgnored
	}
	signed, mac := body[:i+1], body[i+len(":mac="):]
	sum := sha256.Sum256([]byte(signed + token))
	if !lowerHex(mac) || subtle.ConstantTimeCompare([]byte(mac), []byte(hex.EncodeToString(sum[:]))) != 1 {
		return r, ErrIgnored
	}
	fields, malformed := map[string]string{}, false
	for _, f := range strings.Split(strings.TrimSuffix(signed, ":"), ":") {
		k, v, ok := strings.Cut(f, "=")
		if _, dup := fields[k]; !ok || dup {
			malformed = true
			continue
		}
		fields[k] = v
	}
	// The process is read first, so that a report that breaks the
	// protocol still takes its process's record away.
	pid, ok := number(fields["pid"])
	if !ok || pid == 0 {
		return r, ErrRejected
	}
	r.PID = int(pid)
	if malformed {
		return r, ErrRejected
	}
	at, ok := number(fields["time"])
	if !ok {
		return r, fmt.Errorf("%w: time %q", ErrRejected, fields["time"])
	}
	r.Time = time.Unix(at, 0).UTC()
	if d := now.Sub(r.Time); d > window || d < -window {
		return r, ErrIgnored
	}
	if fields["clear"] == "1" {
		r.Clear = true
		return r, nil
	}
	argv, ok := fields["argv"]
	if !ok {
		return r, ErrRejected
	}
	for _, a := range strings.Split(argv, ",") {
		w, ok := text(a)
		if !ok {
			return r, ErrRejected
		}
		r.Argv = append(r.Argv, w)
	}
	// The program is a name, which starts with no dash, or a full path.
	program := r.Argv[0]
	if len(r.Argv) > MaxArgs || program == "" || program[0] == '-' || filepath.Base(program) != program && !filepath.IsAbs(program) {
		return r, ErrRejected
	}
	if c, ok := fields["cwd"]; ok {
		if r.Cwd, ok = text(c); !ok || !filepath.IsAbs(r.Cwd) {
			return r, ErrRejected
		}
	}
	return r, nil
}

// Encode is the report of the command argv for the process pid at t,
// signed with token, as a program writes it to its terminal.
func Encode(pid int, t time.Time, argv []string, token string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		words[i] = base64.StdEncoding.EncodeToString([]byte(a))
	}
	signed := fmt.Sprintf("pid=%d:time=%d:argv=%s:", pid, t.Unix(), strings.Join(words, ","))
	sum := sha256.Sum256([]byte(signed + token))
	return Prefix + signed + "mac=" + hex.EncodeToString(sum[:]) + "\x1b\\"
}

// EncodeClear is the report that removes the record of the process pid,
// at t, signed with token.
func EncodeClear(pid int, t time.Time, token string) string {
	signed := fmt.Sprintf("pid=%d:time=%d:clear=1:", pid, t.Unix())
	sum := sha256.Sum256([]byte(signed + token))
	return Prefix + signed + "mac=" + hex.EncodeToString(sum[:]) + "\x1b\\"
}

// IsUUID reports whether s is a UUID, as a rule's uuid match takes it.
func IsUUID(s string) bool { return matches["uuid"].MatchString(s) }

// number reads a decimal number with no sign or leading zero.
func number(s string) (int64, bool) {
	if s == "" || len(s) > 1 && s[0] == '0' || strings.TrimLeft(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// text decodes a word: standard base64 of UTF-8 text with no control
// characters.
func text(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || !utf8.Valid(b) || strings.ContainsFunc(string(b), unicode.IsControl) {
		return "", false
	}
	return string(b), true
}

func lowerHex(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}
