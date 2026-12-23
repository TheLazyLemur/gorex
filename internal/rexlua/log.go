package rexlua

import (
	gocontext "context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// logBurst and logRate are what a server takes of rex.log from its
	// configuration file: a burst of lines, then so many a second.
	logBurst = 200
	logRate  = 20
	// maxLogLine is the longest a line is as written, and logKept how much
	// of a longer one is kept, before the note of how much was left out.
	maxLogLine = 4096
	logKept    = maxLogLine - 21
)

// Logger is where rex.log in a configuration file writes: the server's
// log, a line at a time, with the file and line of the call. It takes a
// burst of lines, then a few a second, and drops the rest, saying how many
// in one warning. A nil Logger writes nothing, as rex config check does.
type Logger struct {
	mu      sync.Mutex
	tokens  float64
	last    time.Time
	dropped int
	timer   *time.Timer
}

// NewLogger is a Logger with its whole burst to spend.
func NewLogger() *Logger { return &Logger{tokens: logBurst, last: time.Now()} }

// write logs a message at level from source, a line to a record.
func (l *Logger) write(level slog.Level, source, msg string) {
	log := slog.Default()
	if l == nil || !log.Enabled(gocontext.Background(), level) {
		return
	}
	for _, line := range logLines(msg) {
		if l.allow() {
			log.LogAttrs(gocontext.Background(), level, line, slog.String("component", "config"), slog.String("source", source))
		}
	}
}

// allow takes a line's place in the burst, or counts it as dropped, which
// is reported a second after the first.
func (l *Logger) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.tokens = min(logBurst, l.tokens+now.Sub(l.last).Seconds()*logRate)
	l.last = now
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	l.dropped++
	if l.timer == nil {
		l.timer = time.AfterFunc(time.Second, l.reportDropped)
	}
	return false
}

func (l *Logger) reportDropped() {
	l.mu.Lock()
	n := l.dropped
	l.dropped, l.timer = 0, nil
	l.mu.Unlock()
	slog.Default().LogAttrs(gocontext.Background(), slog.LevelWarn, fmt.Sprintf("dropped %d lines", n), slog.String("component", "config"))
}

// logLines are the log lines of a message: a line each, as the server
// of Rex 1.1.0-preview.3 writes them.
func logLines(msg string) []string {
	lines := messageLines(msg)
	for i, line := range lines {
		lines[i] = logLine(line)
	}
	return lines
}

// messageLines are the lines of a message, a final newline ending the last
// line and not starting another.
func messageLines(msg string) []string {
	return strings.Split(strings.TrimSuffix(strings.ReplaceAll(msg, "\r\n", "\n"), "\n"), "\n")
}

// logLine is a line as written, as Rex writes it: a tab as four spaces, a
// carriage return and what is not text
// written out, so that it cannot spoil the log, and one over 4 KiB cut,
// with a note of the bytes left out.
func logLine(line string) string {
	var b strings.Builder
	cut, kept := len(line), 0
	for i, r := range line {
		start := b.Len()
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r == '\r':
			b.WriteString(`\r`)
		case r == utf8.RuneError && !strings.HasPrefix(line[i:], string(utf8.RuneError)):
			fmt.Fprintf(&b, `\x%02x`, line[i])
		case r < ' ' || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case !strconv.IsPrint(r) && r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		case !strconv.IsPrint(r):
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			b.WriteRune(r)
		}
		if b.Len() > logKept && cut == len(line) {
			cut, kept = i, start
		}
	}
	if b.Len() <= maxLogLine {
		return b.String()
	}
	return fmt.Sprintf("%s… (%d more bytes)", b.String()[:kept], len(line)-cut)
}
