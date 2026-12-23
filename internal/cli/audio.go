package cli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// rex microphone and rex speaker drive the session's audio blocks, Rex's
// com.superlogical.audio, as Rex's do.
//
// shortcut: they stop where the device is not ready, as they always are
// on a GoRex server, which has no virtual audio devices; play and record
// when a server has them.

// helpsItself marks a command of commands that runs, printing its help
// whatever its arguments, as Rex's microphone and speaker do: its usage
// line is its own, without [command].
const helpsItself = "helps-itself"

// audioKind is one of the audio block's flavors, as the CLI names it.
type audioKind struct {
	name, flavor, device string
	// adds is the command that adds the session a block of the kind.
	adds string
	// using is the status row of whether a program uses the device.
	using string
}

var (
	microphone = audioKind{name: "microphone", flavor: "com.superlogical.audio.microphone", device: "Rex Microphone",
		adds: "rex microphone send", using: "listening"}
	speaker = audioKind{name: "speaker", flavor: "com.superlogical.audio.speaker", device: "Rex Speaker",
		adds: "rex speaker record", using: "playing"}
)

// audioStatus is an audio block's status method's result.
type audioStatus struct {
	Ready     bool   `json:"ready"`
	Backend   string `json:"backend"`
	Listening bool   `json:"listening"`
	Playing   bool   `json:"playing"`
	Source    *struct {
		ClientID  string `json:"client_id"`
		Streaming bool   `json:"streaming"`
	} `json:"source"`
	Problems []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"problems"`
}

func audioGroup(name, short, long string) *cobra.Command {
	return &cobra.Command{
		Use: name, Short: short, Long: long,
		Annotations: map[string]string{helpsItself: "true"},
		RunE:        func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
}

func microphoneCmd(g *globals) *cobra.Command {
	cmd := audioGroup("microphone", "Play audio into a microphone on the server's machine", `Play audio into Rex Microphone, a virtual microphone on the server's machine

A session's microphone block feeds its owner's audio to Rex Microphone, for
any program on that machine to record. send owns the block while it plays
the audio at its recorded speed, then disowns it.

The audio must be 16-bit mono PCM at 16 kHz: a WAV file in that format, or
raw samples piped to stdin.

Examples:
  rex microphone status
  say -o hello.wav --data-format=LEI16@16000 'hello there'
  rex microphone send hello.wav
  rex microphone send --wait hello.wav
  sudo rex microphone install
  rex microphone access`)
	cmd.AddCommand(audioStatusCmd(g, microphone), microphoneSendCmd(g), microphoneInstallCmd(), microphoneAccessCmd())
	return cmd
}

func speakerCmd(g *globals) *cobra.Command {
	cmd := audioGroup("speaker", "Record what plays on a speaker of the server's machine", `Record Rex Speaker, a virtual speaker on the server's machine

A session's speaker block streams whatever the machine's programs play into
Rex Speaker to the block's owner, a phone running Rex for instance. record
owns the block while it writes what it hears to a WAV file, then disowns it.

Examples:
  rex speaker status
  rex speaker record --duration 10s answer.wav`)
	cmd.AddCommand(audioStatusCmd(g, speaker), speakerRecordCmd(g))
	return cmd
}

func audioStatusCmd(g *globals, k audioKind) *cobra.Command {
	var session string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Report whether " + k.device + " can carry audio, and who owns it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := g.connect()
			if err != nil {
				return err
			}
			defer s.Close()
			t, err := s.session(where{session: session})
			if err != nil {
				return err
			}
			block, err := k.find(s, t.SessionID)
			if err != nil {
				return err
			}
			if block == "" {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "No %s in this session yet. %s, or the %s in Rex on another device, adds one.\n", k.name, k.adds, k.name)
				return err
			}
			st, err := k.status(s, t.SessionID, block)
			if err != nil {
				return err
			}
			return k.print(cmd.OutOrStdout(), st)
		},
	}
	helpHere(cmd)
	cmd.Flags().StringVarP(&session, "session", "s", "", "work in `SESSION`")
	return cmd
}

func microphoneSendCmd(g *globals) *cobra.Command {
	var session string
	var wait bool
	cmd := &cobra.Command{
		Use:   "send FILE",
		Short: "Feed Rex Microphone a WAV file, or raw PCM from stdin when FILE is -",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != "-" {
				if err := checkWAV(args[0]); err != nil {
					return err
				}
			}
			return g.takeAudio(cmd.OutOrStdout(), microphone, session)
		},
	}
	helpHere(cmd)
	cmd.Flags().StringVarP(&session, "session", "s", "", "work in `SESSION`")
	cmd.Flags().BoolVar(&wait, "wait", false, "hold off playing until a program records from Rex Microphone")
	return cmd
}

func speakerRecordCmd(g *globals) *cobra.Command {
	var session string
	var duration time.Duration
	cmd := &cobra.Command{
		Use:   "record FILE",
		Short: "Write what Rex Speaker plays to a WAV file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return g.takeAudio(cmd.OutOrStdout(), speaker, session)
		},
	}
	cmd.Flags().DurationVar(&duration, "duration", 10*time.Second, "stop recording after `DURATION`")
	helpHere(cmd)
	cmd.Flags().StringVarP(&session, "session", "s", "", "work in `SESSION`")
	return cmd
}

// takeAudio takes the session's block of a kind, making one when it has
// none, and fails, with its status, when its device is not ready.
func (g *globals) takeAudio(out io.Writer, k audioKind, session string) error {
	s, err := g.connect()
	if err != nil {
		return err
	}
	defer s.Close()
	t, err := s.session(where{session: session})
	if err != nil {
		return err
	}
	block, err := k.find(s, t.SessionID)
	if err != nil {
		return err
	}
	if block == "" {
		var made struct {
			BlockID string `json:"block_id"`
		}
		if err := s.call("session.new_block", map[string]any{"session_id": t.SessionID, "flavor": k.flavor}, &made); err != nil {
			return err
		}
		block = made.BlockID
	}
	if err := s.call("session.own_block", map[string]any{"session_id": t.SessionID, "block_ids": []string{block}, "mode": "take"}, nil); err != nil {
		return err
	}
	st, err := k.status(s, t.SessionID, block)
	if err != nil {
		return err
	}
	if !st.Ready {
		if err := k.print(out, st); err != nil {
			return err
		}
		return fail(exitFailed, "%s isn't ready", k.device)
	}
	return fail(exitFailed, "this rex can't stream %s's audio yet", k.device)
}

// find returns the session's first block of the kind, empty when it has
// none.
func (k audioKind) find(s *conn, session string) (string, error) {
	var out struct {
		Blocks []struct {
			BlockID string `json:"block_id"`
			Flavor  string `json:"flavor"`
		} `json:"blocks"`
	}
	if err := s.call("session.list_blocks", map[string]any{"session_id": session}, &out); err != nil {
		return "", err
	}
	for _, b := range out.Blocks {
		if b.Flavor == k.flavor {
			return b.BlockID, nil
		}
	}
	return "", nil
}

func (k audioKind) status(s *conn, session, block string) (audioStatus, error) {
	var st audioStatus
	err := s.call("com.superlogical.audio.status", map[string]any{"session_id": session, "block_id": block, "args": map[string]any{}}, &st)
	return st, err
}

// print writes a status as Rex's table: a row each for the backend,
// readiness, use and owner, then each problem's code and message. Its
// labels take the width of the longest of either kind's, listening, for
// the speaker's too.
func (k audioKind) print(w io.Writer, st audioStatus) error {
	using := st.Listening
	if k == speaker {
		using = st.Playing
	}
	source := "none"
	if st.Source != nil {
		source = fmt.Sprintf("%s (streaming: %s)", st.Source.ClientID, yesNo(st.Source.Streaming))
	}
	rows := [][]string{{"backend", st.Backend}, {"ready", yesNo(st.Ready)}, {k.using, yesNo(using)}, {"source", source}}
	for _, p := range st.Problems {
		rows = append(rows, []string{"problem", p.Code}, []string{"", p.Message})
	}
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-*s  %s\n", len(microphone.using), r[0], r[1])
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// checkWAV checks that a file is a WAV file of 16 kHz mono 16-bit PCM,
// failing as a usage error, as Rex's does.
func checkWAV(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		// Not a *fs.PathError, so that it fails with the usage.
		return errors.New(err.Error())
	}
	if len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return fmt.Errorf("%s is not a WAV file", path)
	}
	var format, data []byte
	for rest := b[12:]; len(rest) >= 8; {
		id, size := string(rest[:4]), int(binary.LittleEndian.Uint32(rest[4:8]))
		body := rest[8:min(len(rest), 8+size)]
		switch id {
		case "fmt ":
			format = body
		case "data":
			data = body
		}
		rest = rest[min(len(rest), 8+size+size%2):]
	}
	if len(format) < 16 || data == nil {
		return fmt.Errorf("%s is not a WAV file", path)
	}
	pcm := binary.LittleEndian.Uint16(format[0:2]) == 1
	channels := binary.LittleEndian.Uint16(format[2:4])
	rate := binary.LittleEndian.Uint32(format[4:8])
	bits := binary.LittleEndian.Uint16(format[14:16])
	if !pcm || channels != 1 || rate != 16000 || bits != 16 {
		return fmt.Errorf("%s must be 16 kHz mono 16-bit PCM; convert it with afconvert -f WAVE -d LEI16@16000 -c 1", path)
	}
	return nil
}

func microphoneInstallCmd() *cobra.Command {
	var from string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Add the Rex Microphone driver to this Mac (run it as root)",
		Long: `Add the Rex Microphone driver to this Mac (run it as root)

Puts a driver bundle in /Library/Audio/Plug-Ins/HAL, then restarts the Mac's
audio service so that it loads; the Mac's sound cuts out briefly.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if runtime.GOOS != "darwin" {
				return fail(exitFailed, "only macOS needs the Rex Microphone driver")
			}
			if from != "" {
				if _, err := os.Stat(filepath.Join(from, "Contents", "Info.plist")); err != nil {
					return fail(exitFailed, "%s is not a driver bundle: %v", from, err)
				}
			}
			if os.Geteuid() != 0 {
				return fail(exitFailed, "installing Rex Microphone needs administrator rights; run sudo rex microphone install")
			}
			// shortcut: GoRex has no driver of its own, and does not copy one in; install from --from when GoRex can drive it.
			return fail(exitFailed, "this rex can't install the Rex Microphone driver yet")
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "take the driver bundle from PATH rather than the server's own")
	helpHere(cmd)
	return cmd
}

func microphoneAccessCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "access",
		Short: "Have macOS decide now whether the server may record",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// shortcut: as Rex's off macOS; GoRex's server does not record, so it has no permission to ask macOS for.
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "unsupported")
			return err
		},
	}
}
