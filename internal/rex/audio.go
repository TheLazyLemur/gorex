//go:build darwin || freebsd || linux || windows

package rex

import (
	"context"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// An audio block carries a client's microphone into Rex Microphone, a
// virtual microphone of the server's machine, or what programs play into
// Rex Speaker, a virtual speaker, to a client, as Rex's
// com.superlogical.audio does. Its owner streams the audio on the audio
// data ref.
//
// shortcut: GoRex has no virtual devices (Rex's Core Audio driver on
// macOS, its PulseAudio pipe source and sink on Linux), so a block is
// never ready: it reports what keeps Rex's ready without them, and ends
// each stream as Rex's does when the device isn't ready. Add the devices
// to carry audio.

const (
	AudioCreator       = "com.superlogical.audio"
	MicrophoneFlavor   = AudioCreator + ".microphone"
	SpeakerFlavor      = AudioCreator + ".speaker"
	audioDataRef       = "audio"
	microphoneProtocol = "rex.data.audio.microphone.pcm16k.v1"
	speakerProtocol    = "rex.data.audio.speaker.pcm48k.stereo.v1"
	// speaker24kProtocol is revision 40's speaker stream, which Rex
	// accepts as a subprotocol but no longer streams.
	speaker24kProtocol = "rex.data.audio.speaker.pcm24k.v1"
)

// Rex's close statuses of an audio stream, all with the reason "data
// stream ended".
const (
	closeDeviceUnavailable websocket.StatusCode = 4256
	closeNotOwner          websocket.StatusCode = 4257
)

type audioStatus struct {
	Flavor    string         `json:"flavor" jsonschema:"microphone or speaker."`
	Ready     bool           `json:"ready" jsonschema:"Whether audio sent now reaches the device."`
	Backend   string         `json:"backend" jsonschema:"What carries the audio: coreaudio_driver, pipe_source, pipe_sink or none; ignore one you don't know."`
	Device    string         `json:"device,omitempty" jsonschema:"The device's name as the machine's programs see it; left out when there is none."`
	Listening bool           `json:"listening" jsonschema:"Whether a program of the machine records from the device now."`
	Playing   bool           `json:"playing,omitempty" jsonschema:"Whether a program of the machine plays into the device now; left out when not, and always for a microphone."`
	Source    *audioSource   `json:"source,omitempty" jsonschema:"The block's owner, whose audio a microphone plays or who hears a speaker; left out when it has none."`
	Problems  []audioProblem `json:"problems,omitempty" jsonschema:"What keeps the device from being ready; show the message of a code you don't know."`
}

type audioSource struct {
	ClientID  string `json:"client_id" jsonschema:"The client that owns the block."`
	Streaming bool   `json:"streaming" jsonschema:"Whether the owner's stream is open."`
}

type audioProblem struct {
	Code    string `json:"code" jsonschema:"What is wrong, such as driver_not_installed; show the message of a code you don't know."`
	Message string `json:"message" jsonschema:"A sentence that tells the person how to put it right."`
}

var audio = &blockCreator{
	name: AudioCreator, title: "Audio", description: "Audio a client sends to this machine, or hears from it.",
	flavors: []flavor{
		{Name: "microphone", Flavor: MicrophoneFlavor, Title: "Microphone", OptionsSchema: schemaOf[struct{}](),
			Description: "Plays its owner's audio into Rex Microphone, a microphone of this machine."},
		{Name: "speaker", Flavor: SpeakerFlavor, Title: "Speaker", OptionsSchema: schemaOf[struct{}](),
			Description: "Sends what programs play into Rex Speaker, a speaker of this machine, to its owner."},
	},
	methods: sync.OnceValue(func() map[string]*blockMethod {
		return map[string]*blockMethod{
			"status": bdef("status", "Tell whether the device is ready, whether a program uses it, and who owns the block.", (*Server).audioStatusOf),
		}
	}),
	events: sync.OnceValue(func() map[string]any {
		s := schemaOf[audioStatus]()
		s.Description = "Sent as the block's status changes, as status gives it."
		return map[string]any{"status_changed": s}
	}),
}

// startAudio makes an audio block of a flavor.
func (s *Server) startAudio(id, flavor string) *block {
	return &block{id: id, created: time.Now(), creator: audio, flavor: flavor, rules: &s.rules,
		streams: map[*stream]struct{}{}, done: make(chan struct{}), ended: make(chan struct{}), wake: make(chan struct{}, 1)}
}

func (s *Server) audioStatusOf(_ *ctrl, b *block, _ struct{}) (audioStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audioStatus(b), nil
}

// audioStatus is an audio block's status; s.mu is held.
func (s *Server) audioStatus(b *block) audioStatus {
	st := audioStatus{Flavor: b.flavor[len(AudioCreator)+1:]}
	st.Backend, st.Problems = audioBackend(b.flavor)
	if b.owner != nil {
		// A stream ends as it opens, so the owner is never streaming.
		st.Source = &audioSource{ClientID: b.owner.id}
	}
	return st
}

// audioBackend is what would carry a flavor's audio on this machine, and
// why it can't, as Rex reports it without its devices.
func audioBackend(flavor string) (string, []audioProblem) {
	switch runtime.GOOS {
	case "darwin":
		return "coreaudio_driver", []audioProblem{{"driver_not_installed",
			"The Rex Microphone driver isn't installed on this Mac. Install it from Rex on the Mac, or run sudo rex microphone install there."}}
	case "linux":
		backend, device, code := "pipe_source", "Rex Microphone source", "pipe_source_failed"
		if flavor == SpeakerFlavor {
			backend, device, code = "pipe_sink", "Rex Speaker sink", "pipe_sink_failed"
		}
		if _, err := exec.LookPath("pactl"); err != nil {
			return backend, []audioProblem{{"sound_server_unavailable",
				"pactl isn't installed. Rex uses it to add Rex Microphone and Rex Speaker to PipeWire or PulseAudio. Install your distribution's PulseAudio tools."}}
		}
		return backend, []audioProblem{{code, "Rex couldn't create the " + device + ": GoRex has no virtual audio devices yet."}}
	}
	// Rex's problem off macOS and Linux is not known; its backend is none.
	return "none", []audioProblem{{"device_unavailable", "This machine has no Rex Microphone or Rex Speaker."}}
}

// audioProtocol is the subprotocol of a flavor's stream.
func audioProtocol(flavor string) string {
	if flavor == SpeakerFlavor {
		return speakerProtocol
	}
	return microphoneProtocol
}

// audioPipe is an audio stream: after its WELCOME it ends, as Rex's does
// for a client that doesn't own the block, or with no device ready.
func audioPipe(owned bool) pipe {
	code := closeDeviceUnavailable
	if !owned {
		code = closeNotOwner
	}
	return func(_ context.Context, ws *websocket.Conn) { ws.Close(code, "data stream ended") }
}
