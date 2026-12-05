package main

import (
	"bytes"
	"encoding/binary"
	"math"
)

// The program activity sounds are GoRex's own: Rex makes its sounds as
// it plays them, and publishes neither them nor how. Each is a few short
// notes, in Hz and seconds.
var soundNotes = map[string][][2]float64{
	"attention": {{880, 0.12}, {1175, 0.22}},
	"warning":   {{660, 0.12}, {660, 0.2}},
	"error":     {{440, 0.14}, {330, 0.26}},
	"success":   {{523, 0.1}, {659, 0.1}, {784, 0.22}},
	"ready":     {{784, 0.1}, {1047, 0.2}},
	"loading":   {{587, 0.16}},
	"tap":       {{1200, 0.04}},
}

const soundRate = 44100

// soundWAV is a sound's notes as a WAV file, at a volume in percent of
// the sound's own, 200 the loudest.
func soundWAV(name string, volume float64) []byte {
	notes := soundNotes[name]
	amp := 0.4 * min(max(volume, 0), 200) / 100
	var samples []int16
	for _, n := range notes {
		count := int(n[1] * soundRate)
		for i := range count {
			t := float64(i) / soundRate
			// A soft start, then a fall, so that notes do not click.
			env := min(t/0.005, 1) * math.Exp(-4*t/n[1])
			v := amp * env * (math.Sin(2*math.Pi*n[0]*t) + 0.25*math.Sin(4*math.Pi*n[0]*t)) / 1.25
			samples = append(samples, int16(v*math.MaxInt16))
		}
	}
	var b bytes.Buffer
	size := uint32(2 * len(samples))
	b.WriteString("RIFF")
	binary.Write(&b, binary.LittleEndian, 36+size)
	b.WriteString("WAVEfmt ")
	// PCM: mono, 16 bits a sample.
	binary.Write(&b, binary.LittleEndian, struct {
		size                uint32
		format, channels    uint16
		rate, bytesPerSec   uint32
		blockAlign, bitsPer uint16
	}{16, 1, 1, soundRate, 2 * soundRate, 2, 16})
	b.WriteString("data")
	binary.Write(&b, binary.LittleEndian, size)
	binary.Write(&b, binary.LittleEndian, samples)
	return b.Bytes()
}

// sounds reports whether programs in a state play their sound.
func sounds(state string) bool {
	p := statusOf(state)
	return on(prefs.ActivitySounds) && p.Enabled && p.Sound && p.SoundName != ""
}
