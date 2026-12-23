//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/binary"
	"testing"
)

// wavFile is a WAV file of PCM samples, all silent, at rate with
// channels of bits each.
func wavFile(rate uint32, channels, bits uint16) string {
	data := make([]byte, 320)
	b := []byte("RIFF\x00\x00\x00\x00WAVEfmt \x10\x00\x00\x00")
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint16(b, channels)
	b = binary.LittleEndian.AppendUint32(b, rate)
	b = binary.LittleEndian.AppendUint32(b, rate*uint32(channels*bits/8))
	b = binary.LittleEndian.AppendUint16(b, channels*bits/8)
	b = binary.LittleEndian.AppendUint16(b, bits)
	b = binary.LittleEndian.AppendUint32(append(b, "data"...), uint32(len(data)))
	b = append(b, data...)
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)-8))
	return string(b)
}

// audioCases are the cases of rex microphone and rex speaker against a
// server with no Rex Microphone or Rex Speaker device: status with no
// session, no block and a block, send and record, which make the block
// and stop as it is not ready, a file send refuses, and install.
func audioCases() []cliCase {
	return []cliCase{
		{args: []string{"microphone", "status"}},
		{args: []string{"microphone", "send", "/nonexistent.wav"}},
		{args: []string{"microphone", "send"}},
		{args: []string{"speaker", "record"}},
		{args: []string{"speaker", "record", "--duration", "1s", "<dir>/out.wav"}},
		{args: []string{"microphone", "bogus"}, exitOnly: true},
		{args: []string{"microphone", "status"}, setup: func(t *testing.T, c *Client) { catSession(t, c, "a") }},
		{args: []string{"speaker", "status"}},
		{args: []string{"microphone", "send", "<dir>/bad.wav"}, files: map[string]string{"bad.wav": "RIFFxxxx"}},
		{args: []string{"microphone", "send", "<dir>/44k.wav"}, files: map[string]string{"44k.wav": wavFile(44100, 1, 16)}},
		{args: []string{"microphone", "send", "<dir>/stereo.wav"}, files: map[string]string{"stereo.wav": wavFile(16000, 2, 16)}},
		{args: []string{"microphone", "send", "<dir>/hello.wav"}, files: map[string]string{"hello.wav": wavFile(16000, 1, 16)}},
		{args: []string{"microphone", "send", "-s", "a", "--wait", "-"}, stdin: "\x00\x00\x00\x00"},
		{args: []string{"speaker", "record", "--duration", "1s", "<dir>/out.wav"}},
		{args: []string{"microphone", "status"}},
		{args: []string{"speaker", "status", "-s", "a"}},
		{args: []string{"speaker", "status", "-s", "zzz"}},
		{args: []string{"microphone", "install", "extra"}},
		{args: []string{"microphone", "install", "--from", "<dir>/nonexistent"}},
		{args: []string{"microphone", "install"}},
		{args: []string{"microphone", "status"}, setup: func(t *testing.T, c *Client) { catSession(t, c, "a") }},
	}
}
