package rex

import "strings"

// Pairing another device with the server is out of scope for GoRex, which
// answers the five server.pairing methods as Rex's server does when it
// can't pair: not_supported. They are listed so that a client that sees
// revision 30 gets that error, and method_not_found keeps meaning that the
// server is older than revision 30.

type pairingDeviceIn struct {
	DeviceID string `json:"device_id" jsonschema:"The device_id of the request, from the pairing status."`
}

type pairingOpenIn struct {
	Name string `json:"name,omitempty" jsonschema:"What the link calls this server, such as Studio. The device saves the server under this name. If left out, the server uses the machine's host name. Longer than 64 bytes is cut."`
}

type pairingOut struct {
	Pairing pairingStatus `json:"pairing" jsonschema:"The pairing status after the call."`
}

type pairingOpenOut struct {
	Pairing pairingStatus `json:"pairing" jsonschema:"The pairing status after the call."`
	Link    string        `json:"link" jsonschema:"The pairing link, such as rex://pair?a=…&n=Studio&t=…. Show it as a QR code or copy it to the new device. Every call returns a new link, and a device can use it to ask to pair only until pairing.open_until. Don't log it."`
}

// pairingUnsupported is the answer of each server.pairing method; the
// gate gives it before the method reads its arguments.
func (*Server) pairingUnsupported() error {
	return apiErr(CodeNotSupported, "this server can't pair devices")
}

// noPairing is a server.pairing method of a server that can't pair.
func noPairing[In, Out any](name, description string, in In, out Out) *method {
	return def(name, description, func(s *Server, _ *ctrl, _ In) (Out, error) {
		var zero Out
		return zero, s.pairingUnsupported()
	}).readsOnly().localOnly().gatedBy((*Server).pairingUnsupported).
		example(in, out).
		note("GoRex can't pair devices, so the call fails with not_supported.",
			"Only a client on the server's own machine, over its Unix socket or named pipe, may call it; any other fails with status 403.")
}

func pairingMethods() []*method {
	off := pairingOut{pairingStatus{State: "off"}}
	device := pairingDeviceIn{DeviceID: "nodekey:" + strings.Repeat("0", 64)}
	return []*method{
		noPairing("server.pairing.close", "Stop new devices from asking to pair. Paired devices stay paired.", struct{}{}, off),
		noPairing("server.pairing.confirm", "Pair the device that asked to pair, once it shows the same code.", device, off),
		noPairing("server.pairing.open", "Let one new device ask to pair with the server, and get the pairing link to show it.",
			pairingOpenIn{Name: "Studio"}, pairingOpenOut{Pairing: pairingStatus{State: "starting"}, Link: "rex://pair?a=example&n=Studio&t=token"}),
		noPairing("server.pairing.reject", "Turn away the device that asked to pair.", device, off),
		noPairing("server.pairing.remove", "Unpair a device, so that it can no longer reach the server.", device, off),
	}
}
