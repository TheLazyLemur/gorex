//go:build darwin || freebsd || linux || windows

package rex

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestFitPortsLikeRex cuts a ports reply as Rex 1.0.2-preview.2 does:
// it keeps a cut of 49122 bytes, and cuts one of 49123 a port shorter.
func TestFitPortsLikeRex(t *testing.T) {
	// given
	// ... 600 ports of one process, and two replies of them whose first
	//     462 ports, cut to fit, are 49122 and 49123 bytes
	reply := portsOut{Status: "ok", Processes: []processDesc{{PID: 12345, Name: "Python", CWD: "/"}}}
	for i := range 600 {
		reply.Ports = append(reply.Ports, portOut{Port: 47900 + i, Address: "127.0.0.1", Protocol: "tcp", PID: 12345})
	}
	cut := reply
	cut.Ports, cut.Truncated, cut.ID = reply.Ports[:462], true, 1
	j, err := json.Marshal(cut)
	if err != nil {
		t.Fatal(err)
	}
	fits, over := reply, reply
	fits.Processes = []processDesc{{PID: 12345, Name: "Python", CWD: "/" + strings.Repeat("p", 49122-len(j))}}
	over.Processes = []processDesc{{PID: 12345, Name: "Python", CWD: "/" + strings.Repeat("p", 49123-len(j))}}

	// when
	// ... each is cut to fit, on a block of its own
	gotFits := (&block{results: newBlobs(time.Minute)}).fitPorts(fits)
	gotOver := (&block{results: newBlobs(time.Minute)}).fitPorts(over)

	// then
	// ... the first keeps its 462 ports and the second 461
	if len(gotFits.Ports) != 462 || len(gotOver.Ports) != 461 {
		t.Errorf("got %d and %d ports, want 462 and 461", len(gotFits.Ports), len(gotOver.Ports))
	}
}
