package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// onHost is the --host of a command that makes a block: the host of the
// server's own list the block runs on, the server itself when it has none.
type onHost struct{ label, id string }

func (h *onHost) flag(f *pflag.FlagSet, usage string) {
	f.StringVarP(&h.label, "host", "H", "", usage+" `HOST`, one of the server's own hosts, by its label or ID")
}

// check refuses an empty --host before the server is asked anything.
func (h *onHost) check(cmd *cobra.Command) error {
	if h.label == "" && cmd.Flags().Changed("host") {
		return errors.New("--host must not be empty")
	}
	return nil
}

// find looks the host up in the server's list.
func (h *onHost) find(s *conn) error {
	if h.label == "" {
		return nil
	}
	hosts, err := s.hosts()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(hosts, func(x listedHost) bool { return strings.EqualFold(x.ID, h.label) })
	if i < 0 { // an ID first: a label may be another host's
		i = slices.IndexFunc(hosts, func(x listedHost) bool { return strings.EqualFold(x.Label, h.label) })
	}
	if i < 0 {
		has := "It has no hosts."
		if len(hosts) > 0 {
			var labels []string
			for _, x := range hosts {
				labels = append(labels, x.Label)
			}
			slices.Sort(labels)
			has = "Its hosts are: " + strings.Join(labels, ", ") + "."
		}
		return fail(exitTarget, "the server has no host %q in its host list. %s", h.label, has)
	}
	h.id, h.label = hosts[i].ID, hosts[i].Label // whose label the errors have
	return nil
}

// hosts are the server's own hosts.
func (s *conn) hosts() ([]listedHost, error) {
	var out struct {
		Hosts []json.RawMessage `json:"hosts"`
	}
	if err := s.call("hosts.list", map[string]any{}, &out); err != nil {
		return nil, err
	}
	var hosts []listedHost
	for _, raw := range out.Hosts {
		hosts = append(hosts, readHost(raw))
	}
	return hosts, nil
}

// make has the server make the one block of a layout with method, on the host
// when there is one.
func (h *onHost) make(s *conn, method string, in, layout map[string]any, out any) error {
	if err := h.find(s); err != nil {
		return err
	}
	if h.id == "" {
		return s.call(method, in, out)
	}
	layout["block"].(map[string]any)["host"] = h.id
	return s.callFor(fmt.Sprintf("cannot create the block on host %q: ", h.label), method, in, out)
}

// hostName is a host's label in the server's list, or its ID when the list has
// it no more.
func hostName(hosts []listedHost, id string) string {
	if i := slices.IndexFunc(hosts, func(h listedHost) bool { return h.ID == id }); i >= 0 {
		return hosts[i].Label
	}
	return id
}
