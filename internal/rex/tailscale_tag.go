//go:build !ts_omit_peerapiserver

package rex

// GoRex is built with the tag ts_omit_peerapiserver, as Rex is: without
// it, built-in Tailscale's peer API listens on every network interface of
// the machine. tools/libghostty.sh gives the tag in GOFLAGS.
var _ = build_with_the_tag_ts_omit_peerapiserver
