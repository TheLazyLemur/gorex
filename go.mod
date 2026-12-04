module gorex

go 1.27.1

require (
	github.com/Microsoft/go-winio v0.6.2
	github.com/coder/websocket v1.8.13
	github.com/ebitengine/purego v0.11.1
	github.com/egoist/mygo v0.3.5-0.20261008155018-bad73d119dc8
	github.com/google/jsonschema-go v0.4.2
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.0.10
	github.com/tailscale/hujson v0.0.0-20260727124030-b80ff77dac4f
	github.com/yuin/gopher-lua v1.1.2
	go.mitchellh.com/libghostty v0.0.0-20261123035439-5bbe1d0d0990
	golang.org/x/image v0.46.0
	golang.org/x/sys v0.48.0
)

require (
	github.com/go-text/typesetting v0.3.5 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
)

tool github.com/egoist/mygo/cmd/mygo

replace github.com/yuin/gopher-lua => ./third_party/gopher-lua

replace github.com/egoist/mygo => ./third_party/mygo
