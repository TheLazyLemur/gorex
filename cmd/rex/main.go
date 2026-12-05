// Rex is GoRex's rex command: Rex's command line, for GoRex's server or
// any server that speaks Rex's API.
//
//	go build -o rex ./cmd/rex
package main

import (
	"os"
	"path/filepath"
	"strings"

	"gorex/internal/cli"
)

func main() {
	args := os.Args[1:]
	// Installed as rex-open too, it is rex open, for a $BROWSER that must
	// name one program, as Rex's is.
	if name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe"); name == "rex-open" {
		args = append([]string{"open"}, args...)
	}
	os.Exit(cli.Main(args))
}
