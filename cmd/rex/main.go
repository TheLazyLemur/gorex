// Rex is GoRex's rex command: Rex's command line, for GoRex's server or
// any server that speaks Rex's API.
//
//	go build -o rex ./cmd/rex
package main

import (
	"os"

	"gorex/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
