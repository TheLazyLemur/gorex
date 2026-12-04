// Mkrex builds GoRex's rex command into resources/<GOOS>-<GOARCH>/bin, the
// resources MyGo ships with the app of this platform alone. mygo build runs
// it first (mygo.json's buildCommand).
//
//	go run ./tools/mkrex
package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func main() {
	// A trailing separator makes go build name the program as the
	// platform does: rex, or rex.exe.
	out := filepath.Join("resources", runtime.GOOS+"-"+runtime.GOARCH, "bin") + string(filepath.Separator)
	cmd := exec.Command("go", "build", "-o", out, "./cmd/rex")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatal(err)
	}
}
