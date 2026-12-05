// Mkrex builds GoRex's rex command into resources/<GOOS>-<GOARCH>/bin, the
// resources MyGo ships with the app of this platform alone, with rex-open
// beside it, which is rex open, as Rex installs it. mygo build runs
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
	// A link where links work; a copy on Windows, where they need rights.
	rex, open := filepath.Join(out, "rex"), filepath.Join(out, "rex-open")
	if runtime.GOOS == "windows" {
		b, err := os.ReadFile(rex + ".exe")
		if err == nil {
			err = os.WriteFile(open+".exe", b, 0o755)
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	os.Remove(open)
	if err := os.Symlink("rex", open); err != nil {
		log.Fatal(err)
	}
}
