// Mkrex builds GoRex's rex command into resources/<GOOS>-<GOARCH>/bin, the
// resources MyGo ships with the app of this platform alone, with rex-open
// beside it, which is rex open, as Rex installs it. On a Mac it also builds
// rex-linux-amd64 and rex-linux-arm64 there, which rex server install
// copies to a Linux host. On Windows it puts OpenConsole.exe, from
// Microsoft's ConPTY package, and its licence beside rex.exe and the app.
// mygo build runs it first (mygo.json's buildCommand).
//
//	go run ./tools/mkrex
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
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
		// Both run servers: rex.exe server run, and the app's -server.
		if err := openConsole(out, filepath.Dir(filepath.Clean(out))); err != nil {
			log.Fatal(err)
		}
		return
	}
	os.Remove(open)
	if err := os.Symlink("rex", open); err != nil {
		log.Fatal(err)
	}
	if runtime.GOOS != "darwin" {
		return
	}
	for arch, target := range map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"} {
		// cgo for Linux needs libghostty-vt and Zig's C compiler for it.
		build := `eval "$(tools/libghostty.sh ` + target + `)" && GOOS=linux GOARCH=` + arch + ` go build -o "$1" ./cmd/rex`
		cmd := exec.Command("sh", "-c", build, "sh", filepath.Join(out, "rex-linux-"+arch))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			log.Fatal(err)
		}
	}
}

// The ConPTY package whose OpenConsole.exe Rex 1.0.2-preview.2 ships,
// byte for byte, and the SHA-256 of the package.
const (
	conPTYVersion = "1.25.260930003"
	conPTYSum     = "02b07b349af66d801159bdf9e440d4a1ce78bb951f37fc8609731665afdae7ee"
)

// openConsoleLicence is the notice Rex ships beside OpenConsole.exe:
// the package names its licence, MIT, but holds no copy of it.
//
//go:embed LICENSE-OpenConsole.txt
var openConsoleLicence []byte

// openConsole puts Windows Terminal's console host, from the ConPTY
// package, and its licence in each of dirs. A server hosts its
// terminals' consoles in the OpenConsole.exe beside its executable, as
// Rex's does, and otherwise in Windows's own.
func openConsole(dirs ...string) error {
	pkg, err := conPTYPackage()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		return err
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	f, err := zr.Open("build/native/runtimes/" + arch + "/OpenConsole.exe")
	if err != nil {
		return fmt.Errorf("the ConPTY package's OpenConsole.exe for %s: %w", runtime.GOARCH, err)
	}
	exe, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		if err := os.WriteFile(filepath.Join(dir, "OpenConsole.exe"), exe, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "LICENSE-OpenConsole.txt"), openConsoleLicence, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// conPTYPackage is the ConPTY package, downloaded once into the per-user
// cache tools/libghostty.sh keeps, and checked against conPTYSum each
// time it is read.
func conPTYPackage() ([]byte, error) {
	dir := os.Getenv("GOREX_CACHE")
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(cache, "gorex")
	}
	name := "microsoft.windows.console.conpty." + conPTYVersion + ".nupkg"
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	cached := err == nil
	if !cached {
		resp, err := http.Get("https://api.nuget.org/v3-flatcontainer/microsoft.windows.console.conpty/" + conPTYVersion + "/" + name)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("downloading %s: %s", name, resp.Status)
		}
		if b, err = io.ReadAll(resp.Body); err != nil {
			return nil, err
		}
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != conPTYSum {
		return nil, fmt.Errorf("%s has SHA-256 %x, not %s", path, sum, conPTYSum)
	}
	if !cached {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return nil, err
		}
	}
	return b, nil
}
