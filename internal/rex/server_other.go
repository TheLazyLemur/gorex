//go:build !darwin && !freebsd && !linux && !windows

package rex

import "errors"

var errUnsupported = errors.New("rex: the session server runs on macOS, Linux and Windows")

func Serve(string) error { return errUnsupported }

func Spawn(...string) error { return errUnsupported }

func processAlive(int) bool { return false }

func hostInfo() HostInfo { return HostInfo{} }

func inspect(int) procInfo { return procInfo{} }

func machineID() string { return "" }
