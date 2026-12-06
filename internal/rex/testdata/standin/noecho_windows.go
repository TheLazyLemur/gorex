package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// noEcho turns its console's echo off, leaving its line input.
func noEcho() error {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return err
	}
	return windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
}
