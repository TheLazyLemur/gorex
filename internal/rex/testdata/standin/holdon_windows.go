package main

import (
	"os"
	"os/signal"
)

// holdOn outlives Ctrl+C and Ctrl+Break: a console ends a program whose
// handler declines them, as Go's does for a signal it ignores, so they
// are taken, and dropped.
func holdOn() { signal.Notify(make(chan os.Signal, 1), os.Interrupt) }
