//go:build darwin

package mygo

import (
	"github.com/egoist/mygo/internal/darwin"
	"github.com/egoist/mygo/internal/platform"
)

func setScripting(s platform.Scripting)                     { darwin.SetScripting(s) }
func handleService(message string, fn func([]string) error) { darwin.HandleService(message, fn) }
