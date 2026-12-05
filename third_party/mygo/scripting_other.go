//go:build !darwin

package mygo

import "github.com/egoist/mygo/internal/platform"

func setScripting(platform.Scripting)            {}
func handleService(string, func([]string) error) {}
