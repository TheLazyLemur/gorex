//go:build !darwin

package main

func rename(string) { panic("RENAME_TO is for macOS") }
