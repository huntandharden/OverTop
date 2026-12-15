//go:build !windows

package gui

import "context"

func runningDistros(context.Context) []string { return nil }
