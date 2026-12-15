//go:build !windows

package gui

import "context"

func StartSystemTray(_ context.Context, _ func() string) func() {
	return func() {}
}
