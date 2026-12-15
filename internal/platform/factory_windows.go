//go:build windows

package platform

import (
	"github.com/huntandharden/OverTop/internal/hal"
	winplat "github.com/huntandharden/OverTop/internal/platform/windows"
)

// New returns the active OS-native hal.Provider.
func New() hal.Provider {
	return winplat.NewProvider()
}
