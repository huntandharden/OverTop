//go:build darwin

package platform

import (
	"github.com/huntandharden/OverTop/internal/hal"
	macplat "github.com/huntandharden/OverTop/internal/platform/darwin"
)

// New returns the active OS-native hal.Provider.
func New() hal.Provider {
	return macplat.NewProvider()
}
