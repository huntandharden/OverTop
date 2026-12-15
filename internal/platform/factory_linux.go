package platform

import (
	"github.com/huntandharden/OverTop/internal/hal"
	linuxplat "github.com/huntandharden/OverTop/internal/platform/linux"
)

func New() hal.Provider { return linuxplat.NewProvider() }
