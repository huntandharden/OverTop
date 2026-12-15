package version

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var raw string
var Current = strings.TrimSpace(raw)
