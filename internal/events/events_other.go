//go:build !windows && !linux

package events

import "fmt"

func newCollector() (Collector, error) {
	return nil, fmt.Errorf("%w: macOS Endpoint Security requires an Apple entitlement and a signed binary", ErrUnsupported)
}
