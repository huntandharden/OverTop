// Package events defines the native, OS-provided process event feed that replaces
// polling where the platform allows it: ETW on Windows, the kernel proc connector on
// Linux. macOS Endpoint Security needs an Apple entitlement and a signed binary, so
// it reports "unsupported" for now and callers fall back to polling.
package events

import (
	"context"
	"errors"
	"time"
)

type Kind string

const (
	ProcessStart Kind = "process_start"
	ProcessExit  Kind = "process_exit"
	ImageLoad    Kind = "image_load"
	FileOp       Kind = "file_op"
	RegistryOp   Kind = "registry_op"
	NetConnect   Kind = "net_connect"
	DNSQuery     Kind = "dns_query"
)

// Event is one exact (not sampled) occurrence. Fields the source cannot provide stay zero.
type Event struct {
	Time        time.Time
	Kind        Kind
	PID         uint32
	PPID        uint32
	Image       string // base name or full path, whatever the source delivers
	CommandLine string
	ExitCode    uint32
	TID         uint32
	Op          string // e.g. "Create", "Delete", "SetValue", "Connect", "Accept"
	Path        string // file path, registry key, image path or DNS name
	Remote      string // ip:port for network events
	Local       string
	ImageBase   uint64 // image_load: load address (0 when unknown)
	ImageSize   uint64
	Stack       []string // resolved call stack, innermost first (ETW stack tracing only)
}

// Collector streams events until ctx ends or a fatal error occurs.
type Collector interface {
	Name() string
	// Run calls ready exactly once when capture is live (so callers can stop polling),
	// then emit for every event. It returns nil on ctx cancellation.
	Run(ctx context.Context, ready func(), emit func(Event)) error
}

// ErrUnsupported means this platform or privilege level has no native feed.
var ErrUnsupported = errors.New("native event feed unavailable")

// New returns the platform collector. The returned collector may still fail in Run
// (for example without administrator/root rights); callers must handle that by falling back.
func New() (Collector, error) { return newCollector() }
