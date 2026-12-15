//go:build windows

package windows

import (
	"context"
	"github.com/huntandharden/OverTop/internal/hal"
	"os"
	"testing"
	"unsafe"
)

func TestBulkProcessIdentity(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("32-bit uses Toolhelp")
	}
	p := NewProvider()
	defer p.Close()
	ctx := context.Background()
	self := uint32(os.Getpid())
	find := func(rows []hal.ProcessSnapshot) hal.ProcessSnapshot {
		for _, ps := range rows {
			if ps.PID == self {
				return ps
			}
		}
		t.Fatal("current process missing")
		return hal.ProcessSnapshot{}
	}
	ref, err := p.toolhelpProcesses(ctx, 0, 256)
	if err != nil {
		t.Fatal(err)
	}
	current := find(ref)
	for i := 0; i < 5; i++ {
		p.tick++
		if i == 2 {
			stale := p.statics[self]
			stale.create.LowDateTime++
			stale.exePath = "not-current"
			p.statics[self] = stale
		}
		rows, ok := p.bulkProcesses(ctx, 0, 256)
		if !ok {
			t.Fatal("bulk query fell back")
		}
		ps := find(rows)
		if ps.Name != current.Name || ps.PPID != current.PPID || ps.ExePath != current.ExePath || ps.StartTime.IsZero() || !ps.StartTime.Equal(current.StartTime) || ps.WorkingSetBytes == 0 || ps.PrivateBytes == 0 || ps.HandleCount == 0 || ps.CPUTimeKernelNs < current.CPUTimeKernelNs || ps.IOReadBytes < current.IOReadBytes {
			t.Fatalf("identity or counters inconsistent at sample %d", i)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.ListProcesses(cancelled); err != context.Canceled {
		t.Fatal("cancellation ignored")
	}
}
