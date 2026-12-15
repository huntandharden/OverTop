package core

import (
	"context"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
)

func TestTreeAndAppGroupingCycleSafe(t *testing.T) {
	procs := []hal.ProcessSnapshot{
		{PID: 100, PPID: 1, Name: "browser", AppName: "Browser", CPUPercent: 5.0, WorkingSetBytes: 200},
		{PID: 101, PPID: 100, Name: "browser-gpu", AppName: "Browser", CPUPercent: 20.0, WorkingSetBytes: 400},
		{PID: 102, PPID: 100, Name: "browser-tab", AppName: "Browser", CPUPercent: 15.0, WorkingSetBytes: 300, IsEcoMode: true},
		// Intentional recycled PID cycle 200 <-> 201
		{PID: 200, PPID: 201, Name: "orphanA", AppName: "Orphan", CPUPercent: 1.0, WorkingSetBytes: 50},
		{PID: 201, PPID: 200, Name: "orphanB", AppName: "Orphan", CPUPercent: 1.0, WorkingSetBytes: 50},
	}

	tree := BuildProcessTree(procs)
	if len(tree) != 1 {
		t.Fatalf("expected 1 non-cyclic root, got %d", len(tree))
	}
	if tree[0].SubtreeCPU != 40.0 || tree[0].SubtreeMemBytes != 900 {
		t.Fatalf("unexpected subtree rollup: cpu=%v mem=%v", tree[0].SubtreeCPU, tree[0].SubtreeMemBytes)
	}

	apps := GroupByApp(procs)
	if len(apps) != 2 || apps[0].AppName != "Browser" || apps[0].ProcessCount != 3 || apps[0].EcoProcessCount != 1 {
		t.Fatalf("unexpected app groups: %+v", apps)
	}
}

func TestLivePlatformSampling(t *testing.T) {
	prov := platform.New()
	defer prov.Close()

	sampler := NewSampler(prov, nil, 30)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	ws, err := sampler.CollectPrimed(ctx, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("CollectPrimed failed: %v", err)
	}
	if ws.System == nil || len(ws.System.Cores) == 0 {
		t.Fatalf("expected non-empty system sample and cores")
	}
	if ws.System.Memory.TotalBytes == 0 {
		t.Fatalf("expected total RAM > 0")
	}
	if len(ws.Processes) == 0 {
		t.Fatalf("expected active processes > 0")
	}
}
