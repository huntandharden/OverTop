package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
)

func TestSQLiteSpikeAttributionAndEvents(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "history.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	sys := &hal.SystemSample{
		Timestamp:       now,
		CPUTotalPercent: 91.4,
		Memory: hal.MemoryStats{
			UsedBytes:   8 * 1024 * 1024 * 1024,
			UsedPercent: 64.0,
		},
		ForegroundPID: 420,
	}
	procs := []hal.ProcessSnapshot{
		{PID: 9001, Name: "compiler.exe", AppName: "Toolchain", CPUPercent: 78.5, WorkingSetBytes: 512 * 1024 * 1024},
		{PID: 9002, Name: "indexer.exe", AppName: "IDE", CPUPercent: 12.1, WorkingSetBytes: 256 * 1024 * 1024},
	}

	if err := st.RecordSample(ctx, sys, procs); err != nil {
		t.Fatalf("RecordSample failed: %v", err)
	}

	pts, err := st.QueryTimeline(ctx, now.Add(-time.Minute), 100)
	if err != nil {
		t.Fatalf("QueryTimeline failed: %v", err)
	}
	if len(pts) != 1 || pts[0].CPUPercent != 91.4 {
		t.Fatalf("unexpected timeline points: %+v", pts)
	}

	culprits, err := st.AttributeSpike(ctx, now, 2*time.Second)
	if err != nil {
		t.Fatalf("AttributeSpike failed: %v", err)
	}
	if len(culprits) < 2 || culprits[0].PID != 9001 {
		t.Fatalf("expected PID 9001 as top spike culprit, got %+v", culprits)
	}

	if err := st.RecordEvent(ctx, GovernorEvent{
		DryRun:      true,
		Category:    "cpu_ladder",
		PID:         9001,
		ProcessName: "compiler.exe",
		Action:      "eco_qos",
		Details:     "Dry-run stage 2 triggered",
	}); err != nil {
		t.Fatalf("RecordEvent failed: %v", err)
	}

	events, err := st.ListEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListEvents failed: %v", err)
	}
	if len(events) != 1 || !events[0].DryRun || events[0].PID != 9001 {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestSpecialPathAndWholeWindowPeak(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Örnek #1 %23")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "test.db")
	s, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	t0 := time.Unix(1700000000, 0)
	for i := 0; i <= 1200; i++ {
		cpu := 65.0
		if i == 1200 {
			cpu = 99
		}
		var procs []hal.ProcessSnapshot
		if i < 2 {
			procs = []hal.ProcessSnapshot{{PID: 701, CPUPercent: float64(50 - 49*i), WorkingSetBytes: uint64(50+450*i) << 20, IOReadPerSec: float64(i)}}
		}
		if err := s.RecordSample(ctx, &hal.SystemSample{Timestamp: t0.Add(time.Duration(i) * time.Second), CPUTotalPercent: cpu}, procs); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	s, err = Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peak, err := s.Peak(ctx, t0)
	if err != nil || peak == nil || peak.CPUPercent != 99 {
		t.Fatalf("peak %v %v", peak, err)
	}
	rows, err := s.AttributeSpike(ctx, t0, time.Second*4)
	if err != nil || len(rows) != 1 || !rows[0].Timestamp.Equal(t0) || !rows[0].MemoryPeakTime.Equal(t0.Add(time.Second)) || !rows[0].IOPeakTime.Equal(rows[0].MemoryPeakTime) {
		t.Fatalf("times %v %v", rows, err)
	}
}
