package main

import (
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
)

func TestTreeAndSummarize(t *testing.T) {
	procs := []hal.ProcessSnapshot{{PID: 1, PPID: 0}, {PID: 10, PPID: 1}, {PID: 11, PPID: 10}, {PID: 20, PPID: 1}, {PID: 99, PPID: 98}}
	if got := tree(procs, 10); len(got) != 2 {
		t.Fatalf("tree(10) = %d procs, want 10 and 11", len(got))
	}
	// 0.5 s of CPU in a 100 s window = 0.5% of one core; 120 MiB peak.
	r := summarize(1_000_000_000, 1_500_000_000, 100*time.Second, 120<<20, 3)
	if r.CPUPercentOfOneCore < 0.49 || r.CPUPercentOfOneCore > 0.51 || r.PeakWorkingSetMB != 120 || !r.Pass() {
		t.Fatalf("%+v", r)
	}
	if summarize(0, 3_000_000_000, 100*time.Second, 10<<20, 1).Pass() { // 3% CPU
		t.Fatal("3% CPU must fail the 1% target")
	}
	if summarize(0, 0, 10*time.Second, 200<<20, 1).Pass() { // 200 MB
		t.Fatal("200 MB must fail the 150 MB target")
	}
}
