package toolkit

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
)

func TestProbeTCPPortLatency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if d, err := ProbeTCPPortLatency(ln.Addr().String(), time.Second); err != nil || d <= 0 {
		t.Fatalf("open port: %v %v", d, err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if _, err := ProbeTCPPortLatency(addr, 300*time.Millisecond); err == nil {
		t.Fatal("closed port reported reachable")
	}
}

func TestScanSecurityRisksRuns(t *testing.T) {
	prov := platform.New()
	defer prov.Close()
	if _, err := ScanSecurityRisks(context.Background(), prov); err != nil {
		t.Fatalf("risk scan failed: %v", err)
	}
}

func TestDiskCleanupDoesNotDeleteUnknownTargets(t *testing.T) {
	if n, _ := ExecuteDiskCleanup([]string{"../../etc", "no-such-target", ""}); n != 0 {
		t.Fatalf("unknown ids deleted %d files", n)
	}
}

type fakeProv struct {
	hal.Provider // other methods are never reached by the fileless check
	procs        []hal.ProcessSnapshot
}

func (f fakeProv) ListProcesses(context.Context) ([]hal.ProcessSnapshot, error) { return f.procs, nil }

func TestFilelessExecutionFinding(t *testing.T) {
	prov := fakeProv{procs: []hal.ProcessSnapshot{
		{PID: 500, Name: "evil", ExePath: "/tmp/x (deleted)"},
		{PID: 501, Name: "m", ExePath: "/memfd:payload (deleted)"},
	}}
	fs, err := ScanSecurityRisks(context.Background(), prov)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %+v", err, fs)
	}
	for _, f := range fs {
		if f.Category != "fileless_execution" || f.Severity != "high" {
			t.Fatalf("%+v", f)
		}
	}
}
