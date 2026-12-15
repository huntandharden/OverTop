package linux

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestStatWithParentheses(t *testing.T) {
	p := Provider{hz: 100, boot: time.Unix(1000, 0)}
	s, prio, err := p.parseStat("91 (x ) worker) R 23 0 0 0 0 0 0 0 0 0 125 42 0 0 20 0 8 0 555 40960 3")
	if err != nil || s.Name != "x ) worker" || s.PPID != 23 || s.CPUTimeUserNs != 1250000000 || s.CPUTimeKernelNs != 420000000 || s.ThreadCount != 8 || prio != 20 || s.WorkingSetBytes != uint64(3*os.Getpagesize()) || !s.StartTime.Equal(time.Unix(1005, 550000000)) {
		t.Fatalf("bad stat: %v %v", s, err)
	}
	if _, _, err = p.parseStat("1 (broken) S"); err == nil {
		t.Fatal("accepted truncated stat")
	}
}
func TestLocalMonitor(t *testing.T) {
	p := NewProvider()
	ctx := context.Background()
	s, err := p.SampleSystem(ctx)
	if err != nil || s.CPUTotalPercent < 0 || s.CPUTotalPercent > 100 || s.Memory.TotalBytes == 0 || len(s.Cores) == 0 {
		t.Fatalf("bad sample: %v", err)
	}
	self, err := p.InspectProcess(ctx, uint32(os.Getpid()))
	if err != nil || len(self.Threads) == 0 {
		t.Fatalf("self inspection: %v", err)
	}
	if delta(0, 100) != 0 {
		t.Fatal("counter reset")
	}
}
