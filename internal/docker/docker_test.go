package docker

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestDemuxDockerLogStreamAndComposeGrouping(t *testing.T) {
	var buf bytes.Buffer
	writeFrame := func(stream byte, line string) {
		var hdr [8]byte
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(line)))
		buf.Write(hdr[:])
		buf.WriteString(line)
	}
	writeFrame(1, "2026-12-13T10:00:01Z Server ready on :8080\n")
	writeFrame(2, "2026-12-13T10:00:02Z WARN slow query 142ms\n")

	lines := DemuxDockerLogStream(buf.Bytes())
	if len(lines) != 2 || lines[0] != "2026-12-13T10:00:01Z Server ready on :8080" {
		t.Fatalf("unexpected demuxed lines: %+v", lines)
	}

	var st rawDockerStats
	st.CPUStats.CPUUsage.TotalUsage = 250_000_000
	st.PreCPUStats.CPUUsage.TotalUsage = 150_000_000
	st.CPUStats.SystemCPUUsage = 2_000_000_000
	st.PreCPUStats.SystemCPUUsage = 1_000_000_000
	st.CPUStats.OnlineCPUs = 4
	st.MemoryStats.Usage = 300 * 1024 * 1024
	st.MemoryStats.Limit = 1024 * 1024 * 1024
	st.MemoryStats.Stats = map[string]uint64{"inactive_file": 44 * 1024 * 1024}

	cpuPct, memUsed, _, _ := CalculateContainerMetrics(st)
	if cpuPct < 39.9 || cpuPct > 40.1 {
		t.Fatalf("expected ~40%% container CPU, got %.2f%%", cpuPct)
	}
	if memUsed != 256*1024*1024 {
		t.Fatalf("expected 256 MiB active working set, got %d", memUsed)
	}

	groups := GroupByCompose([]ContainerSummary{
		{ID: "a1", Name: "web-1", State: "running", ComposeProject: "stack", CPUPercent: 12.5, MemUsedBytes: 100},
		{ID: "a2", Name: "db-1", State: "running", ComposeProject: "stack", CPUPercent: 7.5, MemUsedBytes: 200},
		{ID: "b1", Name: "redis-solo", State: "exited"},
	})
	if len(groups) != 2 || groups[0].Project != "stack" || groups[0].RunningCount != 2 || groups[0].TotalCPU != 20.0 {
		t.Fatalf("unexpected Compose groups: %+v", groups)
	}
}
