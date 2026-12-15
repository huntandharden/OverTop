package gui

import (
	"fmt"
	"testing"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
)

func BenchmarkDashboard400(b *testing.B) {
	ps := make([]hal.ProcessSnapshot, 400)
	for i := range ps {
		ps[i] = hal.ProcessSnapshot{PID: uint32(i + 10), Name: "sample.exe", ExePath: "example/bin/sample.exe", AppName: fmt.Sprintf("App%d", i%100), CPUPercent: float64(i % 7)}
	}
	ws := &core.WorkspaceSnapshot{System: &hal.SystemSample{}, Processes: ps, Apps: core.GroupByApp(ps)}
	cfg := portable.DefaultConfig()
	env := &portable.Environment{}
	prov := platform.New()
	defer prov.Close()
	eng := engine.New(env, cfg, core.NewSampler(prov, nil, 1), nil)
	srv, err := NewServer(env, cfg, eng)
	if err != nil {
		b.Fatal(err)
	}
	ch := make(chan []byte, 1)
	srv.subscribers[ch] = "overview"
	b.ResetTimer()
	var size int
	for i := 0; i < b.N; i++ {
		srv.broadcastTick(ws)
		size = len(<-ch)
	}
	b.ReportMetric(float64(size), "bytes/frame")
}

func TestTelemetryViews(t *testing.T) {
	ps := make([]hal.ProcessSnapshot, 400)
	for i := range ps {
		ps[i] = hal.ProcessSnapshot{PID: uint32(i + 1), Name: fmt.Sprint(i), ExePath: "example", Username: "sample"}
	}
	ws := &core.WorkspaceSnapshot{Processes: ps, Apps: core.GroupByApp(ps)}
	dashboard := uiFrame(ws, "overview")
	if dashboard["process_count"] != 400 || len(dashboard["processes"].([]processRow)) != 80 || dashboard["processes"].([]processRow)[0].ExePath != "" {
		t.Fatal("oversized summary or missing count")
	}
	rows := uiFrame(ws, "processes")["processes"].([]processRow)
	if len(rows) != 400 || rows[0].Username != "sample" {
		t.Fatal("process details incomplete")
	}
	if len(uiFrame(ws, "")["processes"].([]hal.ProcessSnapshot)) != 400 {
		t.Fatal("missing legacy view")
	}
}
