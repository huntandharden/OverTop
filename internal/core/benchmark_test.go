package core

import (
	"context"
	"fmt"
	"github.com/huntandharden/OverTop/internal/hal"
	"testing"
	"time"
)

type fixtureProvider struct {
	hal.Provider
	ps []hal.ProcessSnapshot
}

func (p fixtureProvider) SampleSystem(context.Context) (*hal.SystemSample, error) {
	return &hal.SystemSample{Timestamp: time.Now()}, nil
}
func (p fixtureProvider) ListProcesses(context.Context) ([]hal.ProcessSnapshot, error) {
	return append([]hal.ProcessSnapshot(nil), p.ps...), nil
}

func BenchmarkCollect400(b *testing.B) {
	ps := make([]hal.ProcessSnapshot, 400)
	for i := range ps {
		ps[i] = hal.ProcessSnapshot{PID: uint32(i + 10), Name: "sample.exe", AppName: fmt.Sprintf("App%d", i%100), CPUPercent: float64(i % 7)}
	}
	s := NewSampler(fixtureProvider{ps: ps}, nil, 300)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Collect(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

func TestHistoryWrapAndGroupIsolation(t *testing.T) {
	provider := fixtureProvider{ps: []hal.ProcessSnapshot{{PID: 1, Name: "A"}, {PID: 2, Name: "B"}, {PID: 3, Name: "A"}}}
	s := NewSampler(provider, nil, 3)
	var want []*hal.SystemSample
	for i := 0; i < 8; i++ {
		ws, err := s.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, ws.System)
		history := s.RecentHistory()
		if len(history) != min(i+1, 3) {
			t.Fatal("history size")
		}
		for j, p := range history {
			if p != want[len(want)-len(history)+j] {
				t.Fatal("history order")
			}
		}
		for _, g := range ws.Apps {
			if len(g.Processes) != cap(g.Processes) {
				t.Fatal("group extends into another slice")
			}
			for _, p := range g.Processes {
				if p.Name != g.AppName {
					t.Fatal("mixed groups")
				}
			}
		}
	}
}
