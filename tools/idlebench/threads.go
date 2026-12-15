package main

import (
	"fmt"
	"sort"
	"time"
)

// threadCPU maps thread id to cumulative CPU time (kernel+user) and a label.
type threadCPU struct {
	cpu   time.Duration
	label string
}

// printThreads shows which threads of pid used CPU between two snapshots.
func printThreads(before, after map[uint32]threadCPU, window time.Duration) {
	type row struct {
		id  uint32
		pct float64
		l   string
	}
	var rows []row
	for id, a := range after {
		b := before[id]
		d := a.cpu - b.cpu
		if d <= 0 {
			continue
		}
		rows = append(rows, row{id, float64(d) / float64(window) * 100, a.label})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].pct > rows[j].pct })
	fmt.Printf("busiest threads of the target process (cpu %% of one core):\n")
	for i, r := range rows {
		if i == 8 {
			break
		}
		fmt.Printf("  tid %-6d cpu %5.2f%%  %s\n", r.id, r.pct, r.l)
	}
	if len(rows) == 0 {
		fmt.Println("  (none above zero)")
	}
}
