// Package snapshot captures a coarse, platform-independent picture of what runs and
// persists on a machine and diffs two pictures ("what changed since the baseline?").
package snapshot

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
)

// Snapshot holds one entry per item, keyed by a stable identity string.
type Snapshot struct {
	TakenAt  time.Time                    `json:"taken_at"`
	Host     string                       `json:"host,omitempty"`
	Sections map[string]map[string]string `json:"sections"` // section -> key -> description
	Errors   map[string]string            `json:"errors,omitempty"`
}

// Section names (stable: part of the saved-file format).
const (
	SecProcesses = "processes"
	SecPorts     = "listening_ports"
	SecServices  = "services"
	SecStartup   = "startup_items"
	SecTasks     = "scheduled_tasks"
)

// Capture collects every section it can. A section the platform cannot provide is
// recorded in Errors and left empty, so a diff never reports it as "everything removed".
func Capture(ctx context.Context, p hal.Provider) *Snapshot {
	s := &Snapshot{TakenAt: time.Now().UTC(), Sections: map[string]map[string]string{}, Errors: map[string]string{}}
	put := func(name string, err error, fill func(m map[string]string)) {
		if err != nil {
			s.Errors[name] = err.Error()
			return
		}
		m := map[string]string{}
		fill(m)
		s.Sections[name] = m
	}
	procs, err := p.ListProcesses(ctx)
	put(SecProcesses, err, func(m map[string]string) {
		for _, pr := range procs {
			// PID alone is reused by the OS; start time makes the identity unique.
			m[fmt.Sprintf("%d@%d", pr.PID, pr.StartTime.Unix())] = strings.TrimSpace(pr.Name + " " + pr.ExePath)
		}
	})
	ports, err := p.ListPorts(ctx)
	put(SecPorts, err, func(m map[string]string) {
		for _, b := range ports {
			if b.State == "LISTEN" || strings.HasPrefix(b.Protocol, "udp") {
				m[fmt.Sprintf("%s/%s:%d", b.Protocol, b.LocalIP, b.LocalPort)] = fmt.Sprintf("pid=%d %s", b.PID, b.Process)
			}
		}
	})
	svcs, err := p.ListServices(ctx)
	put(SecServices, err, func(m map[string]string) {
		for _, v := range svcs {
			m[v.Name] = fmt.Sprintf("%s start=%s state=%s", v.BinaryPath, v.StartType, v.State)
		}
	})
	items, err := p.ListStartupItems(ctx)
	put(SecStartup, err, func(m map[string]string) {
		for _, it := range items {
			m[it.Location+"|"+it.Name] = fmt.Sprintf("%s enabled=%v", it.Command, it.Enabled)
		}
	})
	tasks, err := p.ListScheduledTasks(ctx)
	put(SecTasks, err, func(m map[string]string) {
		for _, t := range tasks {
			m[t.Path] = fmt.Sprintf("%s enabled=%v", t.Command, t.Enabled)
		}
	})
	if len(s.Errors) == 0 {
		s.Errors = nil
	}
	return s
}

// Change is one difference between two snapshots.
type Change struct {
	Section string `json:"section"`
	Kind    string `json:"kind"` // added, removed, changed
	Key     string `json:"key"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
}

// Diff lists changes from old to cur, sorted by section, kind and key. Sections missing
// from either side (not captured) are skipped.
func Diff(old, cur *Snapshot) []Change {
	var out []Change
	for sec, was := range old.Sections {
		now, ok := cur.Sections[sec]
		if !ok {
			continue
		}
		for k, v := range now {
			ov, existed := was[k]
			switch {
			case !existed:
				out = append(out, Change{Section: sec, Kind: "added", Key: k, After: v})
			case ov != v:
				out = append(out, Change{Section: sec, Kind: "changed", Key: k, Before: ov, After: v})
			}
		}
		for k, v := range was {
			if _, still := now[k]; !still {
				out = append(out, Change{Section: sec, Kind: "removed", Key: k, Before: v})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Section != b.Section {
			return a.Section < b.Section
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Key < b.Key
	})
	return out
}
