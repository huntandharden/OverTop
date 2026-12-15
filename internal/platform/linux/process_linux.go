package linux

import (
	"context"
	"fmt"
	"github.com/huntandharden/OverTop/internal/hal"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func (p *Provider) ns(ticks uint64) uint64 {
	return ticks/p.hz*1e9 + ticks%p.hz*1e9/p.hz
}

// Field 2 can itself contain spaces and parentheses. The fields after the
// last ')' begin with state, numbered 3 in proc_pid_stat.
func (p *Provider) parseStat(data string) (hal.ProcessSnapshot, int32, error) {
	var s hal.ProcessSnapshot
	l, r := strings.IndexByte(data, '('), strings.LastIndexByte(data, ')')
	if l < 2 || r <= l {
		return s, 0, fmt.Errorf("invalid proc stat record")
	}
	f := strings.Fields(data[r+1:])
	if len(f) < 22 {
		return s, 0, fmt.Errorf("incomplete proc stat record")
	}
	s.PID = uint32(num(strings.TrimSpace(data[:l])))
	s.PPID = uint32(num(f[1]))
	s.Name = data[l+1 : r]
	s.AppName = s.Name
	switch f[0] {
	case "R":
		s.Status = "running"
	case "S", "I":
		s.Status = "sleeping"
	case "D":
		s.Status = "blocked"
	case "Z":
		s.Status = "zombie"
	case "T", "t":
		s.Status = "suspended"
	default:
		s.Status = f[0]
	}
	s.CPUTimeUserNs = p.ns(num(f[11]))
	s.CPUTimeKernelNs = p.ns(num(f[12]))
	prio, _ := strconv.ParseInt(f[15], 10, 32)
	nice, _ := strconv.Atoi(f[16])
	s.Priority = hal.PriorityNormal
	if nice > 0 {
		s.Priority = hal.PriorityBelowNormal
	} else if nice < 0 {
		s.Priority = hal.PriorityAboveNormal
	}
	s.ThreadCount = uint32(num(f[17]))
	s.StartTime = p.boot.Add(time.Duration(p.ns(num(f[19]))))
	s.VirtualBytes = num(f[20])
	s.WorkingSetBytes = num(f[21]) * uint64(os.Getpagesize())
	s.IsProtected = s.PID <= 1 || int(s.PID) == os.Getpid()
	return s, int32(prio), nil
}

func (p *Provider) stat(dir string) (hal.ProcessSnapshot, int32, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return hal.ProcessSnapshot{}, 0, err
	}
	return p.parseStat(string(b))
}

func (p *Provider) ListProcesses(ctx context.Context) ([]hal.ProcessSnapshot, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := make([]hal.ProcessSnapshot, 0, len(entries))
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !e.IsDir() || num(e.Name()) == 0 {
			continue
		}
		dir := "/proc/" + e.Name()
		s, _, err := p.stat(dir)
		if err != nil || s.PID == 0 {
			continue
		}
		for _, line := range lines(dir + "/io") {
			if v, ok := strings.CutPrefix(line, "read_bytes: "); ok {
				s.IOReadBytes = num(v)
			}
			if v, ok := strings.CutPrefix(line, "write_bytes: "); ok {
				s.IOWriteBytes = num(v)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func (p *Provider) InspectProcess(ctx context.Context, pid uint32) (*hal.ProcessInspection, error) {
	pf, err := p.InspectProcessForensics(ctx, pid)
	if err != nil {
		return nil, err
	}
	return pf.Inspection, nil
}
func (p *Provider) InspectProcessForensics(ctx context.Context, pid uint32) (*hal.ProcessForensics, error) {
	dir := fmt.Sprintf("/proc/%d", pid)
	s, _, err := p.stat(dir)
	if err != nil {
		return nil, err
	}
	exe, _ := os.Readlink(dir + "/exe")
	cwd, _ := os.Readlink(dir + "/cwd")
	info := &hal.ProcessInspection{PID: pid, Name: s.Name, ExePath: exe, InspectNote: "Linux · procfs · read-only"}
	tasks, _ := os.ReadDir(dir + "/task")
	for _, e := range tasks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t, priority, err := p.stat(dir + "/task/" + e.Name())
		if err != nil {
			continue
		}
		info.Threads = append(info.Threads, hal.ThreadDetail{TID: t.PID, Name: t.Name, State: t.Status, Priority: priority, CPUTimeMs: (t.CPUTimeUserNs + t.CPUTimeKernelNs) / 1e6})
	}
	check, _, err := p.stat(dir)
	if err != nil || check.StartTime != s.StartTime {
		return nil, fmt.Errorf("process changed during inspection")
	}
	return &hal.ProcessForensics{PID: pid, PPID: s.PPID, Name: s.Name, ExePath: exe, StartTime: s.StartTime,
		Architecture: runtime.GOARCH, Subsystem: "Linux", CurrentDir: cwd, Signature: hal.SignatureInfo{Status: "unknown"}, Inspection: info}, nil
}
