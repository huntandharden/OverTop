//go:build darwin

package darwin

import (
	"context"
	"fmt"
	"syscall"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/unix"
)

func (p *Provider) KillProcess(pid uint32, tree bool) error {
	if isProtectedMacProcess(pid, "") {
		return fmt.Errorf("refusing to terminate protected macOS system process PID %d", pid)
	}
	if tree {
		procs, err := p.ListProcesses(context.Background())
		if err == nil {
			for _, child := range findMacChildPIDs(procs, pid) {
				_ = unix.Kill(int(child), syscall.SIGTERM)
			}
		}
	}
	_ = p.ClearCPUCap(pid)
	if err := unix.Kill(int(pid), syscall.SIGTERM); err != nil {
		return unix.Kill(int(pid), syscall.SIGKILL)
	}
	return nil
}

func findMacChildPIDs(procs []hal.ProcessSnapshot, root uint32) []uint32 {
	children := make(map[uint32][]uint32)
	for _, ps := range procs {
		if ps.PID != 0 && ps.PID != ps.PPID {
			children[ps.PPID] = append(children[ps.PPID], ps.PID)
		}
	}
	var order []uint32
	var walk func(uint32)
	walk = func(cur uint32) {
		for _, ch := range children[cur] {
			walk(ch)
			order = append(order, ch)
		}
	}
	walk(root)
	return order
}

func (p *Provider) SuspendProcess(pid uint32) error {
	if isProtectedMacProcess(pid, "") {
		return fmt.Errorf("refusing to suspend protected macOS process PID %d", pid)
	}
	return unix.Kill(int(pid), syscall.SIGSTOP)
}

func (p *Provider) ResumeProcess(pid uint32) error {
	return unix.Kill(int(pid), syscall.SIGCONT)
}

func (p *Provider) SetPriority(pid uint32, class hal.PriorityClass) error {
	niceVal := 0
	switch class {
	case hal.PriorityIdle:
		niceVal = 19
	case hal.PriorityBelowNormal:
		niceVal = 10
	case hal.PriorityNormal:
		niceVal = 0
	case hal.PriorityAboveNormal:
		niceVal = -5
	case hal.PriorityHigh, hal.PriorityRealtime:
		niceVal = -15
	}
	return unix.Setpriority(unix.PRIO_PROCESS, int(pid), niceVal)
}

// SetEcoMode engages macOS Darwin Background QoS (PRIO_DARWIN_BG), which schedules
// the target process exclusively on Apple Silicon Efficiency (E) cores and throttles
// background disk & network I/O.
func (p *Provider) SetEcoMode(pid uint32, enabled bool) error {
	if !initLibSystem() {
		return fmt.Errorf("libSystem unavailable")
	}
	flag := int32(0)
	if enabled {
		flag = prioDarwinBG
	}
	rc := sysLib.setpriority(prioDarwinProcess, pid, flag)
	if rc != 0 {
		return fmt.Errorf("setpriority(PRIO_DARWIN_PROCESS, %d, 0x%x) failed (rc=%d)", pid, flag, rc)
	}
	return nil
}

// SetAffinity maps core placement requests onto macOS's P-Core / E-Core QoS architecture,
// since XNU intentionally omits arbitrary bitmask thread affinity in userspace.
func (p *Provider) SetAffinity(pid uint32, coreMask uint64) error {
	if p.eCores > 0 {
		eMask := (uint64(1) << uint(p.eCores)) - 1
		if coreMask != 0 && (coreMask&^eMask) == 0 {
			return p.SetEcoMode(pid, true)
		}
	}
	return p.SetEcoMode(pid, false)
}

// SetCPUCap enforces a hard CPU percentage ceiling on macOS using a high-frequency
// SIGSTOP/SIGCONT micro-duty-cycle goroutine.
func (p *Provider) SetCPUCap(pid uint32, maxPercent float64) error {
	if isProtectedMacProcess(pid, "") {
		return fmt.Errorf("refusing to throttle protected macOS process PID %d", pid)
	}
	if maxPercent < 2.0 {
		maxPercent = 2.0
	}
	if maxPercent >= 100.0 {
		return p.ClearCPUCap(pid)
	}

	_ = p.ClearCPUCap(pid)

	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	p.throttlers[pid] = cancel
	p.mu.Unlock()

	const quantum = 80 * time.Millisecond
	duty := maxPercent / 100.0
	onDur := time.Duration(float64(quantum) * duty)
	offDur := quantum - onDur

	go func() {
		defer func() {
			_ = unix.Kill(int(pid), syscall.SIGCONT)
		}()
		for {
			if err := unix.Kill(int(pid), syscall.SIGCONT); err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(onDur):
			}

			if err := unix.Kill(int(pid), syscall.SIGSTOP); err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(offDur):
			}
		}
	}()

	return nil
}

func (p *Provider) HasCPUCap(pid uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.throttlers[pid]
	return ok
}

func (p *Provider) ClearCPUCap(pid uint32) error {
	p.mu.Lock()
	cancel, ok := p.throttlers[pid]
	if ok {
		delete(p.throttlers, pid)
	}
	p.mu.Unlock()
	if ok {
		cancel()
		_ = unix.Kill(int(pid), syscall.SIGCONT)
	}
	return nil
}

// TrimWorkingSet lowers memory footprint priority via Darwin Background QoS on macOS
// (XNU does not expose an external EmptyWorkingSet syscall to userspace).
func (p *Provider) TrimWorkingSet(pid uint32) error {
	return p.SetEcoMode(pid, true)
}
