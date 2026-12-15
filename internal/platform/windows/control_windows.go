//go:build windows

package windows

import (
	"context"
	"fmt"
	"unsafe"

	"github.com/huntandharden/OverTop/internal/hal"
	"golang.org/x/sys/windows"
)

const (
	jobObjectCpuRateControlInformation = 15
	jobObjectCpuRateControlEnable      = 0x1
	jobObjectCpuRateControlHardCap     = 0x4
)

type jobObjectCpuRateControlInfo struct {
	ControlFlags uint32
	CpuRate      uint32 // 1..10000 (100 * percentage)
}

func (p *Provider) KillProcess(pid uint32, tree bool) error {
	if isProtectedWindowsProcess(pid, "") {
		return fmt.Errorf("refusing to terminate protected system process PID %d", pid)
	}
	if tree {
		procs, err := p.ListProcesses(context.Background())
		if err == nil {
			for _, child := range findChildPIDs(procs, pid) {
				_ = terminateSinglePID(child)
			}
		}
	}
	return terminateSinglePID(pid)
}

func terminateSinglePID(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

func findChildPIDs(procs []hal.ProcessSnapshot, root uint32) []uint32 {
	childrenMap := make(map[uint32][]uint32)
	for _, ps := range procs {
		if ps.PID != 0 && ps.PID != ps.PPID {
			childrenMap[ps.PPID] = append(childrenMap[ps.PPID], ps.PID)
		}
	}
	var order []uint32
	var visit func(uint32)
	visit = func(cur uint32) {
		for _, ch := range childrenMap[cur] {
			visit(ch)
			order = append(order, ch)
		}
	}
	visit(root)
	return order
}

func (p *Provider) SuspendProcess(pid uint32) error {
	if isProtectedWindowsProcess(pid, "") {
		return fmt.Errorf("refusing to suspend protected process PID %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	r1, _, _ := procNtSuspendProcess.Call(uintptr(h))
	if r1 != 0 {
		return fmt.Errorf("NtSuspendProcess status=0x%x", r1)
	}
	return nil
}

func (p *Provider) ResumeProcess(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	r1, _, _ := procNtResumeProcess.Call(uintptr(h))
	if r1 != 0 {
		return fmt.Errorf("NtResumeProcess status=0x%x", r1)
	}
	return nil
}

func (p *Provider) SetPriority(pid uint32, class hal.PriorityClass) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	var winClass uint32 = windows.NORMAL_PRIORITY_CLASS
	switch class {
	case hal.PriorityIdle:
		winClass = windows.IDLE_PRIORITY_CLASS
	case hal.PriorityBelowNormal:
		winClass = windows.BELOW_NORMAL_PRIORITY_CLASS
	case hal.PriorityNormal:
		winClass = windows.NORMAL_PRIORITY_CLASS
	case hal.PriorityAboveNormal:
		winClass = windows.ABOVE_NORMAL_PRIORITY_CLASS
	case hal.PriorityHigh:
		winClass = windows.HIGH_PRIORITY_CLASS
	case hal.PriorityRealtime:
		winClass = windows.REALTIME_PRIORITY_CLASS
	}
	return windows.SetPriorityClass(h, winClass)
}

func (p *Provider) SetEcoMode(pid uint32, enabled bool) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	state := processPowerThrottlingState{
		Version:     processPowerThrottlingCurrentVersion,
		ControlMask: processPowerThrottlingExecutionSpeed,
	}
	if enabled {
		state.StateMask = processPowerThrottlingExecutionSpeed
	} else {
		state.StateMask = 0
	}

	r1, _, callErr := procSetProcessInformation.Call(
		uintptr(h),
		processPowerThrottlingInfoClass,
		uintptr(unsafe.Pointer(&state)),
		unsafe.Sizeof(state),
	)
	if r1 == 0 {
		return fmt.Errorf("SetProcessInformation(EcoQoS): %w", callErr)
	}
	return nil
}

func (p *Provider) SetAffinity(pid uint32, coreMask uint64) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	r1, _, callErr := procSetProcessAffinityMask.Call(uintptr(h), uintptr(coreMask))
	if r1 == 0 {
		return fmt.Errorf("SetProcessAffinityMask: %w", callErr)
	}
	return nil
}

// SetCPUCap enforces a hard CPU percentage ceiling using a Windows Job Object.
func (p *Provider) SetCPUCap(pid uint32, maxPercent float64) error {
	if maxPercent < 1.0 {
		maxPercent = 1.0
	}
	if maxPercent > 100.0 {
		maxPercent = 100.0
	}

	p.mu.Lock()
	job, exists := p.jobHandles[pid]
	p.mu.Unlock()

	if !exists {
		procHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			return fmt.Errorf("open process for Job Object: %w", err)
		}
		defer windows.CloseHandle(procHandle)

		newJob, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return fmt.Errorf("CreateJobObject: %w", err)
		}
		if err := windows.AssignProcessToJobObject(newJob, procHandle); err != nil {
			_ = windows.CloseHandle(newJob)
			return fmt.Errorf("AssignProcessToJobObject (process may already belong to a non-nested job): %w", err)
		}
		p.mu.Lock()
		p.jobHandles[pid] = newJob
		p.mu.Unlock()
		job = newJob
	}

	info := jobObjectCpuRateControlInfo{
		ControlFlags: jobObjectCpuRateControlEnable | jobObjectCpuRateControlHardCap,
		CpuRate:      uint32(maxPercent * 100.0),
	}
	_, err := windows.SetInformationJobObject(
		job,
		jobObjectCpuRateControlInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		return fmt.Errorf("SetInformationJobObject(CpuRateControl): %w", err)
	}
	return nil
}

func (p *Provider) HasCPUCap(pid uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.jobHandles[pid]
	return ok
}

func (p *Provider) ClearCPUCap(pid uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	job, exists := p.jobHandles[pid]
	if !exists {
		return nil
	}
	info := jobObjectCpuRateControlInfo{}
	if _, err := windows.SetInformationJobObject(job, jobObjectCpuRateControlInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	delete(p.jobHandles, pid)
	return windows.CloseHandle(job)
}

func (p *Provider) TrimWorkingSet(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	r1, _, callErr := procK32EmptyWorkingSet.Call(uintptr(h))
	if r1 == 0 {
		return fmt.Errorf("K32EmptyWorkingSet: %w", callErr)
	}
	return nil
}

// ProfilePriority guards against PID reuse and concurrent changes. Only a
// normal-priority background process may be lowered, never boosted.
func (p *Provider) ProfilePriority(pid uint32, start int64, restore bool) error {
	if pid <= 4 || start <= 0 {
		return fmt.Errorf("invalid profile identity")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_SET_INFORMATION, false, pid)
	if err != nil {
		if restore && err == windows.ERROR_INVALID_PARAMETER {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		return err
	}
	if created.Nanoseconds() != start {
		if restore {
			return nil
		}
		return fmt.Errorf("process changed")
	}
	before, after := uint32(windows.NORMAL_PRIORITY_CLASS), uint32(windows.BELOW_NORMAL_PRIORITY_CLASS)
	if restore {
		before, after = after, before
	}
	prior, err := windows.GetPriorityClass(h)
	if err != nil {
		return err
	}
	if restore && prior == after {
		return nil
	}
	if !restore {
		fg := getForegroundPID()
		if fg == pid || fg == 0 {
			return fmt.Errorf("foreground unavailable")
		}
	}
	if prior != before {
		return fmt.Errorf("priority changed externally")
	}
	if err := windows.SetPriorityClass(h, after); err != nil {
		return err
	}
	check, err := windows.GetPriorityClass(h)
	if err != nil || check != after {
		if !restore {
			_ = windows.SetPriorityClass(h, before)
		}
		return fmt.Errorf("priority verification failed")
	}
	return nil
}
