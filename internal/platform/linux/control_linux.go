package linux

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/huntandharden/OverTop/internal/hal"
)

func checkTarget(pid uint32) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to act on PID %d", pid)
	}
	if int(pid) == os.Getpid() {
		return fmt.Errorf("refusing to act on OverTop itself")
	}
	return nil
}

// childrenOf returns the direct children of pid by scanning /proc/*/stat.
func childrenOf(pid uint32) []uint32 {
	ents, _ := os.ReadDir("/proc")
	var kids []uint32
	for _, e := range ents {
		c, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:])
		if len(f) > 1 {
			if pp, _ := strconv.ParseUint(f[1], 10, 32); uint32(pp) == pid {
				kids = append(kids, uint32(c))
			}
		}
	}
	return kids
}

func killTree(pid uint32, depth int) {
	if depth > 32 {
		return
	}
	for _, c := range childrenOf(pid) {
		killTree(c, depth+1)
	}
	_ = syscall.Kill(int(pid), syscall.SIGKILL)
}

func (*Provider) KillProcess(pid uint32, tree bool) error {
	if err := checkTarget(pid); err != nil {
		return err
	}
	if tree {
		killTree(pid, 0)
		return nil
	}
	return syscall.Kill(int(pid), syscall.SIGKILL)
}

func (*Provider) SuspendProcess(pid uint32) error {
	if err := checkTarget(pid); err != nil {
		return err
	}
	return syscall.Kill(int(pid), syscall.SIGSTOP)
}

func (*Provider) ResumeProcess(pid uint32) error {
	if err := checkTarget(pid); err != nil {
		return err
	}
	return syscall.Kill(int(pid), syscall.SIGCONT)
}

var niceValues = map[hal.PriorityClass]int{
	hal.PriorityIdle: 19, hal.PriorityBelowNormal: 10, hal.PriorityNormal: 0,
	hal.PriorityAboveNormal: -5, hal.PriorityHigh: -10, hal.PriorityRealtime: -20,
}

// SetPriority maps the portable priority classes onto nice values. Lowering priority
// works unprivileged; raising it needs CAP_SYS_NICE and fails with EACCES otherwise.
func (*Provider) SetPriority(pid uint32, class hal.PriorityClass) error {
	if err := checkTarget(pid); err != nil {
		return err
	}
	n, ok := niceValues[class]
	if !ok {
		return fmt.Errorf("unknown priority class %q", class)
	}
	return syscall.Setpriority(syscall.PRIO_PROCESS, int(pid), n)
}
