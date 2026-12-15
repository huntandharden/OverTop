package events

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type procConnCollector struct{}

// ebpfFactory is set by ebpf_linux.go when built with -tags ebpf.
var ebpfFactory func() (Collector, error)

// newCollector returns the proc connector by default. OVERTOP_LINUX_COLLECTOR=ebpf selects
// the eBPF collector when the binary was built with the ebpf tag.
func newCollector() (Collector, error) {
	if os.Getenv("OVERTOP_LINUX_COLLECTOR") == "ebpf" {
		if ebpfFactory == nil {
			return nil, fmt.Errorf("%w: this binary was built without the ebpf tag (go build -tags ebpf)", ErrUnsupported)
		}
		return ebpfFactory()
	}
	return procConnCollector{}, nil
}

func (procConnCollector) Name() string { return "linux-proc-connector" }

// Run subscribes to fork/exec/exit notifications. It needs CAP_NET_ADMIN (root); without
// it the subscription fails and Run returns the error so the caller can poll instead.
func (procConnCollector) Run(ctx context.Context, ready func(), emit func(Event)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM, syscall.NETLINK_CONNECTOR)
	if err != nil {
		return fmt.Errorf("netlink connector: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cnIdxProc, Pid: uint32(os.Getpid())}); err != nil {
		return fmt.Errorf("bind proc connector (root/CAP_NET_ADMIN required): %w", err)
	}
	if err := syscall.Sendto(fd, buildListenRequest(uint32(os.Getpid())), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("subscribe to proc events: %w", err)
	}
	// A receive timeout lets the loop notice ctx cancellation.
	tv := syscall.NsecToTimeval(int64(time.Second))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	ready()

	buf := make([]byte, 64*1024)
	images := map[uint32]string{}
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR || err == syscall.EWOULDBLOCK {
				continue
			}
			return fmt.Errorf("proc connector receive: %w", err)
		}
		for _, ev := range parseProcConn(buf[:n]) {
			if ev.pid != ev.tgid { // thread exec/exit, not a process
				continue
			}
			switch ev.what {
			case procEventExec:
				e := Event{Time: time.Now(), Kind: ProcessStart, PID: ev.tgid}
				e.Image, e.CommandLine, e.PPID = describeProc(ev.tgid)
				images[ev.tgid] = e.Image
				emit(e)
			case procEventExit:
				emit(Event{Time: time.Now(), Kind: ProcessExit, PID: ev.tgid, ExitCode: ev.exitCode, Image: images[ev.tgid]})
				delete(images, ev.tgid)
			}
		}
	}
	return nil
}

// describeProc reads what it can of a just-exec'd process; the process may already be
// gone, in which case the fields stay empty (an inherent race of this mechanism).
func describeProc(pid uint32) (image, cmdline string, ppid uint32) {
	p := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	if l, err := os.Readlink(p + "/exe"); err == nil {
		image = l
	}
	if b, err := os.ReadFile(p + "/cmdline"); err == nil {
		cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	if b, err := os.ReadFile(p + "/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PPid:"); ok {
				n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
				ppid = uint32(n)
			}
		}
	}
	return
}
