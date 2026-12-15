//go:build linux && ebpf

package events

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// eBPF process collector, compiled only with `-tags ebpf`.
//
// Why cilium/ebpf: it is the de-facto pure-Go (no cgo, no libbpf) loader, maintained by the
// Cilium/Isovalent and Cloudflare teams, and ships an assembler so the two tiny programs below
// need no clang/bpf2go step. The default build does not import it; the proc-connector collector
// stays the default and this one is chosen only when built with the tag and selected via
// OVERTOP_LINUX_COLLECTOR=ebpf.
//
// The programs attach to the sched:sched_process_exec and sched:sched_process_exit tracepoints
// and write {kind u64, pid_tgid u64} records into a BPF ring buffer (kernel >= 5.8, root or
// CAP_BPF+CAP_PERFMON). Records carry no strings: the userspace side enriches exec events
// from /proc, with the same inherent race as the proc connector.

type ebpfCollector struct{}

func init() { ebpfFactory = func() (Collector, error) { return ebpfCollector{}, nil } }

func (ebpfCollector) Name() string { return "linux-ebpf" }

const (
	kindExec = 1
	kindExit = 2
)

func tracepointProgram(kind int64, rb *ebpf.Map) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Type:    ebpf.TracePoint,
		License: "Dual MIT/GPL",
		Instructions: asm.Instructions{
			asm.FnGetCurrentPidTgid.Call(),
			asm.StoreMem(asm.RFP, -8, asm.R0, asm.DWord),
			asm.Mov.Imm(asm.R1, int32(kind)),
			asm.StoreMem(asm.RFP, -16, asm.R1, asm.DWord),
			asm.LoadMapPtr(asm.R1, rb.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.Mov.Imm(asm.R3, 16),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnRingbufOutput.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
}

func (ebpfCollector) Run(ctx context.Context, ready func(), emit func(Event)) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("raise memlock limit: %w", err)
	}
	rb, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 1 << 20})
	if err != nil {
		return fmt.Errorf("create ring buffer (kernel >= 5.8 and root required): %w", err)
	}
	defer rb.Close()

	for _, t := range []struct {
		name string
		kind int64
	}{{"sched_process_exec", kindExec}, {"sched_process_exit", kindExit}} {
		prog, err := ebpf.NewProgram(tracepointProgram(t.kind, rb))
		if err != nil {
			return fmt.Errorf("load %s program: %w", t.name, err)
		}
		defer prog.Close()
		l, err := link.Tracepoint("sched", t.name, prog, nil)
		if err != nil {
			return fmt.Errorf("attach %s: %w", t.name, err)
		}
		defer l.Close()
	}

	rd, err := ringbuf.NewReader(rb)
	if err != nil {
		return err
	}
	defer rd.Close()
	go func() { <-ctx.Done(); rd.Close() }()
	ready()

	images := map[uint32]string{}
	for {
		rec, err := rd.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ring buffer read: %w", err)
		}
		if len(rec.RawSample) < 16 {
			continue
		}
		kind := *(*uint64)(unsafe.Pointer(&rec.RawSample[0]))
		pidTgid := *(*uint64)(unsafe.Pointer(&rec.RawSample[8]))
		tgid, tid := uint32(pidTgid>>32), uint32(pidTgid)
		if tgid != tid { // exec/exit of a non-leader thread
			continue
		}
		switch kind {
		case kindExec:
			e := Event{Time: time.Now(), Kind: ProcessStart, PID: tgid}
			e.Image, e.CommandLine, e.PPID = describeProc(tgid)
			images[tgid] = e.Image
			emit(e)
		case kindExit:
			emit(Event{Time: time.Now(), Kind: ProcessExit, PID: tgid, Image: images[tgid]})
			delete(images, tgid)
		}
	}
}
