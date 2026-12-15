//go:build linux && ebpf

package events

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Runs the real eBPF collector; skipped when the kernel or privileges do not allow it.
func TestEBPFCollectorSeesExec(t *testing.T) {
	os.Setenv("OVERTOP_LINUX_COLLECTOR", "ebpf")
	defer os.Unsetenv("OVERTOP_LINUX_COLLECTOR")
	col, err := New()
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan struct{})
	got := make(chan Event, 64)
	errCh := make(chan error, 1)
	go func() {
		errCh <- col.Run(ctx, func() { close(readyCh) }, func(e Event) {
			select {
			case got <- e:
			default:
			}
		})
	}()
	select {
	case <-readyCh:
	case err := <-errCh:
		t.Skipf("eBPF unavailable here: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("collector never became ready")
	}
	if err := exec.Command("/bin/true").Run(); err != nil {
		t.Skip(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case e := <-got:
			if e.Kind == ProcessStart && e.Image != "" {
				t.Logf("saw exec of %s pid=%d", e.Image, e.PID)
				return
			}
		case <-deadline:
			t.Fatal("no exec event from eBPF")
		}
	}
}
