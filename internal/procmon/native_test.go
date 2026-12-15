package procmon

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/events"
	"github.com/huntandharden/OverTop/internal/platform"
)

// TestNativeProcessEvents starts a short-lived process, shorter than the 650 ms poll
// interval, and requires the exact event feed to have seen it. Skipped when no native
// feed is available (unprivileged run, unsupported platform).
func TestNativeProcessEvents(t *testing.T) {
	prov := platform.New()
	defer prov.Close()
	m := NewMonitor(prov, 5000)
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)
	defer func() { cancel(); m.Pause() }()

	deadline := time.Now().Add(3 * time.Second)
	for !m.NativeSource() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !m.NativeSource() {
		t.Skip("no native event feed in this environment")
	}
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Skip("cannot run /bin/true")
	}
	time.Sleep(500 * time.Millisecond)
	evs, _ := m.Query(5000)
	for _, e := range evs {
		if e.Category == CatProcess && e.Operation == "Process Create" && e.Source != "process" && e.Measurement == "event" {
			return
		}
	}
	t.Fatalf("short-lived process not captured by native feed (%d events)", len(evs))
}

// TestPauseStopsNativeFeed: stopping capture must also end the OS event feed, and capture
// must be restartable afterwards.
func TestPauseStopsNativeFeed(t *testing.T) {
	prov := platform.New()
	defer prov.Close()
	m := NewMonitor(prov, 5000)
	for round := 0; round < 2; round++ {
		m.Start(context.Background())
		deadline := time.Now().Add(3 * time.Second)
		for !m.NativeSource() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if !m.NativeSource() {
			t.Skip("no native event feed in this environment")
		}
		m.Pause()
		if m.IsCapturing() {
			t.Fatal("still capturing after Pause")
		}
		deadline = time.Now().Add(3 * time.Second)
		for m.NativeSource() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if m.NativeSource() {
			t.Fatalf("round %d: native feed still active 3s after Pause", round)
		}
	}
}

func TestNativeStackRidesInDetail(t *testing.T) {
	m := NewMonitor(platform.New(), 5000)
	m.recordNative("windows-etw", events.Event{Kind: events.FileOp, PID: 9, Image: `C:\x\a.exe`, Op: "Create", Path: `C:\t.txt`,
		Stack: []string{"ntdll.dll+0x10", "kernelbase.dll+0x20", "a.exe+0x30"}})
	evs, _ := m.Query(10)
	if len(evs) == 0 || !strings.Contains(evs[len(evs)-1].Detail, "Stack: ntdll.dll+0x10 < kernelbase.dll+0x20 < a.exe+0x30") {
		t.Fatalf("stack missing from detail: %+v", evs)
	}
}
