package engine

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

func TestEmbeddedEngineAndLocalIPC(t *testing.T) {
	tmp := t.TempDir()
	env, err := portable.Resolve(true, tmp)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if runtime.GOOS == "windows" {
		env.SocketOrPipe = fmt.Sprintf(`\\.\pipe\overtop-test-%d`, time.Now().UnixNano())
	}

	cfg, err := portable.LoadOrInitConfig(env.ConfigPath)
	if err != nil {
		t.Fatalf("LoadOrInitConfig failed: %v", err)
	}
	cfg.Sampling.IntervalMs = 250

	st, err := storage.Open(env.DatabasePath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	prov := platform.New()
	defer prov.Close()

	sampler := core.NewSampler(prov, st, 60)
	eng := New(env, cfg, sampler, st)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := eng.Start(ctx, true); err != nil {
		t.Fatalf("Engine.Start failed: %v", err)
	}
	defer eng.Stop()

	// Wait briefly for IPC listener readiness
	time.Sleep(120 * time.Millisecond)

	resp, err := CallIPC(env.SocketOrPipe, IPCRequest{Command: CmdGetStatus}, 2*time.Second)
	if err != nil {
		t.Fatalf("CallIPC(CmdGetStatus) failed: %v", err)
	}
	if resp.Status == nil || !resp.Status.Running || !resp.Status.DryRun || resp.Status.SamplesCollected < 1 {
		t.Fatalf("unexpected engine status over IPC: %+v", resp.Status)
	}

	snapResp, err := CallIPC(env.SocketOrPipe, IPCRequest{Command: CmdGetSnapshot}, 2*time.Second)
	if err != nil {
		t.Fatalf("CallIPC(CmdGetSnapshot) failed: %v", err)
	}
	if snapResp.Snapshot == nil || len(snapResp.Snapshot.Processes) == 0 {
		t.Fatalf("expected non-empty WorkspaceSnapshot over IPC")
	}
}
