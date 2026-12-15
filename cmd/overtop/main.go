package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/huntandharden/OverTop/internal/version"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/gui"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

var Version = version.Current

func main() {
	showVersion := flag.Bool("version", false, "Print OverTop GUI version and exit")
	selfCheck := flag.Bool("self-check", false, "Run headless portable environment check for CI and exit")
	forcePortable := flag.Bool("portable", false, "Force portable mode regardless of install location")
	dataDir := flag.String("data-dir", "", "Optional custom data directory")
	previewPort := flag.Int("preview-port", 0, "Optional headless localhost preview port (0 opens native desktop window)")
	readOnly := flag.Bool("read-only", os.Getenv("OVERTOP_READONLY") == "1", "Forensic mode: disable every state-changing action")
	cpuProfile := flag.String("cpuprofile", "", "Diagnostic: after 20s write a 60s CPU and allocation profile to <prefix>.cpu.pb.gz / .allocs.pb.gz")
	flag.Parse()
	if *cpuProfile != "" {
		startProfiling(*cpuProfile, 20*time.Second, 60*time.Second)
	}

	if *showVersion {
		fmt.Printf("OverTop GUI %s\n", Version)
		return
	}

	env, err := portable.Resolve(*forcePortable, *dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OverTop environment error: %v\n", err)
		os.Exit(1)
	}
	cfg, err := portable.LoadOrInitConfig(env.ConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OverTop config error: %v\n", err)
		os.Exit(1)
	}

	store, err := storage.Open(env.DatabasePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OverTop SQLite error: %v\n", err)
		os.Exit(1)
	}
	defer store.Close()

	prov := platform.New()
	defer prov.Close()

	sampler := core.NewSampler(prov, store, cfg.Sampling.RingBufferPoints)
	eng := engine.New(env, cfg, sampler, store)

	if *selfCheck {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := eng.Start(ctx, false); err != nil {
			fmt.Fprintf(os.Stderr, "OverTop engine self-check failed: %v\n", err)
			os.Exit(1)
		}
		defer eng.Stop()
		srv, err := gui.NewServer(env, cfg, eng)
		if err != nil {
			fmt.Fprintf(os.Stderr, "OverTop UI server init failed: %v\n", err)
			os.Exit(1)
		}
		url, err := srv.StartListener(ctx, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "OverTop UI loopback bind failed: %v\n", err)
			os.Exit(1)
		}
		st := eng.Status()
		ws := sampler.Latest()
		procCount := 0
		if ws != nil {
			procCount = len(ws.Processes)
		}
		fmt.Printf("OverTop Portable v%s OK | mode=%s | dry_run=%v | procs=%d | ui=%s\n",
			Version, st.Mode, st.DryRun, procCount, url[:22])
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := eng.Start(ctx, true); err != nil {
		fmt.Fprintf(os.Stderr, "OverTop engine start error: %v\n", err)
		os.Exit(1)
	}
	defer eng.Stop()

	uiSrv, err := gui.NewServer(env, cfg, eng)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OverTop UI init error: %v\n", err)
		os.Exit(1)
	}

	uiSrv.SetReadOnly(*readOnly)

	url, err := uiSrv.StartListener(ctx, *previewPort)
	if err != nil {
		fmt.Fprintf(os.Stderr, "OverTop UI listener error: %v\n", err)
		os.Exit(1)
	}

	stopTray := gui.StartSystemTray(ctx, func() string {
		st := eng.Status()
		ws := sampler.Latest()
		mode := "DRY-RUN"
		if !st.GovernorEnabled {
			mode = "OFF"
		} else if !st.DryRun {
			mode = "ENFORCE"
		}
		if ws != nil && ws.System != nil {
			return fmt.Sprintf("OverTop (%s) — CPU %.1f%% | RAM %.1f%% | %s",
				env.Mode, ws.System.CPUTotalPercent, ws.System.Memory.UsedPercent, mode)
		}
		return "OverTop Portable"
	})
	defer stopTray()
	defer uiSrv.Finish()

	if *previewPort > 0 {
		fmt.Printf("OVERTOP_UI_URL=%s\n", url)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		return
	}

	isDark := cfg.General.Theme != "light"
	if err := gui.OpenNativeWindow("OverTop — Every process tells a story.", url, env.DataDir, isDark); err != nil {
		fmt.Fprintf(os.Stderr, "OverTop window: %v\n", err)
	}
}
