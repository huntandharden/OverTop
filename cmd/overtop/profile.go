package main

import (
	"fmt"
	"os"
	"runtime/pprof"
	"time"
)

// startProfiling is a diagnostic for the idle-cost target: after a warm-up it
// writes a CPU profile and an allocation profile of this process to prefix.cpu.pb.gz
// and prefix.allocs.pb.gz, then returns to normal operation. Nothing is exposed over HTTP.
func startProfiling(prefix string, warm, dur time.Duration) {
	go func() {
		time.Sleep(warm)
		f, err := os.Create(prefix + ".cpu.pb.gz")
		if err != nil {
			fmt.Fprintln(os.Stderr, "cpuprofile:", err)
			return
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			fmt.Fprintln(os.Stderr, "cpuprofile:", err)
			return
		}
		time.Sleep(dur)
		pprof.StopCPUProfile()
		if a, err := os.Create(prefix + ".allocs.pb.gz"); err == nil {
			pprof.Lookup("allocs").WriteTo(a, 0)
			a.Close()
		}
		fmt.Fprintln(os.Stderr, "profiles written:", prefix)
	}()
}
